"""Java/Kotlin source scanning against the code rule table.

Includes statement-aware helpers (builder-chain windows, method windows,
argument splitting, keystore/clipboard/notification context) so patterns are
matched in code rather than in comments or unrelated declarations."""
from __future__ import annotations

import re
import time
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import secrets

from . import static_ast as SAST
from .static_ast import _strip_annotations_balanced
from .static_common import (
    _AUTOFILL_CREDENTIAL_RE,
    _AUTOFILL_TRANSIENT_RE,
    _CODE_PIN_LITERAL_RE,
    _INPUT_SENSITIVE_RE,
    _JavaKotlinContextIndex,
    _blank_comments_and_strings,
    _effective_cfg,
    _evidence_locations_cap,
    _extract_java_kotlin_context,
    _get_secrets_config,
    _matching_brace,
    _matching_paren,
    _normalize_ident_words,
    _split_top_level_args,
    _strip_comments_preserve_lines,
    _occurrence_prose,
)
from .static_webview import (
    _INTENT_TAINT_RE as _WV_INTENT_TAINT_RE,
    _INTENT_VAR_DEF_RE as _WV_INTENT_VAR_DEF_RE,
    _UNTRUSTED_ORIGIN_CLASSES as _WV_UNTRUSTED_ORIGINS,
    _is_dynamic_js_expr,
    analyze_webview_surfaces,
    annotate_webview_findings,
)



# --------------------------------------------------------------------------
# Code scanning (jadx sources)
# --------------------------------------------------------------------------

# Default per-file read cap for decompiled sources; the effective cap comes
# from `scan.max_source_file_bytes` (mirrored in default_config()).
_SOURCE_FILE_BYTES_DEFAULT = 2 * 1024 * 1024
# How many skipped paths the coverage block names individually; the count
# always reflects every skip (the same vocabulary as the native skip list).
_SKIPPED_LIST_CAP = 20

CRYPTO_LEGACY_NON_SECURITY_KEYWORDS = (
    "cache", "etag", "gravatar", "filename", "dedupe", "download",
    "thumbnail", "hashcode", "cachekey", "avatar", "glide", "picasso", "coil",
)


def _extract_second_arg(text_after_key: str) -> str | None:
    """Extract second argument expression from method call after comma."""
    m = re.match(r'\s*,\s*', text_after_key)
    if not m:
        return None
    rest = text_after_key[m.end():]
    depth = 0
    in_quote = False
    quote_char = ''
    arg_chars = []
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if in_quote:
            arg_chars.append(ch)
            if ch == '\\' and i + 1 < n:
                i += 1
                arg_chars.append(rest[i])
            elif ch == quote_char:
                in_quote = False
        else:
            if ch in ('"', "'"):
                in_quote = True
                quote_char = ch
                arg_chars.append(ch)
            elif ch == '(':
                depth += 1
                arg_chars.append(ch)
            elif ch == ')':
                if depth == 0:
                    break
                depth -= 1
                arg_chars.append(ch)
            elif ch in (';', '\n') and depth == 0:
                break
            else:
                arg_chars.append(ch)
        i += 1
    return "".join(arg_chars).strip()


def _is_store_plaintext_metric_val(arg: str) -> bool:
    """Check if value expression is metric writing or simple numeric rather than credential."""
    if not arg:
        return False
    if re.search(r'\bString\.valueOf\s*\(', arg):
        return True
    if re.search(r'\bgetTime\s*\(\s*\)', arg):
        return True
    if re.search(r'\b(?:System\.currentTimeMillis|System\.nanoTime)\s*\(', arg):
        return True
    if re.search(r'\b(?:Integer|Long|Double|Float)\.toString\s*\(', arg):
        return True
    if re.fullmatch(r'["\']?(?:true|false)["\']?', arg, re.IGNORECASE):
        return True
    if re.fullmatch(r'["\']?\s*-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\s*["\']?', arg):
        return True
    if re.fullmatch(r'(?:-?\d+(?:\.\d+)?\s*\+\s*["\']\s*["\']|["\']\s*["\']\s*\+\s*-?\d+(?:\.\d+)?)', arg):
        return True
    if re.search(r'["\']\s*\+\s*|\+\s*["\']', arg):
        if any(term in arg.lower() for term in ("gettime", "currenttimemillis", "system.", "date", "time", "count")):
            return True
    return False


# Confidence vocabulary, weakest first: a grouped finding may only claim the
# certainty of its weakest defensible occurrence.
_CONFIDENCE_RANK = {"potential": 0, "likely": 1, "confirmed": 2}


def _worst_confidence(values: list[str | None], default: str) -> str:
    """Weakest occurrence confidence in a group (falls back to *default*).

    A grouped finding claims only the certainty its weakest defensible
    occurrence supports: one likely site never upgrades a group that also
    holds a potential one.
    """
    ranks = [
        _CONFIDENCE_RANK[str(v).strip().lower()]
        for v in values
        if str(v or "").strip().lower() in _CONFIDENCE_RANK
    ]
    if not ranks:
        return default if default in _CONFIDENCE_RANK else "potential"
    weakest = min(ranks)
    return next(name for name, rank in _CONFIDENCE_RANK.items() if rank == weakest)


_TRUST_THROW_RE = re.compile(r'\bthrow\s+')
_TRUST_DELEGATE_RE = re.compile(r'(?:([A-Za-z_][A-Za-z0-9_]*)|[)\]>])\s*(?:\?\.|\.)\s*checkServerTrusted\s*\(')
_TRUST_DECL_PREFIX_RE = re.compile(
    r'(?:\b(?:public|private|protected|internal|override|open|final|synchronized|abstract|static|void|fun)\b|@[\w.]+)'
    r'[^;{}()]*$'
)
_TRUST_EXPR_PREFIX_RE = re.compile(r'(?:&&|\|\||[=(,!?:\[\]])\s*$')
_CATCH_HEAD_RE = re.compile(r'^(?:\}\s*)?catch\s*\(')
_BARE_CATCH_RE = re.compile(r'^(?:\}\s*)?catch$')
_FINALLY_HEAD_RE = re.compile(r'^(?:\}\s*)?finally\b')
_TRY_WITH_RESOURCES_END_RE = re.compile(r'(?:^|[\s}=(;])try\s*\(')
_PENDING_TRY_RE = re.compile(r'^(?:\}\s*)?(?:(?:(?:final\s+)?[A-Za-z_][A-Za-z0-9_]*|(?:val|var)\s+[A-Za-z_][A-Za-z0-9_]*)\s*=\s*|return\s+|else\s+)?try$')
_CTRL_HEADER_RE = re.compile(r'^(?:\}\s*)?(?:else\s+)?(?:if|for|while)\s*\(')
_ELSE_PREFIX_RE = re.compile(r'^(?:\}\s*)?else\b')
_RETURN_STMT_RE = re.compile(r'\breturn(?:@[A-Za-z_][A-Za-z0-9_]*)?\b')
_PURE_RETURN_RE = re.compile(r'^return\s*;?$')
_LABEL_HEADER_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*:')
_NON_LABEL_HEADER_RE = re.compile(
    r'^(?:case|default|else|if|for|while|do|try|catch|finally|switch|when)\b'
)
_DEFAULT_BRANCH_HEAD_RE = re.compile(r'^(?:default|else)\s*(?:->|:)\s*$')
_DEFAULT_BRANCH_INLINE_RE = re.compile(r'^(?:default|else)\s*(?:->|:)\s*(.+)$')
_CASE_LABEL_ONLY_RE = re.compile(r'^case\b[^:]*:\s*$')
_CASE_INLINE_RE = re.compile(r'^case\b[^:]*:(.+)$')
_BARE_RETURN_RE = re.compile(r'^return(?:@[A-Za-z_][A-Za-z0-9_]*)?$')
_HV_JAVA_STRING_PARAM_RE = re.compile(
    r'^(?:(?:final|@[\w.]+(?:\([^()]*\))?)\s+)*(?:java\.lang\.)?String\s+[A-Za-z_][A-Za-z0-9_]*$'
)
_HV_KT_STRING_PARAM_RE = re.compile(
    r'^(?:@[\w.]+(?::[\w.]+)?(?:\([^()]*\))?\s+)*[A-Za-z_][A-Za-z0-9_]*\s*:\s*(?:java\.lang\.)?String\??$'
)
_HV_JAVA_SESSION_PARAM_RE = re.compile(
    r'^(?:(?:final|@[\w.]+(?:\([^()]*\))?)\s+)*(?:javax\.net\.ssl\.)?SSLSession\s+[A-Za-z_][A-Za-z0-9_]*$'
)
_HV_KT_SESSION_PARAM_RE = re.compile(
    r'^(?:@[\w.]+(?::[\w.]+)?(?:\([^()]*\))?\s+)*[A-Za-z_][A-Za-z0-9_]*\s*:\s*(?:javax\.net\.ssl\.)?SSLSession\??$'
)
_STATIC_BYTE_ARRAY_INIT_RE = re.compile(r'^(?:new\s+byte\s*\[\s*\]\s*)?\{([^}]*)\}$')
_NEW_BYTE_ARRAY_INIT_RE = re.compile(r'^new\s+byte\s*\[\s*\]\s*\{([^}]*)\}$')
_BYTE_ARRAY_TYPE_RE = re.compile(r'\bbyte\s*(?:\[\s*\]|[A-Za-z_][A-Za-z0-9_]*\s*\[\s*\])')
_BYTE_CAST_PREFIX_RE = re.compile(r'^\(\s*byte\s*\[\s*\]\s*\)\s*')
_SIMPLE_IDENT_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
_JAVA_TYPE_CHARS_RE = re.compile(r'^[A-Za-z_$][A-Za-z0-9_$.<>\[\]?,\s]*$')
_KT_TYPED_PARAM_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*\s*:\s*[^:\s]')


def _strip_trailing_brackets(text: str) -> str:
    """Linearly strip trailing ``[]`` pairs (with optional whitespace)."""
    i = len(text)
    while i > 0:
        while i > 0 and text[i - 1].isspace():
            i -= 1
        if i <= 0 or text[i - 1] != "]":
            break
        j = i - 1
        while j > 0 and text[j - 1].isspace():
            j -= 1
        if j <= 0 or text[j - 1] != "[":
            break
        i = j - 1
    return text[:i].rstrip()


def _is_java_typed_param(param: str) -> bool:
    """Linear check for a Java typed parameter declaration (no regex backtracking)."""
    clean = _strip_annotations_balanced(_blank_comments_and_strings(param)).strip()
    if not clean:
        return False
    clean = _strip_trailing_brackets(clean)
    if "..." in clean:
        type_part, name = clean.rsplit("...", 1)
        type_part, name = type_part.strip(), name.strip()
        if ".." in type_part or type_part.endswith("."):
            return False
    else:
        parts = clean.rsplit(None, 1)
        if len(parts) != 2:
            return False
        type_part, name = parts[0].strip(), parts[1].strip()
    return bool(_SIMPLE_IDENT_RE.match(name) and _JAVA_TYPE_CHARS_RE.match(type_part))


def _collapse_ws(text: str) -> str:
    return re.sub(r'\s+', ' ', text).strip()


def _strip_outer_parens(expr: str) -> str:
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        span = SAST.extract_balanced_paren(s, 0, preblanked=s)
        if span is None or span.close_pos != len(s) - 1:
            break
        s = s[1:-1].strip()
    return s


def _is_try_header(header: str) -> bool:
    """True when ``header`` immediately before ``{`` opens a try or try-with-resources block."""
    h = header.strip()
    if not h:
        return False
    if re.search(r'(?:^|[\s}=(;])try$', h):
        return True
    m_res = _TRY_WITH_RESOURCES_END_RE.search(h)
    if m_res:
        open_p = m_res.end() - 1
        p_span = SAST.extract_balanced_paren(h, open_p, preblanked=h)
        if p_span is not None and p_span.close_pos == len(h) - 1:
            return True
    return False


def _is_pending_block_header(seg_text: str) -> bool:
    """True when ``seg_text`` is a control/clause header whose ``{`` may sit on the next line."""
    s = seg_text.strip()
    if not s:
        return False
    if _BARE_CATCH_RE.match(s) or _PENDING_TRY_RE.match(s) or s == "finally":
        return True
    if _CATCH_HEAD_RE.match(s):
        open_p = s.find("(")
        span = SAST.extract_balanced_paren(s, open_p, preblanked=s)
        return span is not None and span.close_pos == len(s) - 1
    if _is_try_header(s) or SAST._is_switch_when_header(s):
        return True
    return False


def _strip_inline_arg_lambdas(seg: str, *, in_switch_or_when: bool = False) -> str:
    """Blank expression lambdas inside call parens or variable assignments (``x -> call(x)``)."""
    if "->" not in seg:
        return seg
    chars = list(seg)
    n = len(chars)
    paren = 0
    i = 0
    while i < n:
        ch = chars[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "-" and i + 1 < n and chars[i + 1] == ">":
            if paren > 0:
                target_paren = paren
                brace = 0
                j = i + 2
                while j < n:
                    cj = chars[j]
                    if cj == "{":
                        brace += 1
                    elif cj == "}" and brace > 0:
                        brace -= 1
                    elif cj == "(":
                        paren += 1
                    elif cj == ")":
                        if paren == target_paren and brace == 0:
                            paren -= 1
                            break
                        if paren > 0:
                            paren -= 1
                    elif cj == "," and paren == target_paren and brace == 0:
                        break
                    chars[j] = " "
                    j += 1
                i = j + 1
                continue
            prefix = seg[:i]
            clause_start = max(
                prefix.rfind(";") + 1,
                prefix.rfind("{") + 1,
                prefix.rfind("}") + 1,
                prefix.rfind("\n") + 1,
            )
            raw_clause = prefix[clause_start:]
            arrow_in_clause = raw_clause.rfind("->")
            if arrow_in_clause != -1:
                raw_clause = raw_clause[arrow_in_clause + 2:]
            clause = SAST._strip_case_label_prefix(raw_clause.lstrip())
            has_case_label = clause != raw_clause.lstrip()
            has_assign_or_ret = bool(re.search(r'(?<![=!<>])=(?![=>])|\breturn\b', clause))
            is_kt_lambda_head = (
                clause_start > 0
                and prefix[clause_start - 1] == "{"
                and not in_switch_or_when
                and not re.search(r'\b(?:val|var|fun)\b', clause)
            )
            is_kt_func_type = (
                not has_case_label
                and not has_assign_or_ret
                and not is_kt_lambda_head
                and not clause.lstrip().startswith(":")
                and bool(re.search(r'[A-Za-z_0-9)\]]\s*:', clause))
                and "?" not in clause
            )
            is_switch_branch = in_switch_or_when and not has_assign_or_ret and arrow_in_clause == -1
            is_case_arrow = bool(
                re.search(r'(?:^|[\s{;])(?:case\b|default\b)', clause)
            )
            if not is_switch_branch and not is_case_arrow and not is_kt_func_type:
                j = i + 2
                seen_token = False
                l_paren = l_bracket = 0
                while j < n:
                    cj = chars[j]
                    if cj in (";", "}") and l_paren == 0 and l_bracket == 0:
                        break
                    if cj == "(":
                        l_paren += 1
                    elif cj == ")" and l_paren > 0:
                        l_paren -= 1
                    elif cj == "[":
                        l_bracket += 1
                    elif cj == "]" and l_bracket > 0:
                        l_bracket -= 1
                    elif cj == "\n" and l_paren == 0 and l_bracket == 0:
                        if seen_token:
                            prev_tail = SAST._bounded_line_tail(seg, i + 2, j)
                            if (
                                prev_tail
                                and not SAST._CONTINUATION_END_RE.search(prev_tail)
                                and not SAST._next_line_starts_continuation(seg, j, n)
                            ):
                                break
                        j += 1
                        continue
                    if not cj.isspace():
                        seen_token = True
                    if cj != "\n":
                        chars[j] = " "
                    j += 1
                i = j
                continue
        i += 1
    return "".join(chars)


def _is_check_server_trusted_decl(blanked: str, name_start: int, params: list[str] | None) -> bool:
    """True when ``checkServerTrusted(`` sits at a method declaration site."""
    line_start = blanked.rfind("\n", 0, name_start) + 1
    stmt_cut = max(
        0,
        name_start - 400,
        line_start,
        blanked.rfind(";", max(0, name_start - 400), name_start) + 1,
        blanked.rfind("{", max(0, name_start - 400), name_start) + 1,
        blanked.rfind("}", max(0, name_start - 400), name_start) + 1,
    )
    prefix = blanked[stmt_cut:name_start].rstrip()
    if _TRUST_EXPR_PREFIX_RE.search(prefix):
        return False
    if prefix and not _TRUST_DECL_PREFIX_RE.search(prefix):
        return False
    if params:
        if not all(
            _is_java_typed_param(p)
            or _KT_TYPED_PARAM_RE.match(_strip_annotations_balanced(_blank_comments_and_strings(p)).strip())
            for p in params
        ):
            return False
    return bool(prefix or params)


def _block_has_direct_throw_or_delegate(
    blanked: str,
    seg_start: int,
    seg_end: int,
    arity: int,
    *,
    in_switch_or_when: bool = False,
) -> bool:
    """True when a straight-line segment throws or delegates checkServerTrusted."""
    seg = _strip_inline_arg_lambdas(blanked[seg_start:seg_end], in_switch_or_when=in_switch_or_when)
    if _TRUST_THROW_RE.search(seg):
        return True
    for dm in _TRUST_DELEGATE_RE.finditer(seg):
        recv = dm.group(1) or ""
        open_p = seg_start + dm.end() - 1
        if recv == "this":
            p_span = SAST.extract_balanced_paren(blanked, open_p, preblanked=blanked)
            if p_span is not None and p_span.close_pos != -1:
                inner = blanked[p_span.open_pos + 1:p_span.close_pos].strip()
                call_arity = 0 if not inner else len(_split_top_level_args(inner))
                if call_arity == arity:
                    continue
        return True
    return False


def _starts_with_ctrl_header(text: str) -> bool:
    s = text.strip()
    return bool(_CTRL_HEADER_RE.match(s) or _ELSE_PREFIX_RE.match(s))


def _split_straight_stmts(seg: str) -> list[str]:
    """Split straight-line ``seg`` into top-level statements (paren/bracket-aware)."""
    n = len(seg)
    paren = bracket = 0
    stmt_lo = 0
    stmts: list[str] = []
    i = 0
    while i < n:
        ch = seg[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == ";" and paren == 0 and bracket == 0:
            stmts.append(seg[stmt_lo:i])
            stmt_lo = i + 1
        elif ch == "\n" and paren == 0 and bracket == 0:
            cur_s = seg[stmt_lo:i].strip()
            if (
                cur_s
                and not SAST._is_pending_braceless_header(cur_s)
                and not SAST._CONTINUATION_END_RE.search(SAST._bounded_line_tail(seg, stmt_lo, i))
                and not SAST._next_line_starts_continuation(seg, i, n)
            ):
                stmts.append(seg[stmt_lo:i])
                stmt_lo = i + 1
        i += 1
    if stmt_lo < n:
        stmts.append(seg[stmt_lo:n])
    return stmts


def _has_unconditional_return(seg: str) -> bool:
    """True when straight-line ``seg`` contains an unconditional ``return`` statement."""
    if "return" not in seg:
        return False
    stmts = _split_straight_stmts(seg)
    pending_ctrl = False
    for raw_stmt in stmts:
        s = raw_stmt.strip()
        if not s:
            continue
        rem, stripped_count = SAST._strip_braceless_ctrl_prefixes(s)
        had_cond = stripped_count > 0
        if not rem:
            if had_cond:
                pending_ctrl = True
            continue
        if _RETURN_STMT_RE.search(rem):
            if not pending_ctrl and not had_cond:
                return True
        pending_ctrl = False
    return False


def _scan_switch_seg_returns(seg: str) -> tuple[bool, bool]:
    """Inspect straight-line ``switch``/``when`` items -> ``(has_default_ret, has_non_ret)``."""
    has_def_ret = False
    has_non_ret = False
    for raw_stmt in _split_straight_stmts(seg):
        s = raw_stmt.strip()
        if not s or _DEFAULT_BRANCH_HEAD_RE.match(s) or _CASE_LABEL_ONLY_RE.match(s):
            continue
        m_def = _DEFAULT_BRANCH_INLINE_RE.match(s)
        if m_def:
            if _has_unconditional_return(m_def.group(1)):
                has_def_ret = True
            else:
                has_non_ret = True
            continue
        m_case = _CASE_INLINE_RE.match(s)
        if m_case:
            body_part = m_case.group(1).strip()
            while body_part:
                m_chained = _CASE_INLINE_RE.match(body_part)
                if not m_chained:
                    break
                body_part = m_chained.group(1).strip()
            if body_part and not _CASE_LABEL_ONLY_RE.match(body_part):
                if not _has_unconditional_return(body_part):
                    has_non_ret = True
            continue
        arrow = s.find("->")
        if arrow != -1:
            rhs = s[arrow + 2:].strip()
            if rhs and not _has_unconditional_return(rhs):
                has_non_ret = True
            continue
        if not _has_unconditional_return(s):
            has_non_ret = True
    return has_def_ret, has_non_ret


def _check_server_trusted_is_unsafe(
    blanked: str,
    body_start: int,
    body_end: int,
    arity: int,
) -> bool:
    """Return True when a checkServerTrusted body neither throws nor cleanly delegates.

    Walks the complete balanced body iteratively, skipping nested classes,
    anonymous classes, and lambdas (including callbacks passed inside call
    parentheses). A ``throw`` or validator delegation inside a ``try`` block
    counts as effective only when every attached ``catch`` clause also throws
    or cleanly delegates (``try-finally`` without ``catch`` preserves
    propagation). ``switch``/``when`` arrow branches remain executable.
    """
    # Each frame: [kind, has_effective, skip_nested, pending_try, try_has_effective, seg_start, paren_base, uncond_return, try_has_return, is_cond, extra]
    frames: list[list] = [["root", False, False, None, False, body_start, 0, False, False, False, None]]
    stmt_start = body_start
    paren = 0
    bracket = 0

    def _flush_pending_try(frame: list) -> None:
        if frame[3] is not None:
            if frame[3] is False:
                if frame[4]:
                    frame[1] = True
                if frame[8]:
                    frame[7] = True
            frame[3] = None
            frame[4] = False
            frame[8] = False
            if frame[0] == "finally":
                frame[10] = False

    def _scan_seg(frame: list, end_pos: int) -> None:
        if frame[2]:
            return
        in_finally = frame[0] == "finally" or any(f[0] == "finally" for f in frames)
        if frame[0] == "finally" or (
            frame[0] in ("try", "catch", "block") and in_finally
        ):
            seg = _strip_inline_arg_lambdas(
                blanked[frame[5]:end_pos], in_switch_or_when=False,
            )
            if _has_unconditional_return(seg):
                frame[7] = True
        elif frame[0] == "switch" and in_finally and isinstance(frame[10], list):
            seg = _strip_inline_arg_lambdas(
                blanked[frame[5]:end_pos], in_switch_or_when=True,
            )
            def_ret, non_ret = _scan_switch_seg_returns(seg)
            if def_ret:
                frame[10][0] = True
            if non_ret:
                frame[10][1] = True
        if _block_has_direct_throw_or_delegate(
            blanked, frame[5], end_pos, arity, in_switch_or_when=(frame[0] == "switch"),
        ):
            frame[1] = True
        frame[5] = end_pos

    i = body_start
    while i < body_end:
        ch = blanked[i]
        p_base = int(frames[-1][6])
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{" and bracket == 0:
            if len(frames) >= SAST.DEFAULT_MAX_DEPTH:
                return False
            parent = frames[-1]
            in_switch = parent[0] == "switch"
            header = blanked[max(stmt_start, i - 400):i].strip()
            if paren > p_base:
                # Brace opened inside call arguments (anonymous class, object
                # expression, or lambda argument): always skip its body.
                _scan_seg(parent, max(parent[5], i))
                parent[5] = i + 1
                frames.append(["nested", False, True, None, False, i + 1, paren, False, False, False, None])
                stmt_start = i + 1
                i += 1
                continue
            _scan_seg(parent, max(parent[5], stmt_start))
            parent[5] = i + 1
            if parent[2]:
                frames.append(["nested", False, True, None, False, i + 1, paren, False, False, False, None])
            elif _CATCH_HEAD_RE.match(header):
                frames.append(["catch", False, False, None, False, i + 1, paren, False, False, False, None])
            elif _FINALLY_HEAD_RE.match(header):
                frames.append(["finally", False, False, None, False, i + 1, paren, False, False, False, False])
            elif _is_try_header(header):
                _flush_pending_try(parent)
                frames.append(["try", False, False, None, False, i + 1, paren, False, False, _starts_with_ctrl_header(header), i + 1])
            elif SAST._is_switch_when_header(header):
                _flush_pending_try(parent)
                frames.append(["switch", False, False, None, False, i + 1, paren, False, False, _starts_with_ctrl_header(header), [False, False]])
            elif SAST._is_nested_type_or_lambda_open(
                blanked, stmt_start, i, in_switch_or_when=in_switch,
            ):
                _flush_pending_try(parent)
                frames.append(["nested", False, True, None, False, i + 1, paren, False, False, False, None])
            else:
                _flush_pending_try(parent)
                is_label = (
                    bool(_LABEL_HEADER_RE.fullmatch(header))
                    and not _NON_LABEL_HEADER_RE.match(header)
                )
                is_uncond_block = (
                    not in_switch
                    and (not header or header.startswith("synchronized") or is_label)
                )
                blk_extra = bool(_DEFAULT_BRANCH_HEAD_RE.match(header)) if in_switch else None
                frames.append(["block", False, False, None, False, i + 1, paren, False, False, not is_uncond_block, blk_extra])
            stmt_start = i + 1
        elif ch == "}" and bracket == 0:
            if len(frames) <= 1:
                break
            cur = frames.pop()
            _scan_seg(cur, i)
            _flush_pending_try(cur)
            parent = frames[-1]
            parent[5] = i + 1
            kind, cur_eff, cur_ret = cur[0], bool(cur[1]), bool(cur[7])
            if kind == "try":
                parent[3] = False
                parent[4] = cur_eff
                parent[8] = cur_ret and not bool(cur[9])
                if parent[0] == "finally":
                    try_start = cur[10] if isinstance(cur[10], int) else i
                    parent[10] = bool(_PURE_RETURN_RE.match(blanked[try_start:i].strip()))
            elif kind == "catch":
                if parent[3] is not None:
                    if not cur_eff:
                        parent[3] = True
                    if not cur_ret and not (parent[0] == "finally" and bool(parent[10])):
                        parent[8] = False
                elif cur_eff:
                    parent[1] = True
            elif kind == "finally":
                if cur_eff:
                    parent[1] = True
                elif cur_ret:
                    # A `return` in `finally` suppresses exceptions thrown in `try`/`catch`.
                    parent[4] = False
                    parent[7] = True
                _flush_pending_try(parent)
            elif kind == "switch":
                if cur_eff:
                    parent[1] = True
                if (
                    isinstance(cur[10], list)
                    and cur[10][0]
                    and not cur[10][1]
                    and not bool(cur[9])
                ):
                    parent[7] = True
            elif kind == "block":
                if cur_eff:
                    parent[1] = True
                if parent[0] == "switch" and isinstance(parent[10], list):
                    if cur[10] is True:
                        if cur_ret:
                            parent[10][0] = True
                        else:
                            parent[10][1] = True
                    elif not cur_ret:
                        parent[10][1] = True
                elif cur_ret and not bool(cur[9]):
                    parent[7] = True
            stmt_start = i + 1
        elif ch == ";" and paren == p_base and bracket == 0:
            cur = frames[-1]
            if not cur[2] and cur[3] is not None:
                _flush_pending_try(cur)
            stmt_start = i + 1
        elif ch == "\n" and paren == p_base and bracket == 0:
            seg_text = blanked[stmt_start:i].strip()
            keep_header = _is_pending_block_header(seg_text) or SAST._is_pending_braceless_header(seg_text)
            if seg_text and not _awaits_try_continuation(blanked, i, body_end):
                cur = frames[-1]
                if (
                    not cur[2]
                    and cur[3] is not None
                    and not _CATCH_HEAD_RE.match(seg_text)
                    and not keep_header
                    and not _FINALLY_HEAD_RE.match(seg_text)
                ):
                    _flush_pending_try(cur)
            if not keep_header:
                stmt_start = i + 1
        i += 1

    root = frames[0]
    _scan_seg(root, body_end)
    _flush_pending_try(root)
    return not bool(root[1])


def _awaits_try_continuation(blanked: str, nl_pos: int, limit: int) -> bool:
    """True when the next non-blank token after ``nl_pos`` continues a try/catch chain."""
    j = nl_pos + 1
    while j < limit and blanked[j].isspace():
        j += 1
    rest = blanked[j:min(limit, j + 16)]
    return rest.startswith(("catch", "finally"))


def _eval_return_expr(
    blanked: str,
    ret_end: int,
    limit: int,
    *,
    masked: str | None = None,
) -> tuple[bool, int]:
    """Return ``(is_literal_true, next_offset)`` for a ``return`` statement."""
    tail_view = masked if masked is not None else blanked
    paren = 0
    bracket = 0
    i = ret_end
    while i < limit:
        ch = blanked[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch in (";", "}") and paren == 0 and bracket == 0:
            break
        elif ch == "\n" and paren == 0 and bracket == 0:
            prev_tail = SAST._bounded_line_tail(tail_view, ret_end, i)
            if prev_tail and not SAST._CONTINUATION_END_RE.search(prev_tail) and not SAST._next_line_starts_continuation(blanked, i, limit):
                break
        i += 1
    expr = _strip_outer_parens(blanked[ret_end:i])
    return (expr == "true", i)


def _hostname_body_returns_true(
    blanked: str,
    body_start: int,
    body_end: int,
    *,
    masked: str | None = None,
) -> bool:
    """Return True when a HostnameVerifier body unconditionally returns ``true``.

    Handles arbitrary body length and nesting depth iteratively while skipping
    nested classes, anonymous classes, and lambdas (including callbacks passed
    inside call parentheses). Guarded allowlists with ``return false`` or
    ``throw`` stay silent; fail-open ``catch`` blocks that always return
    ``true`` (with no rejecting return/throw inside the ``catch``) still fire.
    """
    tail_view = masked if masked is not None else blanked
    # [kind, skip_nested, catch_has_true, catch_has_other, pending_ctrl, pending_return, paren_base, is_cond_block]
    frames: list[list] = [["root", False, False, False, False, False, 0, False]]
    has_any_true = False
    has_other_ret_or_throw = False
    has_catch_fail_open = False
    stmt_start = body_start
    paren = 0
    bracket = 0

    def _scan_returns(seg_start: int, seg_end: int, frame: list) -> None:
        nonlocal has_any_true, has_other_ret_or_throw
        if seg_start >= seg_end:
            return
        seg = _strip_inline_arg_lambdas(
            blanked[seg_start:seg_end], in_switch_or_when=(frame[0] == "switch"),
        )
        seg_stripped = seg.strip()
        if not seg_stripped:
            return
        frame_kind = frame[0]
        is_cond = bool(frame[4])
        if frame[5]:
            # Continuation line for a bare `return` on the previous line.
            frame[5] = False
            frame[4] = False
            is_true, _ = _eval_return_expr(blanked, seg_start, seg_end, masked=tail_view)
            if is_true:
                has_any_true = True
                if not is_cond and (frame_kind == "catch" or (frame_kind == "block" and not frame[7])):
                    frame[2] = True
            else:
                has_other_ret_or_throw = True
                if frame_kind in ("catch", "block"):
                    frame[3] = True
            return
        if _TRUST_THROW_RE.search(seg):
            has_other_ret_or_throw = True
            if frame_kind in ("catch", "block"):
                frame[3] = True
        rm = _RETURN_STMT_RE.search(seg)
        if rm is None:
            frame[4] = SAST._is_pending_braceless_header(seg_stripped)
            return
        trailing = seg[rm.end():].strip()
        if not trailing and _BARE_RETURN_RE.match(seg[rm.start():].strip()):
            if _starts_with_ctrl_header(seg_stripped):
                frame[4] = True
            frame[5] = True
            return
        inline_cond = _starts_with_ctrl_header(seg_stripped)
        is_cond = is_cond or inline_cond
        frame[4] = False
        is_true, _ = _eval_return_expr(blanked, seg_start + rm.end(), seg_end, masked=tail_view)
        if is_true:
            has_any_true = True
            if not is_cond and (frame_kind == "catch" or (frame_kind == "block" and not frame[7])):
                frame[2] = True
        else:
            has_other_ret_or_throw = True
            if frame_kind in ("catch", "block"):
                frame[3] = True

    i = body_start
    while i < body_end:
        ch = blanked[i]
        p_base = int(frames[-1][6])
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == "{" and bracket == 0:
            if len(frames) >= SAST.DEFAULT_MAX_DEPTH:
                return False
            parent = frames[-1]
            in_switch = parent[0] == "switch"
            header = blanked[max(stmt_start, i - 400):i].strip()
            if paren > p_base:
                if not parent[1]:
                    _scan_returns(stmt_start, i, parent)
                parent[4] = False
                parent[5] = False
                frames.append(["nested", True, False, False, False, False, paren, True])
                stmt_start = i + 1
                i += 1
                continue
            if not parent[1]:
                _scan_returns(stmt_start, i, parent)
            parent_pending_ctrl = bool(parent[4])
            parent[4] = False
            parent[5] = False
            if parent[1]:
                frames.append(["nested", True, False, False, False, False, paren, True])
            elif _CATCH_HEAD_RE.match(header):
                frames.append(["catch", False, False, False, False, False, paren, False])
            elif SAST._is_switch_when_header(header):
                frames.append(["switch", False, False, False, False, False, paren, True])
            elif SAST._is_nested_type_or_lambda_open(
                blanked, stmt_start, i, in_switch_or_when=in_switch,
            ):
                frames.append(["nested", True, False, False, False, False, paren, True])
            else:
                is_uncond = (
                    not parent_pending_ctrl
                    and not parent[7]
                    and (not header or header.startswith("synchronized") or _is_try_header(header))
                )
                frames.append(["block", False, False, False, False, False, paren, not is_uncond])
            stmt_start = i + 1
        elif ch == "}" and bracket == 0:
            if len(frames) <= 1:
                break
            cur = frames[-1]
            if not cur[1]:
                _scan_returns(stmt_start, i, cur)
            popped = frames.pop()
            if popped[0] == "catch":
                if popped[2] and not popped[3]:
                    has_catch_fail_open = True
                if popped[3] and frames and frames[-1][0] in ("catch", "block"):
                    frames[-1][3] = True
            elif popped[0] == "block" and frames and frames[-1][0] in ("catch", "block"):
                if popped[3]:
                    frames[-1][3] = True
                elif popped[2] and not popped[7] and not frames[-1][7]:
                    frames[-1][2] = True
            elif popped[0] == "switch" and popped[3] and frames and frames[-1][0] in ("catch", "block", "switch"):
                frames[-1][3] = True
            stmt_start = i + 1
        elif ch == ";" and paren == p_base and bracket == 0:
            cur = frames[-1]
            if not cur[1]:
                _scan_returns(stmt_start, i, cur)
            stmt_start = i + 1
        elif ch == "\n" and paren == p_base and bracket == 0:
            cur = frames[-1]
            if not cur[1]:
                seg_text = blanked[stmt_start:i].strip()
                keep_header = _is_pending_block_header(seg_text)
                if keep_header:
                    continue_scan = False
                else:
                    prev_tail = SAST._bounded_line_tail(tail_view, stmt_start, i)
                    continue_scan = bool(
                        prev_tail
                        and not SAST._CONTINUATION_END_RE.search(prev_tail)
                        and not SAST._next_line_starts_continuation(blanked, i, body_end)
                    )
                if continue_scan:
                    _scan_returns(stmt_start, i, cur)
                    stmt_start = i + 1
        i += 1

    if frames and not frames[-1][1]:
        _scan_returns(stmt_start, body_end, frames[-1])
    return has_catch_fail_open or (has_any_true and not has_other_ret_or_throw)


def _is_hostname_verifier_params(params: list[str]) -> bool:
    if len(params) != 2:
        return False
    p0 = _strip_annotations_balanced(_blank_comments_and_strings(params[0])).strip()
    p1 = _strip_annotations_balanced(_blank_comments_and_strings(params[1])).strip()
    p0_ok = bool(_HV_JAVA_STRING_PARAM_RE.match(p0) or _HV_KT_STRING_PARAM_RE.match(p0))
    p1_ok = bool(_HV_JAVA_SESSION_PARAM_RE.match(p1) or _HV_KT_SESSION_PARAM_RE.match(p1))
    return p0_ok and p1_ok


def _is_net_hostname_match(
    text: str,
    comment_mask: str,
    blanked: str,
    m: re.Match,
) -> bool:
    """Validate a ``NET-HOSTNAME`` candidate match structurally."""
    matched = m.group(0)
    if re.match(r'^verify\s*\(', matched):
        span = SAST.extract_method_body(
            text, m.start(), premasked=comment_mask, preblanked=blanked, allow_expression_body=True,
        )
        if span is None or span.body_end == -1 or span.truncated or span.depth_exceeded:
            return False
        if span.params_start == -1 or span.params_end == -1:
            return False
        params = SAST.extract_param_list(
            text, span.params_start - 1, premasked=comment_mask, preblanked=blanked,
        )
        if params is None or not _is_hostname_verifier_params(params):
            return False
        if span.is_expression_body:
            return _strip_outer_parens(blanked[span.body_start:span.body_end]) == "true"
        return _hostname_body_returns_true(blanked, span.body_start, span.body_end, masked=comment_mask)
    if matched.endswith("{"):
        b_span = SAST.extract_balanced_brace(text, m.end() - 1, preblanked=blanked)
        if b_span is None or b_span.close_pos == -1 or b_span.truncated or b_span.depth_exceeded:
            return False
        return _hostname_body_returns_true(blanked, b_span.open_pos + 1, b_span.close_pos, masked=comment_mask)
    return bool(blanked[m.start():m.end()].strip())


def _is_static_byte_array_lit(expr: str, *, require_new_byte: bool = False) -> bool:
    collapsed = _collapse_ws(expr)
    pat = _NEW_BYTE_ARRAY_INIT_RE if require_new_byte else _STATIC_BYTE_ARRAY_INIT_RE
    m_lit = pat.match(collapsed)
    if not m_lit:
        return False
    return len(m_lit.group(1).strip()) >= 16


def _is_static_byte_array_assignment(assign: SAST.Assignment) -> bool:
    if assign.is_compound:
        return False
    if _BYTE_ARRAY_TYPE_RE.search(assign.lhs_text):
        return _is_static_byte_array_lit(assign.expr, require_new_byte=False)
    return _is_static_byte_array_lit(assign.expr, require_new_byte=True)


def _param_names(params: list[str]) -> set[str]:
    names: set[str] = set()
    for p in params:
        clean = _strip_annotations_balanced(_blank_comments_and_strings(p)).strip()
        head = clean.split("=", 1)[0].strip()
        if not head:
            continue
        name = ""
        if ":" in head:
            lhs = _strip_trailing_brackets(head.split(":", 1)[0].strip())
            lhs_parts = lhs.split()
            if lhs_parts:
                name = lhs_parts[-1]
        else:
            trimmed = _strip_trailing_brackets(head)
            parts = trimmed.split()
            if parts:
                name = parts[-1]
        name = name.lstrip("*").strip()
        if _SIMPLE_IDENT_RE.match(name):
            names.add(name)
    return names


def _resolves_to_static_byte_array(
    assigns: list[SAST.Assignment],
    var_name: str,
    *,
    call_pos: int | None = None,
) -> bool:
    """Return True when ``var_name`` stays bound to a static byte[] literal.

    A non-static reassignment clears the static status when it occurs at the
    same or shallower block depth (unconditional relative to the static
    declaration) OR when its enclosing block still covers ``call_pos`` (same
    branch before the call).
    """
    is_static = False
    static_depth = 0
    seen = False
    for a in assigns:
        if a.target != var_name or a.is_compound:
            continue
        seen = True
        if _is_static_byte_array_assignment(a):
            is_static = True
            static_depth = a.depth
        elif is_static:
            covers_call = (
                call_pos is not None
                and a.start < call_pos
                and (a.scope_end == -1 or call_pos <= a.scope_end)
            )
            if a.depth == 0 or a.depth < static_depth or covers_call:
                is_static = False
    return seen and is_static


def _is_static_iv_match(
    text: str,
    comment_mask: str,
    blanked: str,
    m: re.Match,
    *,
    scope_cache: dict[tuple[str, int, int], list[SAST.Assignment]] | None = None,
    scope_index: SAST.ScopeIndex | None = None,
) -> bool:
    """Validate a ``CRYPTO-STATICIV`` call site structurally across method/class scope."""
    matched = m.group(0)
    is_iv_spec = matched.startswith("IvParameterSpec")
    open_p = comment_mask.find("(", m.start(), m.end() + 1)
    if open_p == -1:
        return False
    p_span = SAST.extract_balanced_paren(text, open_p, preblanked=blanked)
    if p_span is None or p_span.close_pos == -1 or p_span.truncated or p_span.depth_exceeded:
        return False
    args = _split_top_level_args(comment_mask[p_span.open_pos + 1:p_span.close_pos])
    if not args:
        return False
    first_arg = args[0].strip()
    if is_iv_spec and _is_static_byte_array_lit(first_arg, require_new_byte=False):
        return True
    if "{" not in comment_mask:
        return False
    cand = _BYTE_CAST_PREFIX_RE.sub("", first_arg).strip()
    explicit_this = cand.startswith("this.")
    if explicit_this:
        cand = cand[5:].strip()
    if not _SIMPLE_IDENT_RE.match(cand):
        return False

    def _cached_assigns(kind: str, lo: int, hi: int) -> list[SAST.Assignment]:
        if scope_cache is not None:
            key = (kind, lo, hi)
            cached = scope_cache.get(key)
            if cached is not None:
                return cached
        res = SAST.extract_assignments(
            text, lo, hi,
            premasked=comment_mask, preblanked=blanked,
            skip_nested_types=True, include_lines=False,
        )
        if scope_cache is not None:
            scope_cache[(kind, lo, hi)] = res
        return res

    if scope_index is not None:
        for ov_lo, ov_hi in scope_index.overflow_regions:
            if ov_lo <= m.start() <= ov_hi:
                return False

    meth_chain = SAST.extract_enclosing_method_chain(
        text, m.start(), premasked=comment_mask, preblanked=blanked, scope_index=scope_index,
    )
    if scope_index is not None:
        cls_frames = [
            (f.open_pos, f.open_pos + 1, f.close_pos)
            for f in scope_index.classes
            if f.open_pos < m.start() <= f.close_pos
        ]
    else:
        anon_span = SAST.extract_enclosing_class_span(
            text, m.start(), preblanked=blanked, include_anon=True,
        )
        named_span = SAST.extract_enclosing_class_span(
            text, m.start(), preblanked=blanked, include_anon=False,
        )
        cls_frames = []
        for sp in (anon_span, named_span):
            if sp is not None and not any(c[1] == sp[0] and c[2] == sp[1] for c in cls_frames):
                cls_frames.append((sp[0] - 1, sp[0], sp[1]))

    if meth_chain or cls_frames:
        ordered_scopes: list[tuple[int, str, object]] = []
        if not explicit_this:
            for meth in meth_chain:
                ordered_scopes.append((meth.body_start - 1, "method", meth))
        for open_pos, cls_lo, cls_hi in cls_frames:
            ordered_scopes.append((open_pos, "class", (cls_lo, cls_hi)))
        ordered_scopes.sort(key=lambda item: item[0], reverse=True)
        for _open_pos, kind, obj in ordered_scopes:
            if kind == "method":
                meth = obj  # type: ignore[assignment]
                local_assigns = [
                    a for a in _cached_assigns("method", meth.body_start, meth.body_end)
                    if a.start < m.start() and (not a.is_declaration or a.scope_end == -1 or m.start() <= a.scope_end)
                ]
                matching_local = [a for a in local_assigns if a.target == cand and not a.is_compound]
                if matching_local and any(a.is_declaration for a in matching_local):
                    return _resolves_to_static_byte_array(matching_local, cand, call_pos=m.start())
                if meth.params_start != -1 and meth.params_end != -1:
                    params = SAST.extract_param_list(
                        text, meth.params_start - 1, premasked=comment_mask, preblanked=blanked,
                    )
                    if params and cand in _param_names(params):
                        if matching_local:
                            return _resolves_to_static_byte_array(
                                matching_local, cand, call_pos=m.start(),
                            )
                        return False
                if matching_local:
                    covers_call = any(
                        a.depth == 0 or a.scope_end == -1 or m.start() <= a.scope_end
                        for a in matching_local
                    )
                    if covers_call or _resolves_to_static_byte_array(
                        matching_local, cand, call_pos=m.start(),
                    ):
                        return _resolves_to_static_byte_array(
                            matching_local, cand, call_pos=m.start(),
                        )
                    # Conditional non-declaration overwrite already exited before
                    # this call site, leaving an outer static field reachable.
                    continue
            else:
                cls_lo, cls_hi = obj  # type: ignore[misc]
                field_assigns = _cached_assigns("class", cls_lo, cls_hi)
                matching_field = [a for a in field_assigns if a.target == cand and not a.is_compound]
                if matching_field:
                    return _resolves_to_static_byte_array(matching_field, cand)
        return False

    # Bare code snippet only when no class or method encloses the call site.
    assigns = SAST.extract_assignments(
        text, 0, m.start(),
        premasked=comment_mask, preblanked=blanked,
        skip_nested_types=True, include_lines=False,
    )
    matching = [a for a in assigns if a.target == cand and not a.is_compound]
    return bool(matching and _resolves_to_static_byte_array(matching, cand))


def _is_trust_all_match(
    text: str,
    comment_mask: str,
    blanked: str,
    m: re.Match,
) -> bool:
    """Validate a ``NET-TRUST-ALL`` candidate match structurally."""
    matched = m.group(0)
    if "checkServerTrusted" not in matched:
        return bool(blanked[m.start():m.end()].strip())
    span = SAST.extract_method_body(
        text, m.start(), premasked=comment_mask, preblanked=blanked, allow_expression_body=True,
    )
    if span is None or span.body_end == -1 or span.truncated or span.depth_exceeded:
        return False
    params: list[str] | None = None
    arity = 0
    if span.params_start != -1 and span.params_end != -1:
        params = SAST.extract_param_list(
            text, span.params_start - 1, premasked=comment_mask, preblanked=blanked,
        )
        if params is not None:
            arity = len(params)
    if not _is_check_server_trusted_decl(blanked, m.start(), params):
        return False
    if span.is_expression_body and blanked[span.body_start:span.body_end].lstrip().startswith("{"):
        # A Kotlin expression body `= { throw ... }` returns an uninvoked lambda.
        return True
    return _check_server_trusted_is_unsafe(blanked, span.body_start, span.body_end, arity)


_METHOD_BOUNDARY_RE = re.compile(
    r'\n\s*(?:(?:public|private|protected|override|internal|suspend)\s+|fun\s+\w)'
)
_USER_AUTH_TRUE_RE = re.compile(r'setUserAuthenticationRequired\s*\(\s*true\s*\)')
_REALM_ENC_KEY_RE = re.compile(r'(?:\.|(?<![\w$]))encryptionKey\s*\(')
_ROOM_HELPER_FACTORY_RE = re.compile(r'(?:\.|(?<![\w$]))openHelperFactory\s*\(')
_CLIPBOARD_SENSITIVE_FLAG_RE = re.compile(
    r'(?:EXTRA_IS_SENSITIVE|"android\.content\.extra\.IS_SENSITIVE")[\s\S]{0,120}?\btrue\b'
)
_NOTIF_SENSITIVE_TERM_RE = re.compile(
    r'(?i)\b(?:otp|passcode|password|pin|token|verification|secret|balance|payment|2fa|auth_?code)\b'
)
_NOTIF_PRIVATE_VIS_RE = re.compile(
    r'\.set(?:Lockscreen)?Visibility\s*\(\s*(?:Notification(?:Compat)?\s*\.\s*)?VISIBILITY_(?:PRIVATE|SECRET)\s*\)'
)
# Broadcast payload analysis: a plain sendBroadcast is a risk-elevating shape
# only when data actually leaves the app context.  Extras on the sent intent
# (inline chain or on the intent variable inside the enclosing method) and an
# intent read from an untrusted channel both qualify; the same-method scope
# keeps an unrelated extras call in a sibling method from promoting a send.
_BROADCAST_PUT_EXTRA_RE = re.compile(
    r'\.(?:put[A-Za-z0-9_]*Extra|putExtras|replaceExtras|setExtras)\s*\('
)
_BROADCAST_UNTRUSTED_READ_RE = re.compile(
    r'\bget[A-Za-z0-9_]*Extra\s*\('
    r'|\bgetExtras\s*\(\s*\)'
    r'|\bgetDataString\s*\(\s*\)'
    r'|\bgetData\s*\(\s*\)'
    r'|\bgetQueryParameter\s*\('
)
_BROADCAST_SIMPLE_ARG_RE = re.compile(r'\b[a-z_][A-Za-z0-9_]*\b')
# Cipher-suite names appear in allowlists (enabling a weak suite) and in
# denylists (removing one).  Only an allowlist use is a defect, but the
# literal alone cannot tell them apart, so a deny/exclusion mention near the
# suite literal keeps the hit visible as uncertain context instead of a
# certain high.
_WEAK_CIPHER_DENY_RE = re.compile(
    r'(?i)\b(?:excluded?|excludes|disabled?|removed?|denied?|deny|blocked?'
    r'|blacklist|blocklist|forbidden|disallowed|deprecated|banned)\w*\b'
)
def _webview_surface_for(
    webview_model: dict | None,
    rel: str,
    comment_mask: str,
    raw_text: str,
    pos: int,
) -> dict | None:
    """Resolve matching WebView surface entry by enclosing class or source file."""
    if not isinstance(webview_model, dict):
        return None
    by_class = webview_model.get("by_class") or {}
    cls_ctx, _, _ = _extract_java_kotlin_context(raw_text, pos, rel)
    if cls_ctx:
        hit = by_class.get(cls_ctx) or by_class.get(cls_ctx.split("$", 1)[0])
        if hit:
            return hit
    for entry in (webview_model.get("entries") or []):
        if entry.get("file") == rel:
            return entry
    return None


def _evaluate_js_sink_details(
    comment_mask: str,
    m: re.Match,
    *,
    is_kt: bool = False,
) -> tuple[bool, bool]:
    """Return ``(is_dynamic_sink, is_tainted)`` for a ``WEB-EVALUATE-JS`` regex match."""
    open_p = comment_mask.find("(", m.start(), m.end() + 1)
    if open_p < 0 or open_p >= len(comment_mask) or comment_mask[open_p] != "(":
        return (False, False)
    close_p = _matching_paren(comment_mask, open_p)
    arg_str = comment_mask[open_p + 1:close_p] if close_p != -1 else comment_mask[open_p + 1:open_p + 400]
    args = _split_top_level_args(arg_str)
    first_arg = args[0].strip() if args else ""
    w_start, _ = _method_window(comment_mask, m.start(), back=1200, forward=0)
    prior = comment_mask[w_start:m.start()]
    intent_vars = {im.group(1) for im in _WV_INTENT_VAR_DEF_RE.finditer(prior)}
    has_taint = bool(_WV_INTENT_TAINT_RE.search(prior))
    return _is_dynamic_js_expr(
        first_arg,
        is_kt=is_kt,
        intent_vars=intent_vars,
        has_taint_ctx=has_taint,
    )


_DATASTORE_TINK_RE = re.compile(
    r'\b(?:AndroidKeysetManager|StreamingAead|DeterministicAead|Aead|AeadConfig|StreamingAeadConfig|KeyTemplates|KeyTemplate)\b'
    r'|com\.google\.crypto\.tink\.'
)
_DATASTORE_CIPHER_RE = re.compile(r'\bCipher\s*\.\s*getInstance\b')
_DATASTORE_SERIALIZER_DECL_RE = re.compile(
    r'\b(?:class|object)\s+([A-Za-z_][A-Za-z0-9_]*)[^{;\n]{0,120}\bSerializer\s*<'
)
_STORE_DATASTORE_MATCH_RE = re.compile(
    r'^(?:DataStoreFactory\b|(?:by\s+)?(?:preferencesDataStore|dataStore)\s*\()'
)
_PENDING_BUILDER_CALL_RE = re.compile(
    r'PendingIntent\s*\.\s*get(?:Activity|Service|Broadcast|ForegroundService)\s*\('
)
_PENDING_BUILDER_RULE_RE: re.Pattern[str] = next(
    r["regex_c"] for r in RC.COMPILED if r["id"] == "IPC-PENDING-BUILDER"
)
_PENDING_VAR_FLAG_RE = re.compile(r'\b(?:flags|flag|flg|pendingFlags|intFlags)\b')
_PREF_KEY_SUFFIX_NOISE_RE = re.compile(
    r'_(?:count|total|num|ts|timestamp|time|enabled|flag|attempts|retries|version|idx|index)$',
    re.IGNORECASE,
)
_PREF_KEY_SENSITIVE_WORD_RE = re.compile(
    r'(?:Token|Password|Pwd|Secret|Pin|Otp|Cvv|Card|Account'
    r'|(?:^|[._-])(?:token|password|pwd|secret|pin(?:code)?|otp|cvv|card|account))'
)


def _text_has_datastore_crypto(comment_mask: str) -> bool:
    """Return True when file code references Tink AEAD/Keyset or AndroidKeyStore Cipher."""
    if _DATASTORE_TINK_RE.search(comment_mask):
        return True
    return "AndroidKeyStore" in comment_mask and bool(_DATASTORE_CIPHER_RE.search(comment_mask))


def _serializer_decl_has_crypto(comment_mask: str, m: re.Match) -> bool:
    """Return True when crypto evidence is attributable to one Serializer declaration.

    The attributed span runs from the declaration (plus the import/annotation
    lines directly attached above it, which carry the serializer's own Tink
    import) through its brace-delimited body.  Crypto used elsewhere in the
    file - another class, another serializer - stays outside the span and must
    not encrypt this serializer by association.
    """
    start = m.start()
    lines = comment_mask[:start].split("\n")
    # Walk back over the declaration's preamble: import/annotation lines and
    # the blank lines between them.  Any other code line (e.g. the closing
    # brace of an unrelated class) stops the walk, so an unrelated class's
    # crypto reference is never attached to this serializer.  Blank lines
    # contribute their newline byte to the offset so the span start stays
    # exact across gaps inside the import block.
    preamble_start = start - len(lines[-1])
    pending_newlines = 0
    for ln in reversed(lines[:-1]):
        stripped = ln.strip()
        if stripped.startswith(("import ", "@")):
            preamble_start -= len(ln) + 1 + pending_newlines
            pending_newlines = 0
        elif not stripped:
            pending_newlines += 1
        else:
            break
    body_start = comment_mask.find("{", m.start(), m.end() + 400)
    end = m.end()
    if body_start != -1:
        body_end = _matching_brace(comment_mask, body_start)
        end = body_end + 1 if body_end != -1 else body_start + 1
    span = comment_mask[max(0, preamble_start):min(len(comment_mask), end)]
    return _text_has_datastore_crypto(span)


def _datastore_has_encryption(
    comment_mask: str,
    m: re.Match,
    encrypted_serializers: set[str] | None = None,
) -> bool:
    """Return True when a DataStore declaration/factory itself carries encryption evidence.

    Evidence is scoped to the declaration: a Tink/AndroidKeyStore reference
    inside the create()/dataStore() call (including an inline serializer
    object body), or a serializer named in the call that is recorded as
    encrypted.  A Serializer declaration matched by the positive rule carries
    encryption only when its own attributed span references crypto.  An
    unrelated Tink/Keystore reference elsewhere in the file does not encrypt
    this DataStore.
    """
    if m.group(0).startswith(("class", "object")):
        return _serializer_decl_has_crypto(comment_mask, m)
    open_p = comment_mask.find("(", m.start(), m.end() + 1)
    end = m.end() + 500
    if open_p != -1:
        close_p = _matching_paren(comment_mask, open_p)
        if close_p != -1:
            end = close_p + 1
    # Mask import lines inside the 120-char lookback: an import is a
    # declaration of intent, never encryption evidence, and in a short file
    # the lookback window reaches the import block regardless of whether
    # the imported crypto type is used by this declaration at all.  Crypto
    # references in the call itself (from the match onward) still count.
    # The mask starts at the window's line start so a window that begins
    # mid-import-line still sees the whole line.
    window_start = max(0, m.start() - 120)
    line_start = comment_mask.rfind("\n", 0, window_start) + 1
    head = comment_mask[line_start:m.start()]
    masked_head = re.sub(
        r"(?m)^[ \t]*import[ \t]+[^\n]*",
        lambda mm: " " * len(mm.group(0)),
        head,
    )
    lookback = masked_head[window_start - line_start:]
    stmt = lookback + comment_mask[m.start():min(len(comment_mask), end)]
    if _text_has_datastore_crypto(stmt):
        return True
    if encrypted_serializers:
        for s_name in encrypted_serializers:
            if re.search(rf'\b{re.escape(s_name)}\b', stmt):
                return True
    return False


def _method_window(text: str, pos: int, *, back: int = 800, forward: int = 3500) -> tuple[int, int]:
    """Return bounded [start, end] offsets limited to the enclosing method."""
    w_start = max(0, pos - back)
    last_boundary = None
    for bm in _METHOD_BOUNDARY_RE.finditer(text, w_start, pos):
        last_boundary = bm.start()
    if last_boundary is not None:
        w_start = last_boundary
    w_end = min(len(text), pos + forward)
    if pos + 10 < w_end:
        bm = _METHOD_BOUNDARY_RE.search(text, pos + 10, w_end)
        if bm:
            w_end = bm.start()
    return w_start, w_end


def _builder_var_assignment(prefix: str) -> str | None:
    """Variable name from a trailing ``var = [new] qualified.`` assignment prefix.

    Linear backward scan of the assignment tail (qualified-name segments,
    optional ``new``, the ``=``), then a forward scan of the region since the
    previous ``=`` for the declared name. The region scan mirrors the
    ``var [: type] =`` shape: an identifier followed only by whitespace and
    then ``=`` or a ``: type`` annotation (which may span lines).
    """
    n = len(prefix)

    def skip_ws_back(j: int) -> int:
        while j > 0 and prefix[j - 1].isspace():
            j -= 1
        return j

    def token_start_back(j: int) -> int | None:
        k = j
        while k > 0:
            ch = prefix[k - 1]
            if ch == "_" or "0" <= ch <= "9" or "A" <= ch <= "Z" or "a" <= ch <= "z":
                k -= 1
            else:
                break
        return k if k < j else None

    def ident_start(ch: str) -> bool:
        return ch == "_" or "A" <= ch <= "Z" or "a" <= ch <= "z"

    def ident_char(ch: str) -> bool:
        return ident_start(ch) or "0" <= ch <= "9"

    i = skip_ws_back(n)
    if i <= 0:
        return None
    if prefix[i - 1] == ".":
        while True:
            if i <= 0 or prefix[i - 1] != ".":
                return None
            i = skip_ws_back(i - 1)
            tok = token_start_back(i)
            if tok is None:
                return None
            i = skip_ws_back(tok)
            if i > 0 and prefix[i - 1] == ".":
                continue
            break
    if i >= 3 and prefix[i - 3:i] == "new" and i < n and prefix[i].isspace():
        i -= 3
    i = skip_ws_back(i)
    if i <= 0 or prefix[i - 1] != "=":
        return None
    eq = i - 1
    pos = prefix.rfind("=", 0, eq) + 1
    while pos < eq:
        if not ident_start(prefix[pos]):
            pos += 1
            continue
        end = pos + 1
        while end < eq and ident_char(prefix[end]):
            end += 1
        j = end
        while j < eq and prefix[j].isspace():
            j += 1
        if j >= eq:
            return prefix[pos:end]
        if prefix[j] == ":" and j + 1 < eq:
            return prefix[pos:end]
        pos = end
    return None


def _builder_lacks_config(text: str, match_start: int, required_re: re.Pattern[str]) -> bool:
    """Inspect a Builder invocation (single-statement or variable-split) for required configuration."""
    _, w_end = _method_window(text, match_start, back=0, forward=3500)
    stmt_end = text.find(";", match_start, w_end)
    single_limit = stmt_end if stmt_end != -1 else w_end
    build_re = re.compile(r'\.build\s*\(')
    m_build = build_re.search(text, match_start, single_limit)
    if m_build:
        return not bool(required_re.search(text, match_start, m_build.end()))

    # Split-statement variable assignment: Type b = new ...Builder(...); b.cfg(); b.build();
    w_start, _ = _method_window(text, match_start, back=4000, forward=0)
    stmt_start = max(
        text.rfind(";", w_start, match_start),
        text.rfind("{", w_start, match_start),
        text.rfind("}", w_start, match_start),
    )
    prefix = text[max(w_start, stmt_start + 1):match_start]
    var_name = _builder_var_assignment(prefix)
    if var_name is None:
        # Handle Kotlin scope blocks (.apply / .run / .also) on the builder expression.
        scope_end = text.find("\n\n", match_start, w_end)
        end_pos = scope_end if scope_end != -1 else w_end
        m_b = build_re.search(text, match_start, end_pos)
        if not m_b:
            return False
        return not bool(required_re.search(text, match_start, m_b.end()))

    m_var_build = re.search(
        rf'\b{re.escape(var_name)}\s*\.\s*build\s*\(',
        text[match_start:w_end],
    )
    if not m_var_build:
        return False
    return not bool(required_re.search(text, match_start, match_start + m_var_build.end()))


def _mmkv_lacks_crypt_key(text: str, m: re.Match) -> bool:
    """Return True when MMKV.defaultMMKV / mmkvWithID omits a non-null cryptKey."""
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0 or open_p >= len(text) or text[open_p] != "(":
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return False
    call = text[m.start():close_p]
    args = _split_top_level_args(text[open_p + 1:close_p])
    key_idx = 2 if "mmkvWithID" in call else 1
    if len(args) <= key_idx:
        return True
    crypt_arg = args[key_idx].strip()
    return crypt_arg in ("", "null", '""', "''")


def _clipboard_lacks_sensitive_flag(text: str, m: re.Match) -> bool:
    """Return True when a clipboard write lacks EXTRA_IS_SENSITIVE=true in scope."""
    w_start, w_end = _method_window(text, m.start(), back=700, forward=700)
    return not bool(_CLIPBOARD_SENSITIVE_FLAG_RE.search(text, w_start, w_end))


def _notification_exposes_sensitive(text: str, m: re.Match) -> bool:
    """Return True for VISIBILITY_PUBLIC or un-restricted builders with sensitive notification content."""
    if "VISIBILITY_PUBLIC" in m.group(0):
        w_start, w_end = _method_window(text, m.start(), back=600, forward=600)
        return bool(_NOTIF_SENSITIVE_TERM_RE.search(text[w_start:w_end]))
    w_start, w_end = _method_window(text, m.start(), back=200, forward=1200)
    window = text[w_start:w_end]
    if _NOTIF_PRIVATE_VIS_RE.search(window):
        return False
    return bool(_NOTIF_SENSITIVE_TERM_RE.search(window))


def _broadcast_risk_elevating(text: str, m: re.Match) -> bool:
    """Return True when a broadcast send keeps its baseline severity.

    Sticky/ordered/as-user variants always qualify; a plain send qualifies
    only when data actually leaves the app context: the intent argument
    itself carries extras (inline chain), the intent variable gains extras
    inside the enclosing method, or the intent originates from an untrusted
    read channel.  The contextless no-payload event notification is the
    benign majority and is demoted to info by the caller.
    """
    if any(v in m.group(0) for v in ("Sticky", "Ordered", "AsUser")):
        return True
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p == -1:
        return True
    close_p = _matching_paren(text, open_p) if text[open_p] == "(" else -1
    args = text[open_p + 1:close_p] if close_p != -1 else ""
    if not args.strip():
        return False
    if _BROADCAST_UNTRUSTED_READ_RE.search(args):
        return True
    if _BROADCAST_PUT_EXTRA_RE.search(args):
        return True
    cand = args.strip()
    # A ``this.<field>`` intent argument tracks the field name, mirroring the
    # receiver-strip in the static-IV validator: the extras/untrusted evidence
    # sits on the field, not on the enclosing object.
    if cand.startswith("this."):
        cand = cand[len("this."):]
    arg_m = _BROADCAST_SIMPLE_ARG_RE.search(cand)
    if arg_m is None:
        return False
    name = arg_m.group(0)
    # The window is bounded (2000 chars) and best-effort method-scoped: the
    # boundary recognizer keys on modifier-declared declarations, so a
    # package-private neighbour can leak into the window.  That leaks toward
    # promotion only when a same-named variable gains extras there.
    w_start, _ = _method_window(text, m.start(), back=2000, forward=0)
    window = text[w_start:m.start()]
    var_extras = re.compile(
        rf'\b{name}\s*(?:\?)?\.\s*(?:put[A-Za-z0-9_]*Extra|putExtras|replaceExtras|setExtras)\s*\('
    )
    if var_extras.search(window):
        return True
    var_untrusted = re.compile(
        rf'\b{name}\s*=[^=][^;\n]{{0,300}}?(?:{_BROADCAST_UNTRUSTED_READ_RE.pattern})'
    )
    return bool(var_untrusted.search(window))


_TAPJACKING_OBSCURED_GUARD_RE = re.compile(
    r'\bFLAG_WINDOW_IS_OBSCURED\b|\bFLAG_WINDOW_IS_PARTIALLY_OBSCURED\b'
    r'|super\s*\.\s*onFilterTouchEventForSecurity\s*\('
)
_TAPJACKING_RETURN_TRUE_RE = re.compile(r'\breturn\s+true\s*;')
_INPUT_KEYBOARD_SAFE_RE = re.compile(
    r'\bTYPE_(?:TEXT|NUMBER)_VARIATION_(?:PASSWORD|VISIBLE_PASSWORD|WEB_PASSWORD)\b'
    r'|\bTYPE_TEXT_FLAG_NO_SUGGESTIONS\b'
)
_INPUT_KEYBOARD_UNSAFE_RE = re.compile(
    r'\bTYPE_(?:CLASS_TEXT|CLASS_NUMBER|TEXT_FLAG_AUTO_COMPLETE|TEXT_FLAG_AUTO_CORRECT)\b'
)
_HOSTNAME_GUARD_RE = re.compile(
    r'\bHostnameVerifier\b|\.verify\s*\(|setEndpointIdentificationAlgorithm\s*\(|"HTTPS"'
)
_SERVICE_EXPLICIT_GUARD_RE = re.compile(
    r'\.(?:setPackage|setComponent|setClass|setClassName)\s*\('
)
_DEEPLINK_SINK_RE = re.compile(
    r'\.(?:loadUrl|evaluateJavascript|rawQuery|execSQL|openFileOutput)\s*\('
    r'|\bstartActivity(?:ForResult)?\s*\('
    r'|new\s+File\s*\('
    r'|Intent\s*\.\s*parseUri\s*\('
)
_DEEPLINK_VALIDATE_RE = re.compile(
    r'\.(?:getScheme|getHost|getAuthority)\s*\(\s*\)'
    r'|\.startsWith\s*\(\s*"https://"'
)
_STRICTMODE_LEAK_RE = re.compile(r'\.penaltyLog\s*\(|StrictMode\s*\.\s*enableDefaults\s*\(')
_STRICTMODE_DEBUG_GUARD_RE = re.compile(
    r'\bBuildConfig\s*\.\s*DEBUG\b|\bFLAG_DEBUGGABLE\b'
)


def _tapjacking_callback_bypasses(text: str, m: re.Match) -> bool:
    """Return True when onFilterTouchEventForSecurity overrides and unconditionally returns true."""
    if "onFilterTouchEventForSecurity" not in m.group(0):
        return True
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0:
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return False
    tail = text[close_p + 1:min(len(text), close_p + 120)]
    brace_rel = -1
    for idx, ch in enumerate(tail):
        if ch == ";":
            return False
        if ch == "{":
            brace_rel = idx
            break
    if brace_rel == -1:
        return False
    brace_start = close_p + 1 + brace_rel
    brace_end = _matching_brace(text, brace_start)
    if brace_end == -1:
        return False
    body = text[brace_start + 1:brace_end]
    if _TAPJACKING_OBSCURED_GUARD_RE.search(body):
        return False
    return bool(_TAPJACKING_RETURN_TRUE_RE.search(body))


def _input_lacks_keyboard_cache_suppression(text: str, m: re.Match) -> bool:
    """Return True when a sensitive input sets text/number inputType without password/no-suggestions flags."""
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0:
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return False
    arg_expr = text[open_p + 1:close_p]
    if _INPUT_KEYBOARD_SAFE_RE.search(arg_expr):
        return False
    if not _INPUT_KEYBOARD_UNSAFE_RE.search(arg_expr):
        return False
    w_start, w_end = _method_window(text, m.start(), back=250, forward=200)
    return bool(_INPUT_SENSITIVE_RE.search(_normalize_ident_words(text[w_start:w_end])))


def _autofill_blocked_on_credential(text: str, m: re.Match) -> bool:
    """Return True when autofill is blocked on a reusable credential field (ignoring OTP/PIN/CVV)."""
    stmt_start = max(
        text.rfind(";", 0, m.start()),
        text.rfind("{", 0, m.start()),
        text.rfind("}", 0, m.start()),
        text.rfind("\n", 0, m.start()),
    ) + 1
    line_end = text.find("\n", m.end())
    stmt = _normalize_ident_words(
        text[stmt_start:min(len(text), (line_end if line_end > 0 else len(text)))]
    )
    if _AUTOFILL_TRANSIENT_RE.search(stmt):
        return False
    if _AUTOFILL_CREDENTIAL_RE.search(stmt):
        return True
    w_start, w_end = _method_window(text, m.start(), back=250, forward=200)
    window = _normalize_ident_words(text[w_start:w_end])
    return bool(_AUTOFILL_CREDENTIAL_RE.search(window) and not _AUTOFILL_TRANSIENT_RE.search(window))


def _signature_verify_unchecked(text: str, m: re.Match) -> bool:
    """Return True for Signature.getInstance weak algs or unchecked Signature.verify() calls."""
    if "getInstance" in m.group(0):
        return True
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0:
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return False
    args = _split_top_level_args(text[open_p + 1:close_p])
    # HostnameVerifier.verify(host, session) takes 2 args; Signature.verify takes 1 or 3 args.
    if len(args) not in (1, 3):
        return False
    m_recv = re.match(r'^\s*(?:this\s*\.\s*)?([A-Za-z_]\w*)\s*\.\s*verify\b', m.group(0))
    if not m_recv:
        return False
    recv = re.escape(m_recv.group(1))
    w_start, w_end = _method_window(text, m.start(), back=600, forward=200)
    window = text[w_start:w_end]
    # Require receiver-level Signature affinity (type declaration/field, getInstance
    # assignment, or initVerify/update call) so unrelated helper.verify(token) calls
    # in the same method as a Signature object do not false-positive.
    recv_sig_re = re.compile(
        rf'\bSignature\s+(?:\w+\s*,\s*)*{recv}\b'
        rf'|\b{recv}\s*:\s*(?:java\.security\.)?Signature\b'
        rf'|\b{recv}\s*=\s*[^;\n]{{0,60}}\bSignature\s*\.\s*getInstance\b'
        rf'|\b{recv}\s*\.\s*(?:initVerify|update)\s*\('
    )
    return bool(recv_sig_re.search(window) or recv_sig_re.search(text))


def _sslsocket_missing_hostname_verify(text: str, m: re.Match) -> bool:
    """Return True when raw SSLSocket creation lacks HostnameVerifier or HTTPS endpoint identification."""
    w_start, w_end = _method_window(text, m.start(), back=300, forward=900)
    return not bool(_HOSTNAME_GUARD_RE.search(text[w_start:w_end]))


def _implicit_service_lacks_target(text: str, m: re.Match) -> bool:
    """Return True when implicit service Intent lacks setPackage/setComponent."""
    open_p = text.find("(", m.start(), m.end() + 1)
    close_p = _matching_paren(text, open_p) if open_p >= 0 else -1
    tail = text[m.start():close_p + 1 if close_p != -1 else m.end() + 160]
    return not bool(_SERVICE_EXPLICIT_GUARD_RE.search(tail))


def _deeplink_unvalidated_sink(text: str, m: re.Match) -> bool:
    """Return True when getIntent().getData() flows into a dangerous sink without scheme/host check."""
    w_start, w_end = _method_window(text, m.start(), back=150, forward=1000)
    window = text[w_start:w_end]
    if not _DEEPLINK_SINK_RE.search(window):
        return False
    return not bool(_DEEPLINK_VALIDATE_RE.search(window))


def _strictmode_unguarded(text: str, m: re.Match) -> bool:
    """Return True when StrictMode penaltyLog/enableDefaults runs outside BuildConfig.DEBUG."""
    w_start, w_end = _method_window(text, m.start(), back=400, forward=450)
    window = text[w_start:w_end]
    if not _STRICTMODE_LEAK_RE.search(window):
        return False
    return not bool(_STRICTMODE_DEBUG_GUARD_RE.search(window))


_KOTLIN_INTERP_RE = re.compile(r'(?<!\\)\$\{?[A-Za-z_]')


def _sqli_concat_has_variable(text: str, plus_end: int, *, is_kt: bool = False) -> bool:
    """Return True when a SQL ``+`` concatenation chain includes a non-literal expression."""
    i = plus_end
    n = len(text)
    while i < n:
        while i < n and text[i].isspace():
            i += 1
        if i >= n:
            return True
        if text[i] != '"':
            return True
        i += 1
        lit_start = i
        while i < n:
            ch = text[i]
            if ch == '\\':
                i += 2
                continue
            if ch == '"':
                break
            i += 1
        if i >= n:
            return True
        if is_kt and _KOTLIN_INTERP_RE.search(text[lit_start:i]):
            return True
        i += 1
        while i < n and text[i].isspace():
            i += 1
        if i >= n or text[i] in (';', ',', ')'):
            return False
        if text[i] == '+':
            i += 1
            continue
        return True
    return False


def _var_assigned_flag(text: str, match_start: int, var_name: str, flag_pattern: str) -> bool:
    """Return True when ``var_name`` is assigned/updated with ``flag_pattern`` in scope or constant."""
    if not re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', var_name):
        return False
    w_start, _ = _method_window(text, match_start, back=4000, forward=0)
    local_prior = text[w_start:match_start]
    if re.search(rf'\b{re.escape(var_name)}\s*(?:\|=|=)[^\n;]*{flag_pattern}', local_prior):
        return True
    const_re = re.compile(
        rf'(?:\bfinal\s+int|\bconst\s+val|\bval)\s+{re.escape(var_name)}\s*=[^\n;]*{flag_pattern}'
    )
    return bool(const_re.search(text[:match_start]))


def _biometric_has_crypto_object(text: str, m: re.Match) -> bool:
    """Return True when ``BiometricPrompt.authenticate(...)`` receives a CryptoObject argument."""
    open_p = m.end() - 1
    if open_p < 0 or open_p >= len(text) or text[open_p] != "(":
        return False
    close_p = _matching_paren(text, open_p)
    arg_str = text[open_p + 1:close_p] if close_p != -1 else text[open_p + 1:open_p + 400]
    if re.search(r'\bCryptoObject\s*\(', arg_str):
        return True
    args = _split_top_level_args(arg_str)
    if len(args) < 2:
        return False
    w_start, _ = _method_window(text, open_p, back=2000, forward=0)
    prior = text[w_start:open_p]
    # Collect local variables and method parameters typed or constructed as CryptoObject.
    crypto_vars = set(
        re.findall(r'\bCryptoObject\s+([A-Za-z_][A-Za-z0-9_]*)\b', prior)
    )
    crypto_vars.update(
        re.findall(
            r'\b([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:[A-Za-z0-9_.]+\.)?CryptoObject\??\b',
            prior,
        )
    )
    crypto_vars.update(
        re.findall(
            r'\b(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[A-Za-z0-9_.]*CryptoObject\??)?\s*=\s*(?:BiometricPrompt\s*\.\s*)?CryptoObject\b',
            prior,
        )
    )
    # Include class fields typed as CryptoObject declared earlier in the file.
    prefix_fields = text[:w_start]
    crypto_vars.update(
        re.findall(
            r'(?m)^\s*(?:(?:private|protected|public|static|final|internal|lateinit)\s+)*(?:[A-Za-z0-9_.]+\.)?CryptoObject\??\s+([A-Za-z_][A-Za-z0-9_]*)\b',
            prefix_fields,
        )
    )
    crypto_vars.update(
        re.findall(
            r'(?m)^\s*(?:(?:private|protected|public|internal|lateinit)\s+)*(?:val|var)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*(?:[A-Za-z0-9_.]+\.)?CryptoObject\??\b',
            prefix_fields,
        )
    )
    for arg in args:
        token = arg.strip()
        if token.startswith("this."):
            token = token[5:].strip()
        token = token.rstrip("!").strip()
        if token in crypto_vars:
            return True
    return False


def _parcelable_extra_is_safe(comment_mask: str, m: re.Match) -> bool:
    """Return True when Parcelable/Serializable extra read uses Class<T> or SDK_INT>=33 branch."""
    open_p = comment_mask.find("(", m.end() - 1, m.end() + 1)
    if open_p < 0 or open_p >= len(comment_mask) or comment_mask[open_p] != "(":
        return False
    close_p = _matching_paren(comment_mask, open_p)
    arg_str = comment_mask[open_p + 1:close_p] if close_p != -1 else comment_mask[open_p + 1:open_p + 200]
    args = _split_top_level_args(arg_str)
    if len(args) >= 2:
        return True
    w_start, _ = _method_window(comment_mask, m.start(), back=700, forward=0)
    prior = comment_mask[w_start:m.start()]
    if re.search(r'SDK_INT\s*(?:>=\s*(?:33|Build\.VERSION_CODES\.TIRAMISU)|>\s*32)', prior) and re.search(
        r'get(?:Parcelable(?:Array(?:List)?)?|Serializable)Extra\s*(?:<[^>]+>\s*)?\([^;)]+,(?:[^;)]*(?:\.class|::class|clazz|Class))',
        prior,
    ):
        return True
    return False


def _receiver_has_export_flag(text: str, m: re.Match) -> bool:
    """Return True for LocalBroadcastManager or registerReceiver calls specifying an export flag."""
    open_p = m.end() - 1
    if open_p < 0 or open_p >= len(text) or text[open_p] != "(":
        return False
    if "LocalBroadcastManager" in text[max(0, m.start() - 120):m.start()]:
        return True
    close_p = _matching_paren(text, open_p)
    call_text = text[m.start():close_p + 1] if close_p != -1 else text[m.start():m.start() + 500]
    if re.search(r'\bRECEIVER_(?:NOT_)?EXPORTED\b', call_text):
        return True
    if close_p != -1:
        args = _split_top_level_args(text[open_p + 1:close_p])
        if len(args) >= 3:
            last_arg = args[-1].strip()
            if _var_assigned_flag(text, m.start(), last_arg, r'\bRECEIVER_(?:NOT_)?EXPORTED\b'):
                return True
    return False


_INTENT_VAR_PREFIX_RE = re.compile(
    r'(?:(?:final\s+)?[A-Za-z_][A-Za-z0-9_.<>?]*\s+|(?:val|var)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*$'
)


def _has_sanitized_intent_calls(snippet: str, *, var_name: str | None = None) -> bool:
    """Return True when ``snippet`` sets CATEGORY_BROWSABLE, null component, and null selector."""
    if var_name:
        v = rf'\b{re.escape(var_name)}\s*(?:\?\.|\.)\s*'
        browsable_re = rf'{v}addCategory\s*\([^)]*CATEGORY_BROWSABLE'
        comp_re = rf'{v}(?:setComponent\s*\(\s*null\s*\)|component\s*=\s*null)'
        sel_re = rf'{v}(?:setSelector\s*\(\s*null\s*\)|selector\s*=\s*null)'
    else:
        prefix = r'(?:\.|(?<![\w$]))'
        browsable_re = rf'{prefix}addCategory\s*\([^)]*CATEGORY_BROWSABLE'
        comp_re = rf'{prefix}(?:setComponent\s*\(\s*null\s*\)|component\s*=\s*null)'
        sel_re = rf'{prefix}(?:setSelector\s*\(\s*null\s*\)|selector\s*=\s*null)'
    return bool(
        re.search(browsable_re, snippet)
        and re.search(comp_re, snippet)
        and re.search(sel_re, snippet)
    )


def _intent_scheme_sanitized(text: str, m: re.Match) -> bool:
    """Return True when parsed intent:// Intent adds CATEGORY_BROWSABLE and clears component & selector."""
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0 or open_p >= len(text) or text[open_p] != "(":
        return False
    close_p = _matching_paren(text, open_p)
    call_end = close_p + 1 if close_p != -1 else m.end()

    w_start, w_end = _method_window(text, m.start(), back=300, forward=900)
    tail = text[call_end:w_end]
    apply_m = re.match(r'\s*(?:\?\.|\.)\s*apply\s*\{', tail)
    if apply_m:
        brace_start = call_end + apply_m.end() - 1
        brace_end = _matching_brace(text, brace_start)
        if brace_end != -1 and _has_sanitized_intent_calls(text[brace_start + 1:brace_end]):
            return True

    stmt_start = max(
        text.rfind(";", w_start, m.start()),
        text.rfind("{", w_start, m.start()),
        text.rfind("}", w_start, m.start()),
        text.rfind("\n", w_start, m.start()),
    )
    prefix = text[max(w_start, stmt_start + 1):m.start()]
    m_var = _INTENT_VAR_PREFIX_RE.search(prefix)
    if not m_var:
        return False
    var_name = m_var.group(1)

    after = text[call_end:w_end]
    # Ignore sanitization placed after launching the parsed Intent in the same method.
    launch_m = re.search(rf'\bstartActivity(?:ForResult)?\s*\([^;\n]*\b{re.escape(var_name)}\b', after)
    if launch_m:
        after = after[:launch_m.start()]

    if _has_sanitized_intent_calls(after, var_name=var_name):
        return True

    var_apply_m = re.search(rf'\b{re.escape(var_name)}\s*(?:\?\.|\.)\s*apply\s*\{{', after)
    if var_apply_m:
        vb_start = call_end + var_apply_m.end() - 1
        vb_end = _matching_brace(text, vb_start)
        if vb_end != -1:
            apply_body = text[vb_start + 1:vb_end]
            has_b = bool(
                re.search(rf'\b{re.escape(var_name)}\s*(?:\?\.|\.)\s*addCategory\s*\([^)]*CATEGORY_BROWSABLE', after)
                or re.search(r'(?:\.|(?<![\w$]))addCategory\s*\([^)]*CATEGORY_BROWSABLE', apply_body)
            )
            has_c = bool(
                re.search(rf'\b{re.escape(var_name)}\s*(?:\?\.|\.)\s*(?:setComponent\s*\(\s*null\s*\)|component\s*=\s*null)', after)
                or re.search(r'(?:\.|(?<![\w$]))(?:setComponent\s*\(\s*null\s*\)|component\s*=\s*null)', apply_body)
            )
            has_s = bool(
                re.search(rf'\b{re.escape(var_name)}\s*(?:\?\.|\.)\s*(?:setSelector\s*\(\s*null\s*\)|selector\s*=\s*null)', after)
                or re.search(r'(?:\.|(?<![\w$]))(?:setSelector\s*\(\s*null\s*\)|selector\s*=\s*null)', apply_body)
            )
            return has_b and has_c and has_s
    return False


def _httpauth_proceeds_inside_callback(text: str, m: re.Match) -> bool:
    """Return True when the matched ``proceed()`` occurs within ``onReceivedHttpAuthRequest``'s body."""
    open_p = text.find("(", m.start(), m.end() + 1)
    if open_p < 0 or open_p >= len(text) or text[open_p] != "(":
        return False
    close_p = _matching_paren(text, open_p)
    if close_p == -1:
        return True
    header_tail = text[close_p + 1:min(len(text), close_p + 200)]
    brace_rel = -1
    for idx, ch in enumerate(header_tail):
        if ch == ";":
            return False
        if ch == "=":
            _, w_end = _method_window(text, close_p + 1 + idx, back=0, forward=400)
            return m.end() <= w_end
        if ch == "{":
            brace_rel = idx
            break
    if brace_rel == -1:
        return False
    body_end = _matching_brace(text, close_p + 1 + brace_rel)
    if body_end == -1:
        return True
    return m.end() <= body_end + 1


_TEST_CODE_PATH_RE = re.compile(
    r"(?:^|/)(?:androidTest|test|tests|mock|mocks|fake|fakes|stub|stubs)(?:/|$)"
    r"|(?:Mock|Fake|Stub|Tests?)\.(?:java|kt)$",
    re.IGNORECASE,
)
_METADATA_LINE_RE = re.compile(r"^\s*@(?:kotlin\.)?Metadata\b")
_ESCAPE_SEQ_RE = re.compile(r"\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}")
_DYNAMIC_KEYSTORE_DERIVATION_RE = re.compile(
    r"\b(?:KeyAgreement|SecretKeyFactory|KeyGenerator|AndroidKeyStore|Cipher\.UNWRAP_MODE|PBKDF2|HKDF)\b"
)
_EPHEMERAL_KEY_ARG_RE = re.compile(
    r"^(?:derived|session|shared|ecdh|hkdf|pbkdf|unwrapped|decrypted|ephemeral|keystore|ks|peer|negotiated|wrapped)[A-Za-z0-9_]*$",
    re.IGNORECASE,
)


def _is_test_or_debug_path(rel: str) -> bool:
    """Return True when ``rel`` belongs to a test, mock, fake, or stub source file."""
    norm = str(rel or "").replace("\\", "/").lstrip("/")
    return bool(_TEST_CODE_PATH_RE.search(norm))


def _compile_pattern_list(patterns: object, label: str, flags: int = 0) -> list[re.Pattern[str]]:
    """Compile a list of regex strings, warning and skipping invalid entries."""
    compiled: list[re.Pattern[str]] = []
    if not isinstance(patterns, list):
        return compiled
    for raw in patterns:
        if not isinstance(raw, str) or not raw:
            continue
        try:
            compiled.append(re.compile(raw, flags))
        except re.error as exc:
            C.warn(f"ignoring invalid regex in {label} ({raw!r}): {exc}")
    return compiled


def _default_placeholder_patterns() -> list[str]:
    """Return the built-in placeholder regex list from ``default_config()``."""
    return list(
        C.default_config()
        .get("scan", {})
        .get("suppression", {})
        .get("placeholder_value_patterns", [])
    )


def _suppression_settings(cfg: dict) -> dict | None:
    """Compile ``scan.suppression`` settings once per scan, or return None when disabled."""
    raw = cfg.get("scan.suppression", None)
    if raw is None:
        return {
            "test_source_res": [_TEST_CODE_PATH_RE],
            "placeholder_res": _compile_pattern_list(
                _default_placeholder_patterns(), "scan.suppression.placeholder_value_patterns"
            ),
            "public_key_res": [],
        }
    if not isinstance(raw, dict):
        C.warn(f"scan.suppression expected mapping, got {type(raw).__name__}; disabling suppression")
        return None
    enabled = raw.get("enabled", True)
    if enabled is False:
        return None
    if enabled is not True:
        C.warn(f"scan.suppression.enabled expected boolean, got {type(enabled).__name__}; disabling suppression")
        return None
    test_pats = raw.get("test_source_patterns")
    if isinstance(test_pats, list):
        test_res = _compile_pattern_list(
            test_pats, "scan.suppression.test_source_patterns", flags=re.IGNORECASE
        )
    else:
        test_res = [_TEST_CODE_PATH_RE]
    ph_pats = raw.get("placeholder_value_patterns")
    if isinstance(ph_pats, list):
        ph_res = _compile_pattern_list(ph_pats, "scan.suppression.placeholder_value_patterns")
    else:
        ph_res = _compile_pattern_list(
            _default_placeholder_patterns(), "scan.suppression.placeholder_value_patterns"
        )
    pub_pats = raw.get("public_key_allowlist")
    pub_res = _compile_pattern_list(pub_pats, "scan.suppression.public_key_allowlist") if isinstance(pub_pats, list) else []
    return {
        "test_source_res": test_res,
        "placeholder_res": ph_res,
        "public_key_res": pub_res,
    }


def _is_quoted_literal(expr: str) -> bool:
    """Return True when ``expr`` is a single quoted string literal."""
    s = expr.strip()
    if len(s) < 2 or s[0] not in ('"', "'"):
        return False
    quote = s[0]
    i = 1
    n = len(s)
    while i < n:
        ch = s[i]
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == quote:
            return i == n - 1
        i += 1
    return False


def _classify_suppression_context(
    rel: str,
    key: str,
    value: str,
    sup_cfg: dict | None,
) -> dict[str, bool]:
    """Classify test-source, placeholder-value, and public-key suppression context."""
    if sup_cfg is None:
        return {"test_source": False, "placeholder": False, "public_key": False}
    norm_rel = str(rel or "").replace("\\", "/").lstrip("/")
    clean_key = str(key or "").strip().strip("'\"")
    clean_val = str(value or "").strip().strip("'\"")
    return {
        "test_source": any(rx.search(norm_rel) for rx in sup_cfg["test_source_res"]) if norm_rel else False,
        "placeholder": any(rx.search(clean_val) for rx in sup_cfg["placeholder_res"]) if clean_val else False,
        "public_key": any(rx.search(clean_key) for rx in sup_cfg["public_key_res"]) if clean_key else False,
    }


def _extract_first_arg(call_after_open: str) -> str:
    """Return the trimmed first argument expression from ``...args)``."""
    depth = 0
    in_quote = False
    quote_ch = ""
    chars: list[str] = []
    i = 0
    n = min(len(call_after_open), 250)
    while i < n:
        ch = call_after_open[i]
        if in_quote:
            chars.append(ch)
            if ch == "\\" and i + 1 < n:
                i += 1
                chars.append(call_after_open[i])
            elif ch == quote_ch:
                in_quote = False
        else:
            if ch in ('"', "'"):
                in_quote = True
                quote_ch = ch
                chars.append(ch)
            elif ch in ("(", "[", "{"):
                depth += 1
                chars.append(ch)
            elif ch in (")", "]", "}"):
                if depth == 0:
                    break
                depth -= 1
                chars.append(ch)
            elif ch == "," and depth == 0:
                break
            else:
                chars.append(ch)
        i += 1
    return "".join(chars).strip()


def _is_noisy_metadata_or_escaped_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if _METADATA_LINE_RE.match(stripped):
        return True
    esc_hits = _ESCAPE_SEQ_RE.findall(stripped)
    if esc_hits and (len("".join(esc_hits)) > max(12, len(stripped) * 0.30)):
        return True
    return False


def _clean_code_snippet(text: str, m_start: int, m_end: int) -> str:
    """Select a concise source snippet near ``m_start``, skipping decompiler ``@Metadata`` noise."""
    start = text.rfind("\n", 0, m_start) + 1
    end = text.find("\n", m_start)
    primary = (text[start:end if end > 0 else None] or "").strip()
    if not _is_noisy_metadata_or_escaped_line(primary):
        return primary[:300]
    lines = text.splitlines()
    line_idx = text.count("\n", 0, m_start)
    for offset in (1, 2, 3, 4, 5, 6, 7, 8, -1, -2, -3, -4):
        idx = line_idx + offset
        if 0 <= idx < len(lines):
            cand = lines[idx].strip()
            if cand and not cand.startswith(("//", "/*", "*")) and not _is_noisy_metadata_or_escaped_line(cand):
                return cand[:300]
    return primary[:300]


def _max_source_file_bytes(cfg: C.Config | dict | None = None) -> int:
    """Effective per-file byte cap for decompiled source reads.

    Reads ``scan.max_source_file_bytes`` (default 2 MiB).  Only a real
    integer at least 1 is honoured: a bool, a float, a string or a value
    below 1 falls back to the default with a warning, mirroring the type
    checks ``common.validate_config`` applies to the same key.
    """
    c = C.as_config(cfg)
    scan_cfg = c.get("scan") if isinstance(c, dict) else {}
    if not isinstance(scan_cfg, dict):
        scan_cfg = {}
    raw = scan_cfg.get("max_source_file_bytes", _SOURCE_FILE_BYTES_DEFAULT)
    if isinstance(raw, bool) or not isinstance(raw, int):
        C.warn(
            "invalid scan.max_source_file_bytes in config; using default 2097152")
        return _SOURCE_FILE_BYTES_DEFAULT
    if raw < 1:
        C.warn("scan.max_source_file_bytes must be at least 1; using default 2097152")
        return _SOURCE_FILE_BYTES_DEFAULT
    return raw


def _record_source_skips(coverage: dict | None, skipped: list[str],
                         max_file_bytes: int, engine: str) -> None:
    """Record oversized-source skips in the stage coverage block.

    Mirrors the native-scan skip vocabulary: a count and the effective cap are
    stated even when zero so a reader never has to wonder, while the bounded
    path list and the human-readable note appear only when a skip actually
    happened.  A skipped file is a named gap, never a silent
    "scanned, nothing found".
    """
    if not isinstance(coverage, dict):
        return
    coverage["source_files_skipped_cap"] = int(
        coverage.get("source_files_skipped_cap", 0)) + len(skipped)
    coverage["source_max_file_bytes"] = max_file_bytes
    if not skipped:
        return
    shown = skipped[:_SKIPPED_LIST_CAP]
    truncated = len(skipped) > len(shown)
    coverage["skipped_oversized_files"] = (
        list(coverage.get("skipped_oversized_files") or []) + shown)
    if truncated:
        coverage["skipped_oversized_files_truncated"] = True
    coverage.setdefault("notes", []).append(
        f"{engine} skipped {len(skipped)} oversized source file(s) "
        f"(> {max_file_bytes} bytes cap): {', '.join(shown)}"
        + (", …" if truncated else "")
    )


def scan_code(src: Path, target_sdk: int | None = None,
              app_package: str = "",
              include_sdk_sources: bool | None = None,
              cfg: C.Config | dict | None = None,
              webview_model: dict | None = None,
              coverage: dict | None = None,
              deadline: C.StageDeadline | None = None) -> list[RM.Finding]:
    if not src.exists():
        return []
    c = _effective_cfg(cfg)
    if include_sdk_sources is None:
        include_sdk_sources = C.config_bool(c, "scan.include_sdk_scan", False)
    skip = c.get("scan.skip_thirdparty_paths", [])
    # Opt-in taint engine (scan.taint_analysis): settings are read once; a
    # disabled or malformed section yields None and the scan below stays pure
    # regex, byte-for-byte unchanged.  The import is local because
    # static_flows imports this module at its own module level.
    taint_cfg: dict | None = None
    taint_failed = False
    if c.get("scan.taint_analysis.enabled", False) is True:
        try:
            from . import static_flows as SF
            taint_cfg = SF.taint_engine_settings(c)
        except Exception as exc:
            C.warn(f"taint analysis disabled for this scan ({type(exc).__name__}: {exc})")
            taint_cfg = None
    sup_cfg = _suppression_settings(c)
    findings: list[RM.Finding] = []
    files = sorted(p for p in src.rglob("*") if p.is_file() and p.suffix in (".java", ".kt"))
    C.log(f"scanning {len(files)} decompiled sources with {len(RC.COMPILED)} rules")
    encrypted_serializers: set[str] = set()
    file_texts: list[tuple[Path, str, str, str, str, str, bool]] = []
    max_file_bytes = _max_source_file_bytes(c)
    skipped_oversized: list[str] = []
    for f in files:
        # The stage deadline is checked between units: a spent budget stops
        # new files from being read, and the coverage sink records the cut.
        if deadline is not None and deadline.expired():
            if isinstance(coverage, dict):
                coverage.setdefault("interrupted", (
                    "stage deadline exceeded while reading decompiled sources "
                    f"({len(file_texts)}/{len(files)} files collected)"))
            break
        rel = str(f.relative_to(src))
        origin, sdk_pkg = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform":
            continue
        if origin == "sdk" and not include_sdk_sources:
            continue
        # Stat before read: a machine-generated file above the per-file cap is
        # skipped and recorded rather than read whole, so one huge file cannot
        # consume the stage budget and starve the remaining scan.
        try:
            f_size = f.stat().st_size
        except OSError:
            f_size = None
        if f_size is not None and f_size > max_file_bytes:
            C.log(f"skipping source {rel}: size {f_size} exceeds {max_file_bytes} bytes cap")
            skipped_oversized.append(rel)
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        comment_mask = _strip_comments_preserve_lines(text)
        is_kt_source = (
            (f.suffix == ".kt")
            or ("compiled from: " in text and ".kt" in text)
            or ("@kotlin.Metadata" in text or "@Metadata" in text)
        )
        file_texts.append((f, rel, origin, sdk_pkg, text, comment_mask, is_kt_source))
        if "Serializer" in comment_mask:
            # Serializer-level attribution: a serializer counts as encrypted
            # only when crypto evidence sits in its own declaration (preamble
            # plus body), never because the file mentions Tink/Keystore
            # somewhere else.
            for sm in _DATASTORE_SERIALIZER_DECL_RE.finditer(comment_mask):
                if _serializer_decl_has_crypto(comment_mask, sm):
                    encrypted_serializers.add(sm.group(1))

    _record_source_skips(coverage, skipped_oversized, max_file_bytes, engine="code scan")

    # Precompute WebView trust-boundary model when any file references WebView
    # APIs so WEB-CONTENT-ACCESS can inspect untrusted loads accurately even for
    # direct scan_code() callers (where webview_model starts as None).
    if webview_model is None and any(
        "WebView" in t or "loadUrl" in t or "loadData" in t or "setAllowContentAccess" in t
        for _, _, _, _, t, _, _ in file_texts
    ):
        webview_model = analyze_webview_surfaces(
            src,
            app_package=app_package,
            extra_skip=list(skip or []),
            include_sdk_sources=bool(include_sdk_sources),
        )
    content_access_seen_sites: set[tuple[str, int]] = set()

    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    started = time.monotonic()
    last_hb = started
    total_files = len(file_texts)
    for file_idx, (f, rel, origin, sdk_pkg, text, comment_mask, is_kt_source) in enumerate(file_texts, 1):
        # Same between-units cancellation for the rule pass: files scanned so
        # far keep their findings, the rest are named in the coverage sink.
        if deadline is not None and deadline.expired():
            if isinstance(coverage, dict):
                coverage.setdefault("interrupted", (
                    "stage deadline exceeded while scanning decompiled sources "
                    f"({file_idx - 1}/{total_files} files scanned)"))
            break
        now = time.monotonic()
        if now - last_hb >= 30.0:
            C.info(
                f"still scanning decompiled sources ({file_idx}/{total_files} files, "
                f"{max(1, int(round(now - started)))}s elapsed)"
            )
            last_hb = now
        ctx_idx: _JavaKotlinContextIndex | None = None
        blanked_text: str | None = None
        iv_scope_cache: dict[tuple[str, int, int], list[SAST.Assignment]] = {}
        iv_scope_index: SAST.ScopeIndex | None = None
        taint_scope_index: SAST.ScopeIndex | None = None
        file_is_test_source = (
            origin == "app"
            and sup_cfg is not None
            and _classify_suppression_context(rel, "", "", sup_cfg)["test_source"]
        )
        for entry in RC.COMPILED:
            min_sdk = entry.get("min_target_sdk")
            if min_sdk and target_sdk and target_sdk < min_sdk:
                # The rule only describes a defect on newer platforms; the
                # manifest's targetSdkVersion makes that decision, not a guess.
                continue
            glob_pat = entry.get("glob", "*")
            if glob_pat == "*.kt":
                if not is_kt_source:
                    continue
            elif glob_pat not in ("*", f"*{f.suffix}", f.suffix.lstrip(".")) and f.name != glob_pat:
                if not (glob_pat == "*.java" and f.suffix == ".kt"):
                    continue
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                in_comment = not comment_mask[m.start():m.end()].strip()
                if in_comment and rule_id in RC.POSITIVE:
                    continue
                sev = entry["severity"]
                context_bucket = ""
                key = None
                c_conf = ""

                if rule_id == "NET-TRUST-ALL":
                    if in_comment:
                        continue
                    if blanked_text is None:
                        blanked_text = _blank_comments_and_strings(text)
                    if not _is_trust_all_match(text, comment_mask, blanked_text, m):
                        continue

                elif rule_id == "NET-HOSTNAME":
                    if in_comment:
                        continue
                    if blanked_text is None:
                        blanked_text = _blank_comments_and_strings(text)
                    if not _is_net_hostname_match(text, comment_mask, blanked_text, m):
                        continue

                elif rule_id == "CRYPTO-STATICIV":
                    if in_comment:
                        continue
                    if blanked_text is None:
                        blanked_text = _blank_comments_and_strings(text)
                    if iv_scope_index is None and "{" in blanked_text:
                        iv_scope_index = SAST.build_scope_index(text, preblanked=blanked_text)
                    if not _is_static_iv_match(
                        text, comment_mask, blanked_text, m,
                        scope_cache=iv_scope_cache, scope_index=iv_scope_index,
                    ):
                        continue

                elif rule_id == "STORE-PLAINTEXT":
                    matched_str = m.group(0)
                    if _STORE_DATASTORE_MATCH_RE.match(matched_str):
                        if in_comment or _datastore_has_encryption(comment_mask, m, encrypted_serializers):
                            continue
                    else:
                        key = next((g for g in (m.groups() if m.lastindex else ()) if g is not None), None)
                        if not key:
                            q_m = re.search(r'"([^"]*)"', matched_str)
                            key = q_m.group(1) if q_m else ""
                        if key and sup_cfg is not None:
                            if _classify_suppression_context(rel, key, "", sup_cfg)["public_key"]:
                                continue
                        if "PreferencesKey" in matched_str:
                            if (
                                not key
                                or _PREF_KEY_SUFFIX_NOISE_RE.search(key)
                                or not _PREF_KEY_SENSITIVE_WORD_RE.search(key)
                            ):
                                continue
                        elif matched_str.startswith(".putString"):
                            arg2 = _extract_second_arg(comment_mask[m.end():m.end() + 1000])
                            if arg2 and _is_store_plaintext_metric_val(arg2):
                                continue
                            if (
                                arg2
                                and sup_cfg is not None
                                and _is_quoted_literal(arg2)
                                and _classify_suppression_context(rel, "", arg2, sup_cfg)["placeholder"]
                            ):
                                sev = "info"
                                c_conf = "potential"
                                context_bucket = "placeholder"

                elif rule_id == "STORE-ENCRYPTED-DATASTORE":
                    if not _datastore_has_encryption(comment_mask, m, encrypted_serializers):
                        continue

                elif rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end].lower()
                    if any(kw in window for kw in CRYPTO_LEGACY_NON_SECURITY_KEYWORDS):
                        context_bucket = "non_security_likely"
                        sev = "info"
                    else:
                        context_bucket = "unclassified"
                        sev = "medium"

                elif rule_id == "SECRET-ASSIGN":
                    key = m.group(1) if m.lastindex and m.lastindex >= 1 else ""
                    candidate = m.group(2) if m.lastindex and m.lastindex >= 2 else ""
                    # A value captured between two escaped quotes inside one
                    # string literal ("password=\"+getUserInput()+\"") is a
                    # concatenation middle fragment, not a hardcoded
                    # credential: both ends sit at a `+` seam.  A leading or
                    # trailing `+` alone (or parentheses, which real
                    # passwords contain) is not enough to reject.
                    if candidate.startswith("+") and candidate.endswith("+"):
                        continue
                    sup_ctx = _classify_suppression_context(rel, key, candidate, sup_cfg)
                    if sup_ctx["public_key"]:
                        continue
                    min_ent, min_len, _, _ = _get_secrets_config(c)
                    kind, c_sev, c_conf, reason = secrets.classify(
                        candidate, key_hint=key, min_entropy=min_ent, min_length=min_len
                    )
                    # secrets.classify hard-drops its own exact filler list
                    # (non_secret); scan.suppression downgrades remaining
                    # configured placeholder patterns to info/potential.
                    if kind == "non_secret":
                        continue
                    if kind == "public_client_key":
                        sev = "info"
                        context_bucket = "public_client_key"
                    elif sup_ctx["placeholder"]:
                        sev = "info"
                        c_conf = "potential"
                        context_bucket = "placeholder"
                    else:
                        sev = c_sev
                        context_bucket = "credential"

                elif rule_id == "IPC-PROVIDER-OPENFILE":
                    w_end = min(len(comment_mask), m.end() + 400)
                    window = comment_mask[m.start():w_end]
                    if any(safe in window for safe in ("canonicalPath", "getCanonicalPath", "normalize", "startsWith")):
                        continue

                elif rule_id == "CODE-ZIP-SLIP":
                    w_end = min(len(comment_mask), m.end() + 400)
                    window = comment_mask[m.start():w_end]
                    if any(safe in window for safe in ("canonicalPath", "getCanonicalPath", "normalize", "startsWith")):
                        continue

                elif rule_id == "CRYPTO-TIMING-COMPARE":
                    after_match = comment_mask[m.end():min(len(comment_mask), m.end() + 30)]
                    if re.match(r'\s*(?:==|!=)\s*null\b', after_match):
                        continue

                elif rule_id == "PRIV-BROADCAST":
                    w_start = max(0, m.start() - 120)
                    window = comment_mask[w_start:m.start()]
                    if "LocalBroadcastManager" in window:
                        continue
                    if not _broadcast_risk_elevating(comment_mask, m):
                        # Plain no-payload notification: keep the hit visible
                        # as an informational surface signal, not a defect.
                        sev = "info"
                        c_conf = "potential"
                        context_bucket = "broadcast_no_payload"

                elif rule_id in ("IPC-PENDING-BUILDER", "IPC-PENDING-MUTABLE"):
                    open_p = comment_mask.find("(", m.start(), m.end() + 1)
                    close_p = (
                        _matching_paren(comment_mask, open_p)
                        if (open_p != -1 and comment_mask[open_p] == "(")
                        else -1
                    )
                    call_expr = comment_mask[m.start():close_p + 1] if close_p != -1 else m.group(0)
                    if "FLAG_IMMUTABLE" in call_expr:
                        continue
                    call_args = _split_top_level_args(comment_mask[open_p + 1:close_p]) if close_p != -1 else []
                    flags_arg = call_args[3].strip() if len(call_args) >= 4 else ""
                    if _var_assigned_flag(comment_mask, m.start(), flags_arg, r'\bFLAG_IMMUTABLE\b'):
                        continue
                    is_builder_call = bool(
                        _PENDING_BUILDER_CALL_RE.match(call_expr)
                        and _PENDING_VAR_FLAG_RE.search(flags_arg)
                    )
                    if rule_id == "IPC-PENDING-MUTABLE" and is_builder_call and _PENDING_BUILDER_RULE_RE.match(comment_mask, m.start()):
                        continue
                    if rule_id == "IPC-PENDING-BUILDER" and not is_builder_call:
                        continue

                elif rule_id == "AUTH-BIOMETRIC-NO-CRYPTO":
                    if _biometric_has_crypto_object(comment_mask, m):
                        continue

                elif rule_id == "IPC-RECEIVER-UNEXPORTED":
                    if _receiver_has_export_flag(comment_mask, m):
                        continue

                elif rule_id == "IPC-UNTYPED-PARCELABLE":
                    if in_comment or _parcelable_extra_is_safe(comment_mask, m):
                        continue

                elif rule_id == "STORE-SQLI":
                    if m.group(0).rstrip().endswith("+"):
                        if not _sqli_concat_has_variable(comment_mask, m.end(), is_kt=is_kt_source):
                            continue
                    elif not is_kt_source:
                        continue

                elif rule_id == "WEB-INTENT-SCHEME":
                    if _intent_scheme_sanitized(comment_mask, m):
                        continue

                elif rule_id == "WEB-HTTPAUTH-PROCEED":
                    if not in_comment and not _httpauth_proceeds_inside_callback(comment_mask, m):
                        continue

                elif rule_id == "STORE-PLAINTEXT-DB":
                    # Only SQLCipher evidence near the call site encrypts this
                    # database; an unrelated reference elsewhere in the file
                    # must not suppress the plaintext finding.
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end]
                    if any(sqlc in window for sqlc in ("net.sqlcipher", "SQLiteDatabase.loadLibs", "SQLCipher")):
                        continue

                elif rule_id in ("CRYPTO-KEYSTORE-NO-AUTH", "CRYPTO-KEY-PROTECTION"):
                    if not _builder_lacks_config(comment_mask, m.start(), _USER_AUTH_TRUE_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-REALM":
                    if not _builder_lacks_config(comment_mask, m.start(), _REALM_ENC_KEY_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-ROOM":
                    if not _builder_lacks_config(comment_mask, m.start(), _ROOM_HELPER_FACTORY_RE):
                        continue

                elif rule_id == "STORE-UNENCRYPTED-MMKV":
                    if not _mmkv_lacks_crypt_key(comment_mask, m):
                        continue

                elif rule_id == "PRIV-CLIPBOARD-SENSITIVE":
                    if not _clipboard_lacks_sensitive_flag(comment_mask, m):
                        continue

                elif rule_id == "PLAT-NOTIFICATION-VISIBILITY":
                    if not _notification_exposes_sensitive(comment_mask, m):
                        continue

                elif rule_id == "WEB-EVALUATE-JS":
                    if in_comment:
                        continue
                    is_dyn_js, is_tainted_js = _evaluate_js_sink_details(
                        comment_mask, m, is_kt=is_kt_source,
                    )
                    if not is_dyn_js:
                        continue
                    c_conf = "likely" if is_tainted_js else "potential"

                elif rule_id == "WEB-CONTENT-ACCESS":
                    if in_comment:
                        continue
                    matched_str = m.group(0)
                    is_explicit_true = "setAllowContentAccess" in matched_str
                    surface = _webview_surface_for(webview_model, rel, comment_mask, text, m.start())
                    if is_explicit_true:
                        # Suppression is per enclosing class: one class's
                        # setAllowContentAccess(false) must not silence
                        # another class's hits in the same file.
                        if surface and not surface.get("content_access_exposed"):
                            continue
                    else:
                        if not surface or not surface.get("content_access_exposed"):
                            continue
                        line_here = text.count("\n", 0, m.start()) + 1
                        untrusted_here = any(
                            ld.get("line") == line_here and ld.get("origin_class") in _WV_UNTRUSTED_ORIGINS
                            for ld in (surface.get("loads") or [])
                        )
                        if not untrusted_here or (rel, line_here) in content_access_seen_sites:
                            continue
                        content_access_seen_sites.add((rel, line_here))

                elif rule_id in (
                    "PLAT-SCREEN-CAPTURE-DISABLED",
                    "PLAT-TAPJACKING-DISABLED",
                    "PLAT-KEYBOARD-CACHE",
                    "AUTH-AUTOFILL-BLOCKED",
                    "CRYPTO-SIGNATURE-WEAK",
                    "NET-SSLSOCKET-NO-HOSTNAME",
                    "IPC-IMPLICIT-SERVICE-INTENT",
                    "PLAT-DEEPLINK-UNVALIDATED",
                    "CODE-STRICTMODE-LEAK",
                ):
                    if in_comment:
                        continue
                    if rule_id == "PLAT-TAPJACKING-DISABLED" and not _tapjacking_callback_bypasses(comment_mask, m):
                        continue
                    elif rule_id == "PLAT-KEYBOARD-CACHE" and not _input_lacks_keyboard_cache_suppression(comment_mask, m):
                        continue
                    elif rule_id == "AUTH-AUTOFILL-BLOCKED" and not _autofill_blocked_on_credential(comment_mask, m):
                        continue
                    elif rule_id == "CRYPTO-SIGNATURE-WEAK" and not _signature_verify_unchecked(comment_mask, m):
                        continue
                    elif rule_id == "NET-SSLSOCKET-NO-HOSTNAME" and not _sslsocket_missing_hostname_verify(comment_mask, m):
                        continue
                    elif rule_id == "IPC-IMPLICIT-SERVICE-INTENT" and not _implicit_service_lacks_target(comment_mask, m):
                        continue
                    elif rule_id == "PLAT-DEEPLINK-UNVALIDATED" and not _deeplink_unvalidated_sink(comment_mask, m):
                        continue
                    elif rule_id == "CODE-STRICTMODE-LEAK" and not _strictmode_unguarded(comment_mask, m):
                        continue

                elif rule_id == "CRYPTO-KEYSTORE":
                    first_arg = _extract_first_arg(comment_mask[m.end():m.end() + 260])
                    arg_name = first_arg.strip() if first_arg else ""
                    is_literal_key = bool(first_arg and (first_arg.lstrip().startswith('"') or ".getBytes(" in first_arg))
                    if not is_literal_key:
                        w_start_ks, _ = _method_window(comment_mask, m.start(), back=1200, forward=0)
                        w_win_ks = comment_mask[w_start_ks:m.start()]
                        if arg_name and _EPHEMERAL_KEY_ARG_RE.match(arg_name):
                            if blanked_text is None:
                                blanked_text = _blank_comments_and_strings(text)
                            if iv_scope_index is None and "{" in blanked_text:
                                iv_scope_index = SAST.build_scope_index(text, preblanked=blanked_text)
                            lit_init_re = re.compile(
                                rf"(?:(?<![.\w])|(?<=\bthis\.)){re.escape(arg_name)}(?:\s*:\s*[A-Za-z0-9_.<>?]+)?\s*=\s*"
                                r'(?:"(?:[^"\\]|\\.)*"\s*\.\s*(?:getBytes|toByteArray)\s*\(|new\s+byte\s*\[\s*\]\s*\{|byteArrayOf\s*\()'
                            )
                            ks_chain = SAST.extract_enclosing_method_chain(
                                text, m.start(), premasked=comment_mask, preblanked=blanked_text, scope_index=iv_scope_index,
                            )
                            if ks_chain:
                                is_lit_hit = any(
                                    lit_init_re.search(comment_mask, sp.body_start, m.start())
                                    for sp in ks_chain
                                    if sp.body_start < m.start()
                                )
                            else:
                                is_lit_hit = bool(lit_init_re.search(w_win_ks))
                            ks_in_overflow = iv_scope_index is not None and any(
                                ov_lo <= m.start() <= ov_hi
                                for ov_lo, ov_hi in iv_scope_index.overflow_regions
                            )
                            if not is_lit_hit and iv_scope_index is not None and not ks_in_overflow:
                                cls_matches = [
                                    f for f in iv_scope_index.classes
                                    if f.open_pos < m.start() <= f.close_pos
                                ]
                                if cls_matches:
                                    cls_f = max(cls_matches, key=lambda f: f.open_pos)
                                    is_lit_hit = any(
                                        not any(
                                            (mf.header_start if mf.header_start >= 0 else mf.open_pos)
                                            <= lm.start() <= mf.close_pos
                                            for mf in iv_scope_index.methods
                                        )
                                        and not any(
                                            cf.open_pos < lm.start() <= cf.close_pos
                                            for cf in iv_scope_index.classes
                                            if cf.open_pos > cls_f.open_pos
                                        )
                                        for lm in lit_init_re.finditer(comment_mask, cls_f.open_pos + 1, cls_f.close_pos)
                                    )
                            if is_lit_hit:
                                is_literal_key = True
                            else:
                                continue
                        if not is_literal_key and _DYNAMIC_KEYSTORE_DERIVATION_RE.search(w_win_ks):
                            continue

                elif rule_id == "NET-CERT-PINNING":
                    if in_comment:
                        continue
                    # A CertificatePinner without pins pins nothing: require
                    # the pin literal a Builder().add(host, pin) pair (or an
                    # equivalent construction) installs before the usage
                    # counts as the pinning positive control.
                    open_p = (
                        m.end() - 1
                        if m.group(0).endswith("(")
                        else comment_mask.find("(", m.start(), m.end() + 40)
                    )
                    if open_p == -1:
                        continue
                    is_builder = ".Builder" in comment_mask[m.start():open_p]
                    if is_builder:
                        if _builder_lacks_config(comment_mask, m.start(), _CODE_PIN_LITERAL_RE):
                            continue
                    else:
                        close_p = _matching_paren(comment_mask, open_p)
                        args = comment_mask[open_p + 1:close_p] if close_p != -1 else ""
                        if "certificatePinner" in m.group(0):
                            # Setter form: an inline (possibly empty) pinner
                            # must carry its own pin; a configured pinner
                            # variable built elsewhere stays a valid signal.
                            if "CertificatePinner" in args and not _CODE_PIN_LITERAL_RE.search(args):
                                continue
                        elif not _CODE_PIN_LITERAL_RE.search(args):
                            continue

                elif rule_id == "NET-WEAK-CIPHER-SUITE":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    if _WEAK_CIPHER_DENY_RE.search(comment_mask[w_start:w_end]):
                        # Exclusion/removal context: the suite is most likely
                        # being denied, not enabled.  Keep the hit as heuristic
                        # context rather than a high-certainty defect.
                        sev = "info"
                        c_conf = "potential"
                        context_bucket = "weak_cipher_denylist"

                is_test_code = (
                    file_is_test_source
                    and (not rule_id.startswith("SECRET-") or rule_id == "SECRET-ASSIGN")
                    and rule_id != "KT-COMPANION-SECRET"
                    and context_bucket != "public_client_key"
                    and rule_id not in RC.POSITIVE
                )
                if is_test_code:
                    sev = "info"
                    c_conf = "potential"
                    context_bucket = f"{context_bucket}:test_code" if context_bucket else "test_code"

                # Taint context is additive evidence for rules that opted in
                # (a "taint": True key on the rule entry): it never changes
                # severity, confidence, or whether the regex hit survives.
                # Any engine failure degrades to the regex-only result.
                taint_info: dict | None = None
                if taint_cfg is not None and entry.get("taint"):
                    try:
                        if blanked_text is None:
                            blanked_text = _blank_comments_and_strings(text)
                        if taint_scope_index is None:
                            taint_scope_index = SAST.build_scope_index(text, preblanked=blanked_text)
                        mspan = SAST.extract_enclosing_method(
                            text, m.start(), premasked=comment_mask,
                            preblanked=blanked_text, scope_index=taint_scope_index,
                        )
                        if mspan is not None:
                            taint_info = SF.taint_context_for_match(
                                text, (mspan.body_start, mspan.body_end), m.start(), m.end(),
                                premasked=comment_mask, preblanked=blanked_text,
                                rel=rel,
                                max_hops=taint_cfg["max_hops"],
                                max_statements=taint_cfg["max_statements"],
                            )
                    except Exception as exc:
                        taint_info = None
                        if not taint_failed:
                            C.warn(
                                f"taint analysis failed ({type(exc).__name__}: {exc}); "
                                "continuing with regex-only results"
                            )
                            taint_failed = True

                line_no = text.count("\n", 0, m.start()) + 1
                snippet = _clean_code_snippet(text, m.start(), m.end())
                if ctx_idx is None:
                    ctx_idx = _JavaKotlinContextIndex(text, rel)
                ctx_cls, ctx_method, ctx_smali = ctx_idx.at(m.start())
                confidence = (
                    c_conf
                    if c_conf
                    else entry.get("confidence", "potential")
                )
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "match": C.redact(m.group(0))[:120],
                    "severity": sev,
                    "confidence": confidence,
                    "context_bucket": context_bucket,
                    "in_comment": in_comment,
                    "test_code": is_test_code,
                    "key": C.redact(key) if key else None,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                    "cls": ctx_cls,
                    "method": ctx_method,
                    "smali_class": ctx_smali,
                    "taint": taint_info,
                })
    comment_only_occ = 0
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        positive = (rule_id in RC.POSITIVE) or (context_bucket == "public_client_key")
        comment_locs = [ln for ln in locs if ln.get("in_comment")]
        live_locs = [ln for ln in locs if not ln.get("in_comment")]
        comment_only_occ += len(comment_locs)
        comment_only = not live_locs
        if live_locs and comment_locs:
            locs = live_locs
        has_test_code = all(ln.get("test_code") for ln in locs)
        if positive:
            sev = "info"
        elif comment_only:
            sev = "info"
        else:
            live_sevs = [ln.get("severity", rule["severity"]) for ln in locs if not ln.get("in_comment")]
            sev = C.max_sev(live_sevs) if live_sevs else locs[0].get("severity", rule["severity"])
        # group by file to keep evidence readable
        by_file: dict[str, list[dict]] = {}
        for loc in locs:
            by_file.setdefault(loc["file"], []).append(loc)
        first_file, first_locs = next(iter(by_file.items()))
        cap = _evidence_locations_cap(cfg=c)
        loc_entries = []
        for ln in locs[:cap]:
            item = {"file": ln["file"], "line": ln["line"], "snippet": ln["snippet"]}
            if ln.get("cls"):
                item["cls"] = ln["cls"]
            if ln.get("method"):
                item["method"] = ln["method"]
            if ln.get("smali_class"):
                item["smali_class"] = ln["smali_class"]
            if ln.get("confidence"):
                item["confidence"] = ln["confidence"]
            if ln.get("taint"):
                item["taint"] = ln["taint"]
            loc_entries.append(item)
        extra = {
            "occurrences": len(locs),
            "locations": loc_entries,
            "locations_truncated": len(locs) > cap,
            "positive": positive,
            "origin": origin,
        }
        unique_cls = list(dict.fromkeys(ln["cls"] for ln in locs if ln.get("cls")))
        unique_methods = list(dict.fromkeys(ln["method"] for ln in locs if ln.get("method")))
        unique_smali = list(dict.fromkeys(ln["smali_class"] for ln in locs if ln.get("smali_class")))
        if len(unique_cls) == 1:
            extra["cls"] = unique_cls[0]
        if len(unique_smali) == 1:
            extra["smali_class"] = unique_smali[0]
        if len(unique_methods) == 1:
            extra["method"] = unique_methods[0]
        if comment_only:
            extra["comment_only"] = True
        if has_test_code:
            extra["test_code"] = True
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        if rule_id == "STORE-PLAINTEXT":
            k = locs[0].get("key")
            if k:
                extra["key"] = k
        # Taint summary for opted-in rules: additive evidence only — the
        # shortest reaching path is reported, never a confidence promotion.
        tainted_hits = [ln for ln in locs if ln.get("taint")]
        if tainted_hits:
            tainted = [ln["taint"] for ln in tainted_hits if ln["taint"].get("is_tainted")]
            if tainted:
                best_taint = min(
                    tainted,
                    key=lambda t: (int(t.get("hops") or 0), len(t.get("taint_path") or [])),
                )
                extra["taint"] = {
                    "is_tainted": True,
                    "occurrences_tainted": len(tainted),
                    "hops": int(best_taint.get("hops") or 0),
                    "taint_path": list(best_taint.get("taint_path") or []),
                    "sink": dict(best_taint.get("sink") or {}),
                }
            else:
                extra["taint"] = {"is_tainted": False, "occurrences_tainted": 0}
        # Aggregate the weakest defensible occurrence confidence; the first
        # location's value never decides for the whole group.
        conf = (
            "potential"
            if comment_only
            else _worst_confidence(
                [ln.get("confidence") for ln in locs if not ln.get("in_comment")],
                rule.get("confidence", "potential"),
            )
        )
        ev_text = _occurrence_prose(len(locs), len(by_file))
        if context_bucket == "weak_cipher_denylist":
            ev_text += ("; suite named in an exclusion/removal context, so an enabled use is "
                        "not proven (heuristic context, not a confirmed weak-suite selection)")
        if context_bucket == "placeholder" or context_bucket.startswith("placeholder:"):
            ev_text += "; placeholder credential value"
        if has_test_code:
            ev_text += "; test/mock source path"
        findings.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=sev,
            masvs=rule["masvs"],
            confidence=conf,
            evidence=ev_text,
            location=f"{first_file}:{first_locs[0]['line']}",
            snippet=first_locs[0]["snippet"],
            cwe=rule.get("cwe", ""),
            description=rule.get("description") or rule.get("note", ""),
            impact=rule.get("impact") or rule.get("note", ""),
            remediation=rule.get("remediation") or RC.RULE_META.get(rule_id, {}).get("remediation", ""),
            verify=rule.get("verify") or RC.RULE_META.get(rule_id, {}).get("verify", ""),
            origin=origin,
            sdk_package=sdk_pkg,
            locations_truncated=(len(locs) > cap),
            extra=extra,
        ))
    # The WebView trust-boundary model walks and re-reads the same source tree,
    # so the pipeline (static._analyse_apk_impl) builds it once and passes it in;
    # direct callers that omit it get the model computed here, unchanged.
    if webview_model is None:
        webview_model = analyze_webview_surfaces(
            src,
            app_package=app_package,
            extra_skip=list(skip or []),
            include_sdk_sources=bool(include_sdk_sources),
        )
    annotate_webview_findings(findings, webview_model)
    if isinstance(coverage, dict):
        coverage["comment_only_occurrences"] = (
            int(coverage.get("comment_only_occurrences", 0)) + comment_only_occ
        )
    return findings
