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

from .static_common import (
    _AUTOFILL_CREDENTIAL_RE,
    _AUTOFILL_TRANSIENT_RE,
    _CODE_PIN_LITERAL_RE,
    _INPUT_SENSITIVE_RE,
    _JavaKotlinContextIndex,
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
    stmt = comment_mask[max(0, m.start() - 120):min(len(comment_mask), end)]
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
    m_var = re.search(
        r'(?:this\.)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=\s*(?:new\s+)?(?:[A-Za-z0-9_.]+\s*\.\s*)*$',
        prefix,
    )
    if not m_var:
        # Handle Kotlin scope blocks (.apply / .run / .also) on the builder expression.
        scope_end = text.find("\n\n", match_start, w_end)
        end_pos = scope_end if scope_end != -1 else w_end
        m_b = build_re.search(text, match_start, end_pos)
        if not m_b:
            return False
        return not bool(required_re.search(text, match_start, m_b.end()))

    var_name = m_var.group(1)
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
        include_sdk_sources = bool(c.get("scan.include_sdk_scan", False))
    skip = c.get("scan.skip_thirdparty_paths", [])
    findings: list[RM.Finding] = []
    files = sorted(p for p in src.rglob("*") if p.is_file() and p.suffix in (".java", ".kt"))
    C.log(f"scanning {len(files)} decompiled sources with {len(RC.COMPILED)} rules")
    encrypted_serializers: set[str] = set()
    file_texts: list[tuple[Path, str, str, str, str, str, bool]] = []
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
                    matched_str = m.group(0)
                    if "checkServerTrusted" in matched_str and not in_comment:
                        body_clean = comment_mask[m.start():m.end()]
                        if re.search(r'\.\s*checkServerTrusted\s*\(', body_clean) and not re.search(r'\bcatch\b', body_clean):
                            continue

                elif rule_id == "STORE-PLAINTEXT":
                    matched_str = m.group(0)
                    if "DataStoreFactory" in matched_str or "dataStore" in matched_str:
                        if in_comment or _datastore_has_encryption(comment_mask, m, encrypted_serializers):
                            continue
                    else:
                        key = next((g for g in (m.groups() if m.lastindex else ()) if g is not None), None)
                        if not key:
                            q_m = re.search(r'"([^"]*)"', matched_str)
                            key = q_m.group(1) if q_m else ""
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
                    min_ent, min_len, _, _ = _get_secrets_config(c)
                    kind, c_sev, c_conf, reason = secrets.classify(
                        candidate, key_hint=key, min_entropy=min_ent, min_length=min_len
                    )
                    if kind == "non_secret":
                        continue
                    if kind == "public_client_key":
                        sev = "info"
                        context_bucket = "public_client_key"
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
                    if first_arg and _EPHEMERAL_KEY_ARG_RE.match(first_arg.strip()):
                        continue
                    is_literal_key = bool(first_arg and (first_arg.lstrip().startswith('"') or ".getBytes(" in first_arg))
                    if not is_literal_key:
                        w_start_ks, _ = _method_window(comment_mask, m.start(), back=1200, forward=0)
                        w_win_ks = comment_mask[w_start_ks:m.start()]
                        if _DYNAMIC_KEYSTORE_DERIVATION_RE.search(w_win_ks):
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

                elif rule_id == "STORE-EXTERNAL":
                    if (
                        m.group(0) == "getExternalFilesDir"
                        and target_sdk is not None
                        and target_sdk >= 29
                    ):
                        sev = "info"
                        c_conf = "potential"
                        context_bucket = "app_scoped_external"

                is_test_code = (
                    origin == "app"
                    and _is_test_or_debug_path(rel)
                    and not rule_id.startswith("SECRET-")
                    and rule_id != "KT-COMPANION-SECRET"
                    and rule_id not in RC.POSITIVE
                )
                if is_test_code:
                    sev = "info"
                    c_conf = "potential"
                    context_bucket = f"{context_bucket}:test_code" if context_bucket else "test_code"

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
