"""Secret-shape redaction used by every report and stage artefact.

Keeping the pattern table in its own module is deliberate: redaction is a
security-critical leaf with no dependencies on config, paths, or subprocess
handling, so an accidental edit to unrelated orchestration code cannot change
what is masked before it reaches a report.
"""
from __future__ import annotations

import re


# Values that must never appear verbatim in reports.
# Prefix/core/suffix fragments are split so sink patterns can extend the core
# keyword list without slicing into the suffix.  Bounded/disjoint segment
# lengths keep matching linear across long runs of underscores or repeated
# keywords; conservative suffix matching intentionally mirrors SECRET-ASSIGN.
# The third prefix branch matches camelCase/PascalCase compound keys
# (googleApiKey, myApiKey, awsSecretKey, dbPassword) only at a lowercase/digit
# -> uppercase boundary so ordinary words ending in sink keywords (discard,
# spin, opinion) are never matched.
_KEY_PREFIX = (
    r"(?:[A-Za-z0-9][A-Za-z0-9_]{0,63}[ _-]|[ _-]"
    r"|[A-Za-z0-9_]{0,62}(?-i:[a-z0-9])(?=(?-i:[A-Z])))?"
)
_KEY_CORE = (
    r"(?:password|passwd|pwd|db[ _-]?password|secrets?|"
    r"secret[ _-]?(?:access[ _-]?)?key|"
    r"api[ _-]?key|apikey|token|auth[ _-]?token|access[ _-]?token|"
    r"refresh[ _-]?token|client[ _-]?secret|bearer|private[ _-]?key|encryption[ _-]?key|"
    r"(?:static|default|fixed|hardcoded)[_-]?iv)"
)
_KEY_SUFFIX = r"(?:[0-9]{1,16})?(?:[_-][A-Za-z0-9_.-]{0,64})?"
_KEY_NAMES = _KEY_PREFIX + _KEY_CORE + _KEY_SUFFIX

# Case-sensitive JVM/smali field type descriptors.  Requiring uppercase `L`
# prevents ordinary words (such as `live/` or `local/`) from being skipped as
# descriptors by the unquoted assignment pattern.
_SMALI_OBJ_DESC = r"(?-i:L[A-Za-z0-9_$]*(?:/[A-Za-z0-9_$]+)+;)"
_SMALI_ANY_DESC = r"(?-i:L[A-Za-z0-9_$/]+;|\[+(?:[ZBCSIJFD]|L[A-Za-z0-9_$/]+;)|[ZBCSIJFD])"

# Key names that mark a SharedPreferences (or similar) write as secret-bearing.
# It starts from _KEY_PREFIX/_KEY_CORE so the two lists cannot drift, and adds
# the sink-specific names that are too broad for the generic assignment patterns.
_SINK_KEY_NAMES = (
    _KEY_PREFIX
    + _KEY_CORE[:-1]
    + r"|pin|otp|cvv|card|account|credential|passcode|jwt|session|cookie|signature|salt)"
)

# One argument of a Java/Kotlin call, parsed shallowly: quoted literals are
# opaque units (commas/parentheses/spaces inside them are safe), parentheses
# nest a couple of levels, and everything else is a plain character.  This lets
# the sink patterns mask a whole expression - `new String("secret")`,
# `"a" + "b"`, `token + suffix` - instead of stopping at the first space or
# quote, which is exactly how multi-word and concatenated secrets escaped.
_SINK_EXPR_ATOM = (
    r'(?:[^()"\'\\]|\\[\s\S]|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\')'
)


def _sink_expr(depth: int, lazy: bool = False) -> str:
    """Build a regex fragment matching one sink argument.

    ``depth`` is how many levels of nested calls are accepted.  A lazy match is
    used for the first clipboard argument so the argument separator is found
    before the value, not inside a label expression.
    """
    inner = _SINK_EXPR_ATOM
    for _ in range(depth):
        inner = r"(?:" + _SINK_EXPR_ATOM + r"|\((?:" + inner + r")*\))"
    return r"(?:" + inner + r")" + ("+?" if lazy else "+")

# The `\\*` (any backslash depth) around quotes/separators lets the anchored
# patterns also match inside escaped JSON embedded in a Java/Kotlin string
# literal (String k = "{\"api_key\": \"secret\"}") - without it the backslashes
# break the anchor and the raw credential reaches the report unredacted.  The
# two "strict" patterns run first: they forbid escaped quotes inside the value,
# so the terminating quote is unambiguous and the surrounding JSON structure
# survives redaction.  The greedy pair after them still redacts values that
# *do* contain escaped quotes (no structure preservation there, but no leak).
# URL parameter names that carry credentials.  Namespaced forms (x-amz-,
# oauth-) and underscore/hyphen/dot-separated words are accepted, but the
# keyword must be a whole segment so a benign `monkey=`/`keywords=` survives.
# The interior character classes deliberately EXCLUDE the separators: a segment
# list whose members can themselves match the separator makes the trailing
# group ambiguous, and an ambiguous `(?:sep[chars]*)*` backtracks
# exponentially (`?key____…!` held redact() for minutes).  Keeping the class
# and the separator disjoint makes each segmentation unique and linear.
_URL_SECRET_PARAM = (
    r"(?:[A-Za-z0-9~]*[-_.])*"
    r"(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|"
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|id[_-]?token|token|secret|"
    r"client[_-]?secret|password|passwd|pwd|signature|sig|session(?:id)?|"
    r"jsessionid|phpsessid|jwt|credential|key)"
    r"(?:[-_.][A-Za-z0-9~]*)*"
)

_redact_patterns = [
    # URL userinfo carries a credential in `scheme://user:password@host`; keep
    # the scheme/username readable and mask everything after the first colon.
    (
        re.compile(
            r'(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]{0,256}:)([^@\s/]{1,512})(@)'
        ),
        r"\1[REDACTED]\3",
    ),
    # URL query/fragment parameters: mask only the value, so sibling
    # parameters and the rest of the URL stay intact.  The value class
    # consumes backslash escapes (a string literal may carry the value as
    # ?api_key=\"abcdefgh…\"), stopping at the first unescaped delimiter.
    (
        re.compile(
            r'(?i)([?&;#]' + _URL_SECRET_PARAM + r'=)((?:\\.|[^&\s"\'<>#])+)'
        ),
        r"\1[REDACTED]",
    ),
    # Escaped-JSON wrapper, value without escaped quotes: "..."
    # Guards on the closing delimiter: the opening quote must be explicitly
    # escaped (\\+), the closing quote must NOT be preceded by an escape
    # backslash (so an interior \\\" cannot terminate the value), and the
    # match must end at JSON structure.  Anything else falls through to the
    # greedy pattern, which masks the whole value.  Atomic backslash/whitespace
    # runs and the boundary guard keep matching linear on long backslash runs.
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9\\])|(?<=\\)(?!\\))('
            + r'(?>\\+)["\']?' + _KEY_NAMES
            + r'(?>\\*)["\']?(?>\s*)(?>\\*)[:=](?:(?>\\*)(?>\s+)(?>\\+)|(?>\\+))")'
            + r'((?:\\(?!")|[^"\\]){1,})((?<!\\)\\+")(?=[\s]*[}\],;:)\x27\x22]|$)'
        ),
        r"\1[REDACTED]\3",
    ),
    # Escaped-JSON wrapper, value without escaped quotes: '...'
    (
        re.compile(
            r"(?i)(?:^|(?<=[^A-Za-z0-9\\])|(?<=\\)(?!\\))("
            + r'(?>\\+)["\']?' + _KEY_NAMES
            + r"(?>\\*)[\"']?(?>\s*)(?>\\*)[:=](?:(?>\\*)(?>\s+)(?>\\+)|(?>\\+))')"
            + r"((?:\\(?!')|[^'\\]){1,})((?<!\\)\\+')(?=[\s]*[}\],;:)\x27\x22]|$)"
        ),
        r"\1[REDACTED]\3",
    ),
    # Quoted with double-quotes: "..." (value may contain \" escapes; skip
    # only already-redacted values whose marker ends at a closing delimiter,
    # never values like "[REDACTED]secret123").
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9\\])|(?<=\\)(?!\\))('
            + r'(?>\\*)["\']?' + _KEY_NAMES
            + r'(?>\\*)["\']?(?>\s*)(?>\\*)[:=](?>\\*)(?>\s*)(?>\\*)")'
            + r'((?!\[REDACTED\]\\*"(?=[ \t]*(?:[}\],;:\x27\x22#]|//|[\r\n]|$)))'
            + r'(?:\\.|[^"\\]){1,})((?>\\*)")'
        ),
        r"\1[REDACTED]\3",
    ),
    # Quoted with single-quotes: '...' (value may contain \' escapes)
    (
        re.compile(
            r"(?i)(?:^|(?<=[^A-Za-z0-9\\])|(?<=\\)(?!\\))("
            + r'(?>\\*)["\']?' + _KEY_NAMES
            + r"(?>\\*)[\"']?(?>\s*)(?>\\*)[:=](?>\\*)(?>\s*)(?>\\*)')"
            + r"((?!\[REDACTED\]\\*'(?=[ \t]*(?:[}\],;:\x27\x22#]|//|[\r\n]|$)))"
            + r"(?:\\.|[^'\\]){1,})((?>\\*)')"
        ),
        r"\1[REDACTED]\3",
    ),
    # Smali constant field declarations place a JVM type descriptor after `:`
    # before `= value`; mask the assigned literal while preserving the
    # descriptor.  Matching directly on `KEY:DESC = ...` also covers lines with
    # long modifier lists or snippets truncated after `.field`.  Strict and
    # greedy escaped-quote variants mirror the escaped-JSON pair above so
    # embedded `\"` sequences cannot leak trailing secret content.
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES
            + r'\s*:\s*' + _SMALI_ANY_DESC + r'\s*=\s*(?>\\+)")'
            + r'((?!\[REDACTED\]\\+"(?=[ \t]*(?:[}\],;:\x27\x22#]|//|[\r\n]|$)))'
            + r'(?:\\(?!")|[^"\\]){1,})'
            + r'((?<!\\)\\+")(?=[ \t]*(?:[}\],;:\x27\x22#]|//|[\r\n]|$))'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES
            + r'\s*:\s*' + _SMALI_ANY_DESC + r'\s*=\s*(?>\\+)")'
            + r'((?!\[REDACTED\]\\+"(?=[ \t]*(?:[}\],;:\x27\x22#]|//|[\r\n]|$)))'
            + r'[^\n]{1,})((?<!\\)\\+")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES
            + r'\s*:\s*' + _SMALI_ANY_DESC + r'\s*=\s*(?<!\\)")'
            + r'((?!\[REDACTED\]")(?:\\.|[^"\\]){1,})(")'
        ),
        r"\1[REDACTED]\3",
    ),
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES
            + r'\s*:\s*' + _SMALI_ANY_DESC + r'\s*=\s*)'
            + r'(?!\\*["\'])'
            + r'((?:\\.|[^\s"\'{]){1,})'
        ),
        r"\1[REDACTED]",
    ),
    # Unquoted assignment: KEY = value (value may be a \"...\" escaped literal).
    # Descriptor skipping only applies after `:` (never `=`) and only for
    # case-sensitive JVM/smali descriptors, so values like `api_key = live/prod;`
    # or `static_iv = Lfoo/bar/baz/qux;` are never bypassed.
    (
        re.compile(
            r'(?i)(?:^|(?<=[^A-Za-z0-9]))('
            + _KEY_NAMES + r'\s*\\*(?:=|:(?!\s*(?:'
            + _SMALI_ANY_DESC + r'[ \t]*=|'
            + _SMALI_OBJ_DESC + r'[ \t]*(?:$|#|[\r\n]))))\\*\s*)'
            + r'((?:\\.|[^\s"\'{]){1,})'
        ),
        r"\1[REDACTED]",
    ),
    # XML resource element content: <tag ... name="KEY" ...>value</tag>
    (
        re.compile(
            r'(?i)(<[A-Za-z0-9_.-]+[^>]*?\bname=["\']'
            + _KEY_NAMES
            + r'["\'][^>]*>)'
            + r'([^<]{4,})'
            + r'(</[A-Za-z0-9_.-]+>)'
        ),
        r"\1[REDACTED]\3",
    ),
    # XML resource attribute: <tag ... name="KEY" ... value="val" .../>
    (
        re.compile(
            r'(?i)(<[A-Za-z0-9_.-]+[^>]*?\b(?:android:)?name=["\']'
            + _KEY_NAMES
            + r'["\'][^>]*?\b(?:android:)?value=["\'])'
            + r'([^"\']{4,})'
            + r'(["\'])'
        ),
        r"\1[REDACTED]\3",
    ),
    # PEM private-key bodies have no assignment structure to anchor on; the
    # whole base64 block would otherwise reach a report verbatim.
    (re.compile(r'(-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z0-9 ]*PRIVATE KEY-----)'), r'\1[REDACTED]\2'),
    (re.compile(r'(?i)(SecretKeySpec\s*\(\s*["\'])([^"\']+)(["\'])'), r"\1[REDACTED]\3"),
    (re.compile(r'(?i)(SecretKeySpec\s*\(\s*new\s+byte\s*\[\s*\]\s*\{)([^}]+)(\})'), r"\1[REDACTED]\3"),
    # SharedPreferences writes: mask the *whole* value argument.  The key is
    # still the anchor, but the value may be a quoted multi-word literal, a
    # concatenation, or a helper call with nested parentheses - so bind to the
    # balanced expression and the call's closing parenthesis rather than to the
    # first quote/space.  The receiver is optional (the lookbehind accepts the
    # start of a snippet as well as `editor.`), because truncated evidence can
    # begin at the method name.  Between the quoted key and the separator
    # comma, stray non-comma/non-parenthesis characters are tolerated: byte
    # corruption or truncation can leave duplicated or partial tokens there
    # (e.g. `putString("api_key"api_key", "…")`), and the value after the
    # separator stays a real credential even when its key argument is mangled.
    (
        re.compile(
            r"(?i)((?<![A-Za-z0-9_$])"
            r"(?:putStringSet|putString|putInt|putLong|putFloat|putBoolean|putBytes)"
            r"\s*\(\s*[\"'][^\"']*" + _SINK_KEY_NAMES + r"[^\"']*[\"']"
            r"(?:[^,()])*?"
            r"\s*,\s*)"
            r"(" + _sink_expr(2) + r")"
            r"(\s*\))"
        ),
        r"\1[REDACTED]\3",
    ),
    # Clipboard copies: mask everything after the label argument.  The label is
    # matched lazily as an opaque first argument, so a comma inside a quoted
    # label (`newPlainText("a,b", "secret")`) or a nested host call no longer
    # splits at the wrong comma and leaves the copied value in the clear.
    (
        re.compile(
            r"(?i)((?<![A-Za-z0-9_$])ClipData\s*\.\s*"
            r"(?:newPlainText|newHtmlText|newUri|newRawUri|newIntent)\s*\(\s*"
            + _sink_expr(1, lazy=True) + r"\s*,\s*)"
            r"(" + _sink_expr(2) + r")"
            r"(\s*\))"
        ),
        r"\1[REDACTED]\3",
    ),
    (re.compile(r'\b(sk_(?:live|test)_[0-9a-zA-Z]{4})[0-9a-zA-Z]{12,}\b'), r"\1[REDACTED]"),
    (re.compile(r'\b(pk_(?:live|test)_[0-9a-zA-Z]{4})[0-9a-zA-Z]{12,}\b'), r"\1[REDACTED]"),
    # Provider API tokens keep their prefix so the reader can tell *which*
    # kind of credential leaked, never the secret itself.
    (re.compile(r'\b(AIza)[0-9A-Za-z\-_]{16,}'), r"\1[REDACTED]"),
    (re.compile(r'\b(gh[posur]|github_pat)_[0-9A-Za-z_]{16,}'), r"\1_[REDACTED]"),
    (re.compile(r'\b(xox[baprs]-)[0-9A-Za-z\-]{16,}'), r"\1[REDACTED]"),
    (re.compile(r'\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]+\b'), r"[REDACTED_JWT]"),
    (re.compile(r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+'), r"https://hooks.slack.com/services/[REDACTED]"),
    # Bearer/Basic credentials.  The token class deliberately excludes
    # whitespace and newlines: an earlier "multi-word" variant consumed the
    # prose (and following lines) after the word "Bearer", corrupting evidence.
    # Base64 padding/specials are included so the whole credential is masked,
    # not just the part before the first '+' or '/'.
    (re.compile(r'(?i)\b(bearer[ \t]+)[A-Za-z0-9_.+/=%\-~]{8,}'), r'\1[REDACTED]'),
    (
        re.compile(
            r'(?i)\b(basic[ \t]+)(?=[A-Za-z0-9+/=]*[0-9+/=])[A-Za-z0-9+/=]{12,}'
        ),
        r'\1[REDACTED]',
    ),
    # Space- or '='-separated CLI credential flags (e.g. --nvdApiKey <key>)
    (
        re.compile(
            r'(?i)((?:^|\s)--?[A-Za-z0-9_-]*(?:api[ _-]?key|apikey|token|secret|password|passwd|pwd)(?:=|\s+))'
            r'(?:(["\'])(?:\\.|(?!\2)[^\\])+\2|(?!--)[^\s"\']+)'
        ),
        r'\1[REDACTED]',
    ),
    # A cloud secret access key is a bare 40-character base64 body with no
    # structural prefix - on its own it is indistinguishable from digests,
    # signatures and build artefacts, so it is masked only in credential
    # context: the paired access-key id within a bounded window.  The block
    # sits after the provider-token/JWT/bearer/CLI patterns so those mask
    # their own shapes first (a partially masked token could no longer be
    # recognised by its own pattern), and the id pattern closes the block so
    # raw ids stay anchorable for the pair patterns above it.  Both orders
    # are covered; the value-first pattern runs first so an id re-emitted by
    # it is still raw when the id-first pattern masks ids anchoring secrets
    # on their other side.  The run boundaries are \b semantics for the
    # base64 alphabet: only a run delimited by non-base64 characters on both
    # sides matches, so interior slices of longer blobs never do, and a body
    # drawn entirely from the hex alphabet is treated as a digest, not a
    # credential.  A body pairs with the first id inside the window after
    # it, and an id with the first delimited body inside the window after
    # it; several unlabeled bodies sharing one id leave the surplus bodies
    # unmasked.  The id keeps its prefix mask; the body - which has no
    # prefix to preserve - is fully masked.  Assignments to sensitive key
    # names are handled by the key-name patterns above.
    (
        re.compile(
            r"(?<![A-Za-z0-9_/+])(?![0-9A-Fa-f]{40})([0-9A-Za-z/+]{40})"
            r"(?![A-Za-z0-9_/+])([\s\S]{0,120}?)\b(AKIA[0-9A-Z]{16})\b"
        ),
        r"[REDACTED]\g<2>\g<3>",
    ),
    (
        re.compile(
            r"(?<![A-Za-z0-9_])(AKIA)[0-9A-Z]{16}\b([\s\S]{0,120}?)"
            r"(?<![A-Za-z0-9_/+])(?![0-9A-Fa-f]{40})([0-9A-Za-z/+]{40})"
            r"(?![A-Za-z0-9_/+])"
        ),
        r"\1[REDACTED]\g<2>[REDACTED]",
    ),
    (re.compile(r'\b(AKIA)[0-9A-Z]{16}\b'), r"\1[REDACTED]"),
]


def redact(text: str) -> str:
    """Mask obviously sensitive literals so they never land in a report."""
    if not text:
        return text
    out = text
    for pat, repl in _redact_patterns:
        out = pat.sub(repl, out)
    return out


def redact_data(value, *, redact_keys: bool = True):
    """Recursively mask sensitive strings inside nested Python/JSON structures."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, bytes):
        return redact(value.decode("utf-8", errors="replace")).encode("utf-8")
    if isinstance(value, list):
        return [redact_data(v, redact_keys=redact_keys) for v in value]
    if isinstance(value, tuple):
        return tuple(redact_data(v, redact_keys=redact_keys) for v in value)
    if isinstance(value, set):
        return {redact_data(v, redact_keys=redact_keys) for v in value}
    if isinstance(value, frozenset):
        return frozenset(redact_data(v, redact_keys=redact_keys) for v in value)
    if isinstance(value, dict):
        out: dict = {}
        for k, v in value.items():
            rk = redact(k) if (redact_keys and isinstance(k, str)) else k
            rv = redact_data(v, redact_keys=redact_keys)
            if isinstance(rk, str) and rk != k and rk in out:
                idx = 2
                while f"{rk}#{idx}" in out:
                    idx += 1
                rk = f"{rk}#{idx}"
            out[rk] = rv
        return out
    return value
