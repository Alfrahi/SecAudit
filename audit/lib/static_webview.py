"""WebView trust-boundary analyzer: content origin classification x bridge surface."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from .static_common import (
    _blank_comments_and_strings,
    _matching_paren,
    _split_top_level_args,
    _strip_comments_preserve_lines,
    _TYPE_DECL_RE,
)

WEBVIEW_RULE_IDS = frozenset({
    "WEB-JS-BRIDGE",
    "WEB-JS-ENABLED",
    "WEB-FILE-ACCESS",
    "WEB-UNIVERSAL-FILE-ACCESS",
    "WEB-CONTENT-ACCESS",
    "WEB-EVALUATE-JS",
    "WEB-SSL-ERROR",
    "WEB-INTENT-REDIRECT",
    "WEB-INTENT-SCHEME",
    "WEB-MIXED-CONTENT",
    "WEB-SAFEBROWSING-DISABLED",
    "WEB-HTTPAUTH-PROCEED",
    "WEB-SAVE-PASSWORD",
    "WEB-ASSET-LOADER",
    "WEB-RENDER-CRASH",
    "KT-WEBVIEW-CLIENT",
})

_BRIDGE_CALL_RE = re.compile(r'\baddJavascriptInterface\s*\(')
_WEB_MESSAGE_LISTENER_RE = re.compile(r'\baddWebMessageListener\s*\(')
_JS_INTERFACE_METHOD_RE = re.compile(
    r'@(?:android\.webkit\.)?JavascriptInterface\b[\s\S]{0,160}?\b([A-Za-z_][A-Za-z0-9_]*)\s*\('
)
_LOAD_URL_RE = re.compile(
    r'\b(?:loadUrl|postUrl)\s*\('
)
_LOAD_DATA_BASE_RE = re.compile(
    r'\bloadDataWithBaseURL\s*\('
)
_LOAD_DATA_RE = re.compile(
    r'\bloadData\s*\('
)
_EVALUATE_JS_RE = re.compile(
    r'\bevaluateJavascript\s*\('
)
_ASSET_LOADER_RE = re.compile(r'\bWebViewAssetLoader(?:\.Builder)?\b')
_JS_ENABLED_RE = re.compile(r'\bsetJavaScriptEnabled\s*\(\s*(true|false)\s*\)')
_FILE_ACCESS_RE = re.compile(r'\bsetAllowFileAccess\s*\(\s*(true|false)\s*\)')
_CONTENT_ACCESS_RE = re.compile(r'\bsetAllowContentAccess\s*\(\s*(true|false)\s*\)')
_FILE_URLS_RE = re.compile(r'\bsetAllowFileAccessFromFileURLs\s*\(\s*(true|false)\s*\)')
_UNIV_URLS_RE = re.compile(r'\bsetAllowUniversalAccessFromFileURLs\s*\(\s*(true|false)\s*\)')
_MIXED_CONTENT_RE = re.compile(r'\bsetMixedContentMode\s*\(([^)]+)\)')
_SSL_PROCEED_RE = re.compile(r'onReceivedSslError[\s\S]{0,400}?\.proceed\s*\(')
_OVERRIDE_URL_RE = re.compile(r'\bshouldOverrideUrlLoading\s*\(')
_INTENT_TAINT_RE = re.compile(
    r'\b(?:getStringExtra|getDataString|getData|getIntent|getQueryParameter|Uri\.parse|getUrl)\b'
)
_INTENT_VAR_DEF_RE = re.compile(
    r'\b(?:String|Uri|var|val)\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=\n]+)?=[^\n;]*'
    r'(?:getStringExtra|getDataString|getData|getQueryParameter)'
)
_WEBVIEW_INDICATOR_RE = re.compile(
    r'\b(?:WebView|WebSettings|WebViewClient|WebViewAssetLoader|WebViewCompat|addJavascriptInterface'
    r'|addWebMessageListener|loadUrl|loadData|loadDataWithBaseURL|evaluateJavascript'
    r'|setJavaScriptEnabled|setAllowFileAccess|setAllowContentAccess)\b'
)
_STRING_LITERAL_RE = re.compile(r'^"([^"\n]*)"$')
_QUOTED_LIT_RE = re.compile(r'"(?:\\.|[^"\\\n])*"')
_KT_TEMPLATE_VAR_RE = re.compile(r'\$(?:[A-Za-z_][A-Za-z0-9_]*|\{[^}]+\})')
_HTML_ACTIVE_RE = re.compile(r'(?i)(?:<script\b|\bon[a-z]+\s*=|javascript\s*:)')
_JSON_QUOTE_PREFIX_RE = re.compile(r'\bJSONObject\s*\.\s*quote\s*\(')

_UNTRUSTED_ORIGIN_CLASSES = frozenset({
    "remote_https",
    "remote_http",
    "file_uri",
    "content_uri",
    "javascript_or_data",
    "dynamic_untrusted",
})

_TRUSTED_ASSET_LOADER_PREFIXES = (
    "https://appassets.androidplatform.net/",
    "http://appassets.androidplatform.net/",
)


def _first_top_level_arg(arg_text: str) -> str:
    args = _split_top_level_args(arg_text)
    return args[0] if args else ""


def _is_static_string_expr(expr: str, *, is_kt: bool = False) -> bool:
    """Return True when *expr* contains only string literals concatenated with ``+``."""
    raw = str(expr or "").strip()
    if not raw:
        return False
    if is_kt and _KT_TEMPLATE_VAR_RE.search(raw):
        return False
    if re.search(r'\$\{[A-Za-z_][^}]*\}', raw):
        return False
    lits = _QUOTED_LIT_RE.findall(raw)
    if not lits:
        return False
    stripped = _QUOTED_LIT_RE.sub("", raw).replace("+", "").strip()
    return stripped == ""


def _classify_webview_data_html(
    expr: str,
    *,
    intent_vars: set[str] | None = None,
    has_taint_ctx: bool = False,
    is_kt: bool = False,
) -> tuple[str, str]:
    """Classify a ``loadData(data, ...)`` first argument expression."""
    raw = str(expr or "").strip()
    if not raw or raw == '""':
        return ("local_blank", "loadData(empty)")
    if _is_static_string_expr(raw, is_kt=is_kt):
        if _HTML_ACTIVE_RE.search(raw):
            return ("javascript_or_data", C.redact(raw[:120]))
        return ("local_blank", "loadData(static_html)")
    if (
        has_taint_ctx
        or _INTENT_TAINT_RE.search(raw)
        or any(re.search(rf'\b{re.escape(v)}\b', raw) for v in (intent_vars or set()))
        or "+" in raw
        or (is_kt and bool(_KT_TEMPLATE_VAR_RE.search(raw)))
    ):
        return ("dynamic_untrusted", C.redact(raw[:120]))
    return ("dynamic_unknown", C.redact(raw[:120]))


def _strip_json_quote_calls(expr: str) -> tuple[str, bool]:
    """Replace balanced ``JSONObject.quote(...)`` call spans with ``\"\"`` placeholders.

    Returns ``(stripped_expr, unsafe_single_quote_context)``. ``JSONObject.quote``
    outputs double-quoted JSON literals without escaping ``'``, so splicing its
    output directly between JS single quotes (e.g. ``'cb(\'' + JSONObject.quote(x) + '\')'``)
    still permits quote breakout.
    """
    out: list[str] = []
    pos = 0
    unsafe_single_quote = False
    while pos < len(expr):
        m = _JSON_QUOTE_PREFIX_RE.search(expr, pos)
        if not m:
            out.append(expr[pos:])
            break
        open_p = m.end() - 1
        close_p = _matching_paren(expr, open_p)
        if close_p == -1:
            out.append(expr[pos:])
            break
        before_tail = expr[:m.start()].rstrip()
        after_head = expr[close_p + 1:].lstrip()
        if re.search(r"'\s*\"\s*\+$", before_tail) and re.match(r"^\+\s*\"\s*'", after_head):
            unsafe_single_quote = True
        out.append(expr[pos:m.start()])
        out.append('""')
        pos = close_p + 1
    return "".join(out), unsafe_single_quote


def _is_dynamic_js_expr(
    expr: str,
    *,
    is_kt: bool = False,
    intent_vars: set[str] | None = None,
    has_taint_ctx: bool = False,
) -> tuple[bool, bool]:
    """Return ``(is_dynamic_sink, is_tainted)`` for ``evaluateJavascript(expr, ...)``."""
    raw = str(expr or "").strip()
    if not raw or _is_static_string_expr(raw, is_kt=is_kt):
        return (False, False)
    sanitized, unsafe_sq = _strip_json_quote_calls(raw)
    if not unsafe_sq and _is_static_string_expr(sanitized, is_kt=is_kt):
        return (False, False)
    tainted = bool(
        has_taint_ctx
        or _INTENT_TAINT_RE.search(raw)
        or any(re.search(rf'\b{re.escape(v)}\b', raw) for v in (intent_vars or set()))
        or "+" in raw
        or (is_kt and bool(_KT_TEMPLATE_VAR_RE.search(raw)))
        or re.search(r'\bString\.format\s*\(', raw)
    )
    return (True, tainted)


def classify_webview_url(
    expr: str,
    *,
    intent_vars: set[str] | None = None,
    has_asset_loader: bool = False,
) -> tuple[str, str]:
    """Classify a WebView URL argument into ``(origin_class, redacted_sample)``."""
    raw = str(expr or "").strip()
    if not raw:
        return ("dynamic_unknown", "")
    # Unwrap simple Uri.parse("...") wrapper with a linear prefix/suffix check:
    # the opening must be ``Uri.parse`` plus optional whitespace and ``(``, the
    # expression must end with ``)``, and at least one character (the captured
    # group in the previous form) must sit between them.
    inner = raw
    uri_open_m = re.match(r'Uri\.parse\s*\(', raw)
    if uri_open_m and raw.endswith(")") and uri_open_m.end() < len(raw) - 1:
        inner = raw[uri_open_m.end():-1].strip()
    lit_m = _STRING_LITERAL_RE.fullmatch(inner)
    if lit_m:
        url = lit_m.group(1).strip()
        low = url.lower()
        if low.startswith(("file:///android_asset/", "file:///android_res/")):
            return ("local_asset", C.redact(url))
        # appassets.androidplatform.net is the WebViewAssetLoader's fixed
        # Play-Services domain: a URL there is local by definition even when
        # the loader is built in a sibling class (per-class analysis no
        # longer couples the two facts).
        if low.startswith(_TRUSTED_ASSET_LOADER_PREFIXES):
            return ("local_asset", C.redact(url))
        if low == "about:blank":
            return ("local_blank", "about:blank")
        if low.startswith("https://"):
            return ("remote_https", C.redact(url))
        if low.startswith("http://"):
            return ("remote_http", C.redact(url))
        if low.startswith("file://"):
            return ("file_uri", C.redact(url))
        if low.startswith("content://"):
            return ("content_uri", C.redact(url))
        if low.startswith(("javascript:", "data:")):
            return ("javascript_or_data", C.redact(url))
        return ("other_literal", C.redact(url))

    # Concatenate check for embedded literal prefixes ("https://..." + var or "file:///android_asset/" + page)
    if "file:///android_asset/" in raw or "file:///android_res/" in raw:
        if _INTENT_TAINT_RE.search(raw) or any(
            re.search(rf'\b{re.escape(v)}\b', raw) for v in (intent_vars or set())
        ):
            return ("dynamic_untrusted", C.redact(raw[:120]))
        if not ("http://" in raw or "https://" in raw):
            # Strip quoted string literals; if any identifier/expression remains,
            # the concatenated suffix is dynamic/unknown rather than strictly local.
            remainder = re.sub(r'"[^"\n]*"', "", raw).replace("+", "").strip()
            if not remainder:
                return ("local_asset", C.redact(raw[:120]))
            return ("dynamic_unknown", C.redact(raw[:120]))
    if re.search(r'"https://[^"]*"', raw):
        return ("remote_https", C.redact(raw[:120]))
    if re.search(r'"http://[^"]*"', raw):
        return ("remote_http", C.redact(raw[:120]))
    if re.search(r'"file://[^"]*"', raw):
        return ("file_uri", C.redact(raw[:120]))
    if re.search(r'"content://[^"]*"', raw):
        return ("content_uri", C.redact(raw[:120]))
    if _INTENT_TAINT_RE.search(raw) or any(
        re.search(rf'\b{re.escape(v)}\b', raw) for v in (intent_vars or set())
    ):
        return ("dynamic_untrusted", C.redact(raw[:120]))
    return ("dynamic_unknown", C.redact(raw[:120]))


def _setting_before(settings: list[tuple[str, int | None]], line_no: int | None,
                    default: str) -> str:
    """Value of the last setting call declared before *line_no*.

    WebView settings apply at load time, so a call placed after a load cannot
    protect it: the effective state for a load is the most recent setting
    before the load's line, or the platform default when no call precedes it.
    """
    best: tuple[str, int] | None = None
    for value, line in settings:
        if line is None:
            continue
        if line_no is None or line <= line_no:
            if best is None or line >= best[1]:
                best = (value, line)
    return best[0] if best else default


def _extract_js_interface_catalog(
    files: list[Path],
    src_root: Path,
    app_package: str,
    extra_skip: list[str],
) -> dict[str, list[str]]:
    """Collect @JavascriptInterface methods indexed by simple class name and rel path."""
    catalog: dict[str, list[str]] = {}
    for f in files:
        rel = f.relative_to(src_root).as_posix()
        origin, _ = RC.classify_path(rel, app_package=app_package, extra=extra_skip)
        if origin == "platform":
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if "JavascriptInterface" not in text:
            continue
        masked = _strip_comments_preserve_lines(text)
        methods = list(dict.fromkeys(m.group(1) for m in _JS_INTERFACE_METHOD_RE.finditer(masked)))
        if methods:
            catalog[rel] = methods
            for cm in re.finditer(r'\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b', masked):
                catalog.setdefault(cm.group(1), methods)
    return catalog





def _class_decl_spans(
    structural: str,
) -> list[tuple[int, int, int, int, str, int]]:
    """Every type declaration as ``(start_off, end_off, start_line, end_line, name, depth)``.

    *structural* must be an offset-preserving copy of the source with string
    literals and comments blanked (``_blank_comments_and_strings``), so a
    ``class`` token inside a string cannot form a declaration and braces
    inside strings cannot distort spans.  Kotlin ``object``, interfaces and
    ``enum class`` bodies are boundaries too — the idiomatic home of a
    WebView bridge singleton.  The span runs from the declaration to the
    body's matching closing brace (start of file when the brace never
    closes, so malformed jadx output stays attributable), so an inner class
    declared and closed on one line cannot swallow the outer class's
    remaining methods.  Same-named local classes collapse into one bucket by
    design: findings cannot distinguish them either, so their spelling is
    the coarsest honest attribution key.
    """
    decls: list[tuple[int, int, int, int, str, int]] = []
    depth = 0
    pos = 0
    for m in _TYPE_DECL_RE.finditer(structural):
        seg = structural[pos:m.start()]
        depth += seg.count("{") - seg.count("}")
        pos = m.start()
        start_off = m.start()
        start_line = structural.count("\n", 0, start_off) + 1
        end_off = len(structural) - 1
        open_p = structural.find("{", m.end())
        if open_p != -1:
            bal = 0
            for i in range(open_p, len(structural)):
                if structural[i] == "{":
                    bal += 1
                elif structural[i] == "}":
                    bal -= 1
                    if bal == 0:
                        end_off = i
                        break
        end_line = structural.count("\n", 0, end_off) + 1
        decls.append((start_off, end_off, start_line, end_line, m.group(1), depth))
    return decls


def _class_keys(
    decls: list[tuple[int, int, int, int, str, int]], pkg: str
) -> list[tuple[int, str]]:
    """``(decl_index, attribution_key)`` per declaration, nested as ``Outer$Middle$Inner``.

    Findings reference classes the way the component graph and rule context
    extractors spell them — package-qualified with the full ``$``-joined
    nesting chain — so the keys mirror that spelling for ``by_class`` lookups.
    """
    keys: list[tuple[int, str]] = []
    stack: list[tuple[int, str]] = []  # (depth, qualifier) of enclosing types
    for idx, (_so, _eo, _sl, _el, simple, depth) in enumerate(decls):
        while stack and stack[-1][0] >= depth:
            stack.pop()
        parent = stack[-1][1] if stack else ""
        if parent:
            qual = f"{parent}${simple}"
        else:
            qual = f"{pkg}.{simple}" if pkg else simple
        stack.append((depth, qual))
        keys.append((idx, qual))
    return keys


def analyze_webview_surfaces(
    src_root: Path,
    *,
    app_package: str = "",
    extra_skip: list[str] | None = None,
    include_sdk_sources: bool = False,
    component_graph: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Analyze per-class WebView trust boundaries (URL origin x bridge/file-access surface)."""
    if not src_root or not Path(src_root).exists():
        return {"entries": [], "by_class": {}, "summary": {"surfaces": 0, "by_verdict": {}}}

    root = Path(src_root)
    skip = list(extra_skip or [])
    files = sorted(
        p for p in root.rglob("*")
        if p.is_file() and not p.is_symlink() and p.suffix in (".java", ".kt")
        and p.name not in ("R.java", "BuildConfig.java") and not p.name.startswith("R$")
    )
    js_catalog = _extract_js_interface_catalog(files, root, app_package, skip)

    comp_reach_by_cls: dict[str, dict[str, Any]] = {}
    if isinstance(component_graph, dict):
        for comp in component_graph.get("components") or []:
            if isinstance(comp, dict) and comp.get("id"):
                comp_reach_by_cls[str(comp["id"])] = comp

    entries: list[dict[str, Any]] = []
    by_class: dict[str, dict[str, Any]] = {}

    for f in files:
        rel = f.relative_to(root).as_posix()
        origin, _ = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform" or (origin == "sdk" and not include_sdk_sources):
            continue
        try:
            raw_text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if not _WEBVIEW_INDICATOR_RE.search(raw_text):
            continue
        masked = _strip_comments_preserve_lines(raw_text)
        if not _WEBVIEW_INDICATOR_RE.search(masked):
            continue

        pkg_m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", masked, re.MULTILINE)
        pkg = pkg_m.group(1) if pkg_m else ""
        is_kt_source = (
            (f.suffix == ".kt")
            or ("compiled from: " in raw_text and ".kt" in raw_text)
            or ("@kotlin.Metadata" in raw_text or "@Metadata" in raw_text)
        )

        # Per-class attribution: a fact belongs to the innermost type whose
        # braces contain it, so a hardened local-only bridge never inherits a
        # sibling class's remote URL.  Spans are computed on a string- and
        # comment-blanked copy (offset-preserving), so a ``class`` token or a
        # brace inside a string literal can neither invent a class nor steal
        # facts.  Facts outside every type body (top-level Kotlin helpers,
        # code between classes) and import/package lines belong to a
        # file-level pseudo-entry rather than the first class.
        structural = re.sub(
            r"(?m)^\s*(?:import|package)\b[^\n]*",
            lambda m: " " * len(m.group(0)),
            _blank_comments_and_strings(raw_text),
        )
        spans = _class_decl_spans(structural)
        decl_keys = _class_keys(spans, pkg)
        span_keys = [
            (start_off, end_off, start_line, end_line, key)
            for (start_off, end_off, start_line, end_line, _simple, _depth), (_idx, key)
            in zip(spans, decl_keys, strict=True)
        ]
        # A dedicated file-level pseudo key (the rel path cannot collide with
        # a real class spelling): code outside every type body — top-level
        # Kotlin helpers, code between classes — must not contaminate the
        # first class.
        fallback_key = f"{rel} (file-level)"

        def _owner(line_no: int) -> str:
            best: tuple[int, str] | None = None
            for _so, _eo, start, end, key in span_keys:
                if start <= line_no <= end and (best is None or start > best[0]):
                    best = (start, key)
            return best[1] if best else fallback_key

        def _span_start_off(key: str) -> int:
            for start_off, _eo, _sl, _el, k in span_keys:
                if k == key:
                    return start_off
            return 0

        def _bucket(key: str) -> dict[str, Any]:
            fb = owners.get(key)
            if fb is None:
                fb = owners[key] = {
                    "bridges": [], "message_listeners": [], "loads": [], "js_injections": [],
                    "js_vals": [], "file_access_vals": [], "content_access_vals": [],
                    "from_file_true": False, "univ_file_true": False, "ssl_proceed": False,
                    "mixed_always": False, "override_url": False, "asset_loader": False,
                    "intent_vars": set(), "intent_taint": False,
                }
            return fb

        owners: dict[str, dict[str, Any]] = {}
        # Pass 1 — per-owner settings and taint seeds, so the load
        # classification below can use the owning class's own context.
        # Matching runs on the structural copy: import/package lines are
        # blanked there, so an ``import androidx.webkit.WebViewAssetLoader``
        # cannot seed its neighbour class, while offsets stay identical.
        for m in _INTENT_VAR_DEF_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["intent_vars"].add(m.group(1))
        for m in _ASSET_LOADER_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["asset_loader"] = True
        for m in _INTENT_TAINT_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["intent_taint"] = True
        for m in _JS_ENABLED_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["js_vals"].append(
                (m.group(1), structural.count("\n", 0, m.start()) + 1)
            )
        for m in _FILE_ACCESS_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["file_access_vals"].append(
                (m.group(1), structural.count("\n", 0, m.start()) + 1)
            )
        for m in _CONTENT_ACCESS_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["content_access_vals"].append(
                (m.group(1), structural.count("\n", 0, m.start()) + 1)
            )
        for m in _FILE_URLS_RE.finditer(structural):
            if m.group(1) == "true":
                _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["from_file_true"] = True
        for m in _UNIV_URLS_RE.finditer(structural):
            if m.group(1) == "true":
                _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["univ_file_true"] = True
        for m in _SSL_PROCEED_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["ssl_proceed"] = True
        for m in _OVERRIDE_URL_RE.finditer(structural):
            _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["override_url"] = True
        for m in _MIXED_CONTENT_RE.finditer(structural):
            if "ALWAYS_ALLOW" in m.group(1):
                _bucket(_owner(structural.count("\n", 0, m.start()) + 1))["mixed_always"] = True
        # Cross-class data flow (a helper class extracts an Intent extra and a
        # consumer loads it via a field) is invisible to per-class seeds: when
        # the owning class's own seeds cannot classify a value, the load loops
        # below fall back to this file-wide taint-variable set.
        file_intent_vars = set().union(
            *(fb["intent_vars"] for fb in owners.values())
        ) if owners else set()

        for bm in _BRIDGE_CALL_RE.finditer(masked):
            open_p = masked.find("(", bm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            if close_p == -1:
                continue
            b_args = _split_top_level_args(masked[open_p + 1:close_p])
            obj_expr = b_args[0].strip() if b_args else ""
            raw_b_name = b_args[1].strip() if len(b_args) > 1 else ""
            lit_b = _STRING_LITERAL_RE.fullmatch(raw_b_name)
            b_name = lit_b.group(1).strip() if lit_b else (raw_b_name or "bridge")
            line_no = raw_text.count("\n", 0, bm.start()) + 1
            new_m = re.search(r'\bnew\s+([A-Za-z_][A-Za-z0-9_]*)', obj_expr)
            bridge_cls = new_m.group(1) if new_m else ""
            exposed_methods = js_catalog.get(bridge_cls) or js_catalog.get(rel) or []
            _bucket(_owner(line_no))["bridges"].append({
                "name": C.redact(b_name),
                "bridge_class": C.redact(bridge_cls),
                "exposed_methods": list(exposed_methods[:15]),
                "file": rel,
                "line": line_no,
            })

        for mlm in _WEB_MESSAGE_LISTENER_RE.finditer(masked):
            open_p = masked.find("(", mlm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            if close_p == -1:
                continue
            m_args = _split_top_level_args(masked[open_p + 1:close_p])
            # WebViewCompat.addWebMessageListener(webView, jsObjectName, allowedOriginRules, listener)
            raw_name = m_args[1].strip() if len(m_args) > 1 else ""
            origins_expr = m_args[2].strip() if len(m_args) > 2 else ""
            lit_n = _STRING_LITERAL_RE.fullmatch(raw_name)
            m_name = lit_n.group(1).strip() if lit_n else (raw_name or "webMessage")
            allowed_origins = [o.strip() for o in re.findall(r'"([^"]+)"', origins_expr) if o.strip()]
            has_wildcard = (
                "*" in allowed_origins
                or bool(re.search(r'(?:"\*"|http://\*)', origins_expr))
            )
            ml_line = raw_text.count("\n", 0, mlm.start()) + 1
            _bucket(_owner(ml_line))["message_listeners"].append({
                "name": C.redact(m_name),
                "allowed_origins": [C.redact(o) for o in allowed_origins[:6]],
                # An origin rule expression that yielded no literal origins is
                # unresolved, not scoped: its restriction cannot be claimed.
                "origins_resolved": bool(allowed_origins),
                "wildcard_origin": has_wildcard,
                "file": rel,
                "line": ml_line,
            })

        for lm in _LOAD_URL_RE.finditer(masked):
            open_p = masked.find("(", lm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            arg_str = masked[open_p + 1:close_p] if close_p != -1 else ""
            first_arg = _first_top_level_arg(arg_str)
            lm_line = raw_text.count("\n", 0, lm.start()) + 1
            owner_key = _owner(lm_line)
            fb = _bucket(owner_key)
            o_cls, sample = classify_webview_url(
                first_arg,
                intent_vars=fb["intent_vars"],
                has_asset_loader=fb["asset_loader"],
            )
            if o_cls == "dynamic_unknown" and file_intent_vars - fb["intent_vars"]:
                # The owner's scope cannot explain the value, but another
                # class in this file seeds taint variables — retry file-wide
                # so a helper→consumer field flow is not under-classified.
                o_cls, sample = classify_webview_url(
                    first_arg,
                    intent_vars=file_intent_vars,
                    has_asset_loader=fb["asset_loader"],
                )
            # Propagate method-level intent taint if argument is an unknown local variable
            if o_cls == "dynamic_unknown" and fb["intent_taint"] and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", first_arg):
                # Check if same method contains getStringExtra/getData before loadUrl —
                # the look-back stays inside the owning class's body so a
                # sibling's taint site cannot confirm this load.
                back_ctx = masked[max(_span_start_off(owner_key), lm.start() - 600):lm.start()]
                if _INTENT_TAINT_RE.search(back_ctx):
                    o_cls = "dynamic_untrusted"
            fb["loads"].append({
                "api": "postUrl" if "postUrl" in lm.group(0) else "loadUrl",
                "origin_class": o_cls,
                "origin": sample,
                "file": rel,
                "line": lm_line,
            })

        for ldm in _LOAD_DATA_BASE_RE.finditer(masked):
            open_p = masked.find("(", ldm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            arg_str = masked[open_p + 1:close_p] if close_p != -1 else ""
            base_arg = _first_top_level_arg(arg_str)
            fb = _bucket(_owner(raw_text.count("\n", 0, ldm.start()) + 1))
            if base_arg in ("null", '""', "''", ""):
                o_cls, sample = ("local_blank", "null")
            else:
                o_cls, sample = classify_webview_url(
                    base_arg,
                    intent_vars=fb["intent_vars"],
                    has_asset_loader=fb["asset_loader"],
                )
                if o_cls == "dynamic_unknown" and file_intent_vars - fb["intent_vars"]:
                    # Cross-class flow fallback, as in the loadUrl loop.
                    o_cls, sample = classify_webview_url(
                        base_arg,
                        intent_vars=file_intent_vars,
                        has_asset_loader=fb["asset_loader"],
                    )
            fb["loads"].append({
                "api": "loadDataWithBaseURL",
                "origin_class": o_cls,
                "origin": sample,
                "file": rel,
                "line": raw_text.count("\n", 0, ldm.start()) + 1,
            })

        for ldm in _LOAD_DATA_RE.finditer(masked):
            open_p = masked.find("(", ldm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            arg_str = masked[open_p + 1:close_p] if close_p != -1 else ""
            data_arg = _first_top_level_arg(arg_str)
            fb = _bucket(_owner(raw_text.count("\n", 0, ldm.start()) + 1))
            back_ctx = masked[max(0, ldm.start() - 600):ldm.start()]
            o_cls, sample = _classify_webview_data_html(
                data_arg,
                intent_vars=fb["intent_vars"],
                has_taint_ctx=bool(_INTENT_TAINT_RE.search(back_ctx)),
                is_kt=is_kt_source,
            )
            if o_cls == "dynamic_unknown" and file_intent_vars - fb["intent_vars"]:
                # Cross-class flow fallback, as in the loadUrl loop.
                o_cls, sample = _classify_webview_data_html(
                    data_arg,
                    intent_vars=file_intent_vars,
                    has_taint_ctx=bool(_INTENT_TAINT_RE.search(back_ctx)),
                    is_kt=is_kt_source,
                )
            fb["loads"].append({
                "api": "loadData",
                "origin_class": o_cls,
                "origin": sample,
                "file": rel,
                "line": raw_text.count("\n", 0, ldm.start()) + 1,
            })

        for ejm in _EVALUATE_JS_RE.finditer(masked):
            open_p = masked.find("(", ejm.start())
            close_p = _matching_paren(masked, open_p) if open_p != -1 else -1
            arg_str = masked[open_p + 1:close_p] if close_p != -1 else ""
            script_arg = _first_top_level_arg(arg_str)
            back_ctx = masked[max(0, ejm.start() - 600):ejm.start()]
            is_dyn, is_tainted = _is_dynamic_js_expr(
                script_arg,
                is_kt=is_kt_source,
                intent_vars=_bucket(_owner(raw_text.count("\n", 0, ejm.start()) + 1))["intent_vars"],
                has_taint_ctx=bool(_INTENT_TAINT_RE.search(back_ctx)),
            )
            if is_dyn and not is_tainted and file_intent_vars:
                # Cross-class flow fallback: a sibling's seeded variable used
                # in this injection keeps its taint.
                is_dyn, is_tainted = _is_dynamic_js_expr(
                    script_arg,
                    is_kt=is_kt_source,
                    intent_vars=file_intent_vars,
                    has_taint_ctx=bool(_INTENT_TAINT_RE.search(back_ctx)),
                )
            if is_dyn:
                _bucket(_owner(raw_text.count("\n", 0, ejm.start()) + 1))["js_injections"].append({
                    "api": "evaluateJavascript",
                    "tainted": is_tainted,
                    "sample": C.redact(script_arg[:120]),
                    "file": rel,
                    "line": raw_text.count("\n", 0, ejm.start()) + 1,
                })

        # One trust-boundary entry per class, from that class's own facts.
        for cls_name, fb in owners.items():
            entry = _surface_entry(cls_name, fb, rel, comp_reach_by_cls)
            if entry is not None:
                entries.append(entry)
                by_class[cls_name] = entry

    by_verdict: dict[str, int] = {}
    for e in entries:
        v = e["verdict"]
        by_verdict[v] = by_verdict.get(v, 0) + 1

    return C.redact_data({
        "entries": entries,
        "by_class": by_class,
        "summary": {
            "surfaces": len(entries),
            "by_verdict": by_verdict,
        },
    })


def _surface_entry(
    cls_name: str,
    fb: dict[str, Any],
    rel: str,
    comp_reach_by_cls: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    """Build one class's trust-boundary entry from that class's own facts.

    Returns ``None`` when the class configures nothing and observes nothing —
    the per-class equivalent of the historical file-level skip.
    """
    js_vals = fb["js_vals"]
    file_access_vals = fb["file_access_vals"]
    content_access_vals = fb["content_access_vals"]
    from_file_true = fb["from_file_true"]
    univ_file_true = fb["univ_file_true"]
    has_ssl_proceed = fb["ssl_proceed"]
    has_override_url = fb["override_url"]
    has_mixed_always = fb["mixed_always"]
    has_asset_loader = fb["asset_loader"]
    bridges = fb["bridges"]
    message_listeners = fb["message_listeners"]
    loads = fb["loads"]
    js_injections = fb["js_injections"]

    # Order-aware setting tuples match content_access_vals; JS and file access
    # stay conservative (any ``true`` call in the class keeps the capability
    # visible regardless of call order, because WebView mutators apply to
    # subsequent and previously loaded content).
    js_enabled = any(v == "true" for v, _ in js_vals)
    file_access_true = any(v == "true" for v, _ in file_access_vals)
    content_access_explicit = (
        content_access_vals[-1][0] if content_access_vals else "default"
    )

    origin_classes = {ld["origin_class"] for ld in loads}
    trusted_origins = {"local_asset", "local_blank"}

    has_untrusted_load = bool(origin_classes & _UNTRUSTED_ORIGIN_CLASSES)
    strictly_local_loads = (
        bool(origin_classes & trusted_origins) or has_asset_loader
    ) and not (origin_classes - trusted_origins)
    # allowContentAccess defaults to true, so a load is protected only when a
    # setAllowContentAccess(false) call precedes it: a later disable, or a
    # re-enable after one, keeps the load exposed.
    content_access_exposed = any(v == "true" for v, _ in content_access_vals) or any(
        _setting_before(content_access_vals, ld.get("line"), "true") != "false"
        for ld in loads
        if ld.get("origin_class") in _UNTRUSTED_ORIGIN_CLASSES
    )
    wildcard_message_listener = any(
        ml.get("wildcard_origin") for ml in message_listeners
    )
    unresolved_message_origins = any(
        not ml.get("origins_resolved", True) for ml in message_listeners
    )
    origin_scoped_messaging = bool(message_listeners) and not wildcard_message_listener and not unresolved_message_origins

    only_basic_file_or_bridge = not (from_file_true or univ_file_true or has_ssl_proceed or has_mixed_always)
    has_any_surface = bool(
        bridges or message_listeners or js_enabled or file_access_true or from_file_true
        or univ_file_true or has_ssl_proceed or has_asset_loader
        or has_mixed_always or loads or js_injections
        or any(v == "true" for v, _ in content_access_vals)
    )
    if not has_any_surface:
        # All configured settings are explicitly disabled (e.g., setJavaScriptEnabled(false))
        if not js_vals and not file_access_vals and not content_access_vals:
            return None
        verdict = "clean_disabled"
        reason = "WebView JS and file access explicitly disabled; no bridges or remote loads"
    elif (bridges or wildcard_message_listener) and has_untrusted_load:
        verdict = "remote_or_untrusted_to_bridge"
        sample_origins = ", ".join(sorted({ld["origin"] for ld in loads if ld["origin"]})[:3])
        bridge_names = [b["name"] for b in bridges]
        if wildcard_message_listener:
            bridge_names.extend(
                f"addWebMessageListener({ml['name']}, *)"
                for ml in message_listeners if ml.get("wildcard_origin")
            )
        bridge_desc = (
            f"addJavascriptInterface ({', '.join(bridge_names)})"
            if bridges
            else ", ".join(bridge_names)
        )
        reason = (
            f"untrusted/remote origin ({sample_origins or 'dynamic URL'}) reaches {bridge_desc}"
        )
    elif (
        strictly_local_loads
        and only_basic_file_or_bridge
        and not js_injections
        and not content_access_exposed
        and (bridges or file_access_true or has_asset_loader or origin_scoped_messaging)
    ):
        verdict = "trusted_local_only"
        asset_note = "WebViewAssetLoader" if has_asset_loader and not origin_classes else "local asset origin only"
        reason = f"strictly local trusted content ({asset_note}); no remote or untrusted URL loads observed"
    elif (
        origin_scoped_messaging
        and not bridges
        and not from_file_true
        and not univ_file_true
        and not file_access_true
        and not has_ssl_proceed
        and not has_mixed_always
        and not js_injections
        and not content_access_exposed
    ):
        verdict = "origin_scoped_messaging"
        scoped = ", ".join(
            o for ml in message_listeners for o in (ml.get("allowed_origins") or [])
        )[:120]
        reason = (
            f"origin-scoped WebViewCompat.addWebMessageListener ({scoped or 'restricted origins'}) "
            "replaces @JavascriptInterface"
        )
    elif (
        bridges
        or wildcard_message_listener
        or unresolved_message_origins
        or from_file_true
        or univ_file_true
        or (file_access_true and not strictly_local_loads)
        or (any(v == "true" for v, _ in content_access_vals) and not strictly_local_loads)
    ):
        verdict = "unverified_origin"
        flags_desc = []
        if bridges:
            flags_desc.append(f"bridge={','.join(b['name'] for b in bridges)}")
        if wildcard_message_listener:
            flags_desc.append("wildcard addWebMessageListener('*')")
        if unresolved_message_origins:
            flags_desc.append("addWebMessageListener with unresolved origin rules (treated as unknown, not scoped)")
        if univ_file_true or from_file_true:
            flags_desc.append("universal/file URL access enabled")
        if has_ssl_proceed:
            flags_desc.append("SSL error proceed()")
        if any(v == "true" for v, _ in content_access_vals):
            flags_desc.append("setAllowContentAccess(true)")
        reason = (
            f"bridge/file surface ({', '.join(flags_desc)}) configured without static loadUrl() origin trace; "
            "do not assume remote JS exploitability without confirming loaded origin"
        )
    elif has_untrusted_load or has_ssl_proceed or has_mixed_always or has_override_url or js_injections or content_access_exposed:
        verdict = "remote_or_untrusted_no_bridge"
        details: list[str] = []
        if js_injections:
            details.append("dynamic evaluateJavascript sink")
        if content_access_exposed:
            details.append("allowContentAccess enabled with untrusted load")
        suffix = f" ({'; '.join(details)})" if details else ""
        reason = f"remote/dynamic URL or TLS/redirect handler without addJavascriptInterface bridge{suffix}"
    else:
        verdict = "clean_disabled"
        reason = "WebView configured without bridges or untrusted loads"

    comp_info = comp_reach_by_cls.get(cls_name) or {}
    return {
        "cls": cls_name,
        "file": rel,
        "verdict": verdict,
        "reason": reason,
        "bridges": bridges,
        "message_listeners": message_listeners,
        "origin_scoped_messaging": origin_scoped_messaging,
        "loads": loads,
        "js_injections": js_injections,
        "origin_classes": sorted(origin_classes),
        "js_enabled": js_enabled,
        "file_access": file_access_true,
        "allow_content_access": content_access_explicit,
        "content_access_exposed": content_access_exposed,
        "file_access_from_file_urls": from_file_true,
        "universal_access_from_file_urls": univ_file_true,
        "has_asset_loader": has_asset_loader,
        "ssl_error_proceed": has_ssl_proceed,
        "should_override_url": has_override_url,
        "mixed_content_unsafe": has_mixed_always,
        "component_reachability": comp_info.get("reachability") or "",
    }


def _finding_classes(f: RM.Finding | dict) -> list[str]:
    out: list[str] = []
    if isinstance(f, dict):
        ext = f.get("extra") if isinstance(f.get("extra"), dict) else {}
        if f.get("cls"):
            out.append(str(f["cls"]))
        elif ext.get("cls"):
            out.append(str(ext["cls"]))
        for loc in (f.get("locations") or ext.get("locations") or []):
            if isinstance(loc, dict) and loc.get("cls"):
                c = str(loc["cls"])
                if c not in out:
                    out.append(c)
    else:
        if f.extra.get("cls"):
            out.append(str(f.extra["cls"]))
        for loc in (f.extra.get("locations") or []):
            if isinstance(loc, dict) and loc.get("cls"):
                c = str(loc["cls"])
                if c not in out:
                    out.append(c)
    return out


def annotate_webview_findings(
    findings: list[RM.Finding] | list[dict],
    webview_model: dict[str, Any] | None,
) -> list[RM.Finding] | list[dict]:
    """Attach trust-boundary annotations and calibrate bridge/file findings."""
    if not isinstance(webview_model, dict) or not webview_model.get("entries"):
        return findings

    by_class = webview_model.get("by_class") or {}
    # Per-class analysis yields several entries per file; a file-scoped
    # finding (no class anchor) is considered against every class entry in
    # that file, preserving the historical whole-file semantics.
    by_file: dict[str, list[dict[str, Any]]] = {}
    for e in (webview_model.get("entries") or []):
        if isinstance(e, dict) and e.get("file"):
            by_file.setdefault(str(e["file"]), []).append(e)
    if not by_class and not by_file:
        return findings

    def _finding_files(item: RM.Finding | dict) -> list[str]:
        out_f: list[str] = []
        loc_s = str((item.get("location") if isinstance(item, dict) else item.location) or "")
        if loc_s:
            out_f.append(loc_s.rsplit(":", 1)[0] if ":" in loc_s else loc_s)
        locs = (
            (item.get("locations") or (item.get("extra") or {}).get("locations") or [])
            if isinstance(item, dict)
            else (item.extra.get("locations") or [])
        )
        for lc in locs:
            if isinstance(lc, dict) and lc.get("file"):
                fn = str(lc["file"])
                if fn not in out_f:
                    out_f.append(fn)
        return out_f

    for f in findings:
        rid = str(f.get("rule_id") if isinstance(f, dict) else f.rule_id)
        if rid not in WEBVIEW_RULE_IDS:
            continue
        classes = _finding_classes(f)
        matched: list[dict[str, Any]] = []
        seen_ids: set[int] = set()
        for c in classes:
            entry_m = by_class.get(c) or by_class.get(c.split("$", 1)[0])
            # Dedupe by identity: whole-dict equality would silently drop a
            # class's verdict if two entries ever converged on equal content.
            if entry_m is not None and id(entry_m) not in seen_ids:
                seen_ids.add(id(entry_m))
                matched.append(entry_m)
        if not matched:
            for rel_f in _finding_files(f):
                for entry_m in by_file.get(rel_f) or []:
                    if id(entry_m) not in seen_ids:
                        seen_ids.add(id(entry_m))
                        matched.append(entry_m)
        if not matched:
            continue

        verdicts = [m["verdict"] for m in matched]
        # Worst / most specific trust-boundary verdict among affected classes
        priority = (
            "remote_or_untrusted_to_bridge",
            "unverified_origin",
            "remote_or_untrusted_no_bridge",
            "origin_scoped_messaging",
            "trusted_local_only",
            "clean_disabled",
        )
        verdict = next((v for v in priority if v in verdicts), verdicts[0])
        chosen = next((m for m in matched if m["verdict"] == verdict), matched[0])
        note = str(chosen.get("reason") or verdict)

        if rid == "WEB-ASSET-LOADER":
            verdict = "trusted_local_only"
            note = "WebViewAssetLoader domain-scoped local asset handler"

        # Downgrade JS bridge (or basic setAllowFileAccess without *FromFileURLs)
        # when all affected WebView surfaces strictly load local asset content.
        all_local = all(v == "trusted_local_only" for v in verdicts)
        has_from_file = any(
            m.get("file_access_from_file_urls") or m.get("universal_access_from_file_urls")
            for m in matched
        )
        code_flows: list[dict[str, Any]] = []
        if verdict == "remote_or_untrusted_to_bridge":
            for m in matched:
                if m.get("verdict") != "remote_or_untrusted_to_bridge":
                    continue
                for ld in (m.get("loads") or [])[:2]:
                    code_flows.append({
                        "file": ld.get("file") or m.get("file") or "",
                        "line": ld.get("line"),
                        "detail": f"{ld.get('api')}({ld.get('origin') or ld.get('origin_class')})",
                    })
                for br in (m.get("bridges") or [])[:2]:
                    code_flows.append({
                        "file": br.get("file") or m.get("file") or "",
                        "line": br.get("line"),
                        "detail": f"addJavascriptInterface({br.get('name')})",
                    })
        elif rid == "WEB-EVALUATE-JS":
            for m in matched:
                for inj in (m.get("js_injections") or [])[:2]:
                    code_flows.append({
                        "file": inj.get("file") or m.get("file") or "",
                        "line": inj.get("line"),
                        "detail": f"evaluateJavascript({inj.get('sample')})",
                    })

        if isinstance(f, dict):
            f["trust_boundary"] = verdict
            f["trust_boundary_annotation"] = note
            if code_flows and "code_flows" not in f:
                f["code_flows"] = code_flows
            if rid == "WEB-JS-BRIDGE" and all_local:
                f["severity"] = "low"
                f["confidence"] = "potential"
                if "[trust boundary: trusted_local_only]" not in str(f.get("evidence") or ""):
                    f["evidence"] = f"{f.get('evidence', '')} [trust boundary: trusted_local_only]".strip()
            elif rid == "WEB-FILE-ACCESS" and all_local and not has_from_file:
                f["severity"] = "low"
                f["confidence"] = "potential"
                if "[trust boundary: trusted_local_only]" not in str(f.get("evidence") or ""):
                    f["evidence"] = f"{f.get('evidence', '')} [trust boundary: trusted_local_only]".strip()
            elif rid == "WEB-JS-BRIDGE" and verdict == "remote_or_untrusted_to_bridge":
                f["confidence"] = "likely"
        else:
            f.extra["trust_boundary"] = verdict
            f.extra["trust_boundary_annotation"] = note
            if code_flows and "code_flows" not in f.extra:
                f.extra["code_flows"] = code_flows
            if rid == "WEB-JS-BRIDGE" and all_local:
                f.severity = "low"
                f.confidence = "potential"
                if "[trust boundary: trusted_local_only]" not in str(f.evidence or ""):
                    f.evidence = f"{f.evidence} [trust boundary: trusted_local_only]".strip()
            elif rid == "WEB-FILE-ACCESS" and all_local and not has_from_file:
                f.severity = "low"
                f.confidence = "potential"
                if "[trust boundary: trusted_local_only]" not in str(f.evidence or ""):
                    f.evidence = f"{f.evidence} [trust boundary: trusted_local_only]".strip()
            elif rid == "WEB-JS-BRIDGE" and verdict == "remote_or_untrusted_to_bridge":
                f.confidence = "likely"

    return findings
