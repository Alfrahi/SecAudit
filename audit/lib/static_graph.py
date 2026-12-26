"""Component, permission, deep-link, provider-path, and PendingIntent graph analysis."""
from __future__ import annotations

import json
import re
import time
from collections import deque
from pathlib import Path
from typing import Any

from . import android_permissions as AP
from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from .static_common import (
    _BRACE_OR_SEMI_RE,
    _KT_FUN_RE,
    _JavaKotlinContextIndex,
    _classify_open_brace,
    _extract_java_kotlin_context,
    _matching_paren,
    _mk,
    _split_top_level_args,
    _strip_comments_preserve_lines,
)
from .static_manifest import _paths_findings, _provider_paths_refs, is_launcher_exempt, is_launcher_filter

GRAPH_SCHEMA_VERSION = "1.0"
_ASSETLINKS_MAX_BYTES = 1024 * 1024
_DEFAULT_MAX_NODES = 500
_DEFAULT_MAX_EDGES = 2000

_EXTRA_KEY_RE = re.compile(
    r'\bget(?:String|CharSequence|Int|Long|Boolean|Float|Double|Parcelable|Serializable|Bundle|Byte|Short)Extra'
    r'\s*\(\s*"([^"\n]{1,80})"'
)
_GET_DATA_RE = re.compile(r'\bgetData(?:String)?\s*\(')
_OPENFILE_METHOD_RE = re.compile(
    r'(?:ParcelFileDescriptor\s+openFile|fun\s+openFile)\s*\([^)]*\)'
)
_CANONICAL_PATH_RE = re.compile(
    r'\b(?:canonicalPath|getCanonicalPath|getCanonicalFile|normalize)\b|startsWith\s*\('
)
_HELPER_CALL_RE = re.compile(
    r'(?:(?:new\s+)?([A-Z][A-Za-z0-9_]*)\s*\([^)]*\)\s*\.\s*([a-zA-Z_][A-Za-z0-9_]*)\s*\('
    r'|\b([A-Z][A-Za-z0-9_]*)\s*\.\s*([a-zA-Z_][A-Za-z0-9_]*)\s*\()'
)
_VAR_METHOD_CALL_RE = re.compile(r'\b([a-z_][A-Za-z0-9_]*)\s*(?:\?\.|\.)\s*([a-zA-Z_][A-Za-z0-9_]*)\s*\(')
_VAR_TYPE_DECL_RE = re.compile(
    r'\b([A-Z][A-Za-z0-9_]*)\s+([a-z_][A-Za-z0-9_]*)\b'
    r'|\b(?:val|var)\s+([a-z_][A-Za-z0-9_]*)\s*(?::\s*([A-Z][A-Za-z0-9_]*))?\s*=\s*(?:new\s+)?([A-Z][A-Za-z0-9_]*)\s*\('
    r'|\b([a-z_][A-Za-z0-9_]*)\s*:\s*([A-Z][A-Za-z0-9_]*)\b'
)
_PI_CALL_RE = re.compile(
    r'PendingIntent\s*\.\s*(get(?:Activity|Activities|Service|Broadcast|ForegroundService))\s*\('
)
_CREATOR_VALIDATION_RE = re.compile(
    r'\b(?:Binder\.getCallingUid|getCallingPackage|getCallingActivity|checkCallingPermission|checkCallingOrSelfPermission)\b'
)
_EXPLICIT_INTENT_MOD_RE = re.compile(
    r'\.(?:setClass|setClassName|setComponent|setPackage)\s*\('
)
_NEW_INTENT_VAR_RE = re.compile(
    r'(?:\b(?:final\s+)?Intent\s+|\b(?:val|var)\s+)([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*Intent\s*)?=\s*(?:new\s+)?Intent\s*\(([^)]*)\)'
)
_INLINE_EXPLICIT_INTENT_RE = re.compile(
    r'(?:new\s+)?Intent\s*\([^)]*(?:\.class\b|::class\b|ComponentName\b)'
)
_MAX_HELPER_HOPS = 3
_SMALI_PI_CALL_RE = re.compile(
    r'invoke-static(?:/range)?\s+\{([^}]+)\}\s*,\s*'
    r'Landroid/app/PendingIntent;->(get(?:Activity|Activities|Service|Broadcast|ForegroundService))\('
)
_SMALI_CONST_INT_RE = re.compile(
    r'^\s*const(?:/4|/16|/high16)?\s+([vp]\d+)\s*,\s*(-?(?:0x[0-9a-fA-F]+|\d+))'
)
_SMALI_SGET_FLAG_RE = re.compile(
    r'^\s*sget\s+([vp]\d+)\s*,\s*Landroid/app/PendingIntent;->(FLAG_IMMUTABLE|FLAG_MUTABLE|FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT):I'
)
_SMALI_MOVE_RE = re.compile(r'^\s*move(?:/from16|/16)?\s+([vp]\d+)\s*,\s*([vp]\d+)')
_SMALI_OR_INT_2_RE = re.compile(r'^\s*or-int/2addr\s+([vp]\d+)\s*,\s*([vp]\d+)')
_SMALI_OR_INT_3_RE = re.compile(r'^\s*or-int\s+([vp]\d+)\s*,\s*([vp]\d+)\s*,\s*([vp]\d+)')
_SMALI_OR_LIT_RE = re.compile(
    r'^\s*or-int/lit(?:8|16)\s+([vp]\d+)\s*,\s*([vp]\d+)\s*,\s*(-?(?:0x[0-9a-fA-F]+|\d+))'
)
_SMALI_EXPLICIT_INTENT_RE = re.compile(
    r'Landroid/content/Intent;->(?:<init>\(Landroid/content/Context;Ljava/lang/Class;\)|set(?:Class|ClassName|Component|Package)\()'
)
_SMALI_CREATOR_CHECK_RE = re.compile(
    r'(?:getCallingUid|getCallingPackage|getCallingActivity|checkCallingPermission|checkCallingOrSelfPermission|getCreatorPackage|getCreatorUid)'
)


def _positive_bound(raw: Any, default: int, *, minimum: int = 1) -> int:
    if isinstance(raw, bool):
        return default
    try:
        val = int(raw)
        return val if val >= minimum else default
    except (TypeError, ValueError):
        return default


def _read_local_assetlinks(ap: Path | None) -> dict[str, Any]:
    """Read bundled Digital Asset Links JSON if present (strictly offline).

    URL-handling relations and ``web`` ``site`` hosts are collected alongside
    the verified package names, because App Link verification needs both the
    matching package *and* a relation that actually grants URL handling —
    reporting ``verified_local`` from the package name alone would let an app
    self-attest App Links verification it has not been granted.
    """
    if not ap or not Path(ap).exists():
        return {"present": False, "path": None, "packages": [], "hosts": [], "relations": [], "error": None}
    root = Path(ap).resolve()
    candidates = (
        Path(ap) / "assets" / ".well-known" / "assetlinks.json",
        Path(ap) / "res" / "raw" / "assetlinks.json",
    )
    best_error: str | None = None
    best_path: str | None = None
    for cand in candidates:
        if not cand.exists() or cand.is_symlink() or not cand.is_file():
            continue
        cand_rel = cand.relative_to(ap).as_posix()
        try:
            if not cand.resolve().is_relative_to(root):
                continue
            if cand.stat().st_size > _ASSETLINKS_MAX_BYTES:
                # Track the error but try the next candidate
                if best_error is None:
                    best_error = "assetlinks_size_cap_exceeded"
                    best_path = cand_rel
                continue
            parsed = json.loads(cand.read_text(encoding="utf-8", errors="replace"))
        except Exception as exc:
            if best_error is None:
                best_error = f"invalid_json: {exc}"
                best_path = cand_rel
            continue
        pkgs: set[str] = set()
        hosts: set[str] = set()
        relations: set[str] = set()
        if isinstance(parsed, list):
            for entry in parsed:
                if not isinstance(entry, dict):
                    continue
                for rel in entry.get("relation") or []:
                    rel_s = str(rel or "").strip()
                    if rel_s:
                        relations.add(rel_s)
                target = entry.get("target")
                if not isinstance(target, dict):
                    continue
                ns = str(target.get("namespace") or "").strip()
                if ns == "android_app":
                    pkg_name = str(target.get("package_name") or "").strip()
                    if pkg_name:
                        pkgs.add(pkg_name)
                elif ns == "web":
                    # Hosts this statement covers, normalised to the bare host
                    # so it can be compared to the deeplink's android:host.
                    site = str(target.get("site") or "").strip().lower()
                    if site:
                        site = site.split("://", 1)[-1].split("/", 1)[0].rstrip(".")
                        if site:
                            hosts.add(site)
        return {
            "present": True,
            "path": cand_rel,
            "packages": sorted(pkgs),
            "hosts": sorted(hosts),
            "relations": sorted(relations),
            "error": None,
        }
    if best_error:
        return {
            "present": True, "path": best_path, "packages": [], "hosts": [],
            "relations": [], "error": best_error,
        }
    return {
        "present": False, "path": None, "packages": [], "hosts": [],
        "relations": [], "error": None,
    }


def _grants_url_handling(assetlinks: dict[str, Any], host: str | None) -> bool:
    """True when a local assetlinks statement grants URL handling for *host*.

    ``delegate_permission/common.handle_all_urls`` (or an ``.well-known/``
    host-scoped variant) is what actually verifies App Links.  When ``web``
    targets are present the host must be covered by one of them; statements that
    carry no ``web`` target at all use the relation alone, which is the normal
    single-statement form.
    """
    relations = {
        str(r or "").strip().lower()
        for r in (assetlinks.get("relations") or []) if str(r or "").strip()
    }
    if not any("handle_all_urls" in r for r in relations):
        return False
    web_hosts = [
        str(h or "").strip().lower().split("://", 1)[-1].split("/", 1)[0]
        for h in (assetlinks.get("hosts") or []) if str(h or "").strip()
    ]
    if not web_hosts:
        return True
    host_s = str(host or "").strip().lower().rstrip("/")
    if not host_s:
        return False
    return any(host_s == wh or host_s.endswith("." + wh) or wh.endswith("." + host_s) for wh in web_hosts)


def _perm_level(
    perm_name: str | None,
    custom_map: dict[str, str],
    uses_perms: set[str],
    app_package: str,
) -> tuple[str | None, bool]:
    """Classify a permission string into (protection_level, is_undeclared_app_custom).

    Delegates to the shared platform permission evaluator so the graph and
    the manifest guard decisions resolve protection levels identically.
    """
    return AP.classify(perm_name, custom_map, uses_perms, app_package)


def _expand_smali_regs(raw_regs: str) -> list[str]:
    """Expand Smali invoke register list ``v0, v1`` or ``v0 .. v3``."""
    s = raw_regs.strip()
    if ".." in s:
        m = re.match(r'^([vp])(\d+)\s*\.\.\s*([vp])(\d+)$', s)
        if m and m.group(1) == m.group(3):
            pfx = m.group(1)
            lo, hi = int(m.group(2)), int(m.group(4))
            if hi >= lo and hi - lo < 32:
                return [f"{pfx}{n}" for n in range(lo, hi + 1)]
    return [r.strip() for r in s.split(",") if r.strip()]


def _parse_smali_int(lit: str) -> int | None:
    try:
        return int(lit, 0)
    except ValueError:
        return None


_SMALI_ROOT_NAME_RE = re.compile(r"smali(?:_classes(\d+))?")


def _smali_roots(ap: Path | None) -> list[Path]:
    """Existing smali roots of an apktool tree: ``smali/`` + ``smali_classesN/``.

    Multi-dex APKs decode to one root per dex; scanning only ``smali/``
    would silently drop every class jadx could not decompile that lives in
    a later dex.  Roots sort dex-first (``smali`` before ``smali_classes2``
    before ``smali_classes10`` — numeric, not lexicographic).
    """
    if not ap:
        return []
    ap = Path(ap)
    if not ap.is_dir():
        return []

    def _dex_order(p: Path) -> tuple[int, int]:
        m = _SMALI_ROOT_NAME_RE.fullmatch(p.name)
        return (0, 0) if not m or not m.group(1) else (1, int(m.group(1)))

    return sorted(
        (p for p in ap.glob("smali*")
         if p.is_dir() and _SMALI_ROOT_NAME_RE.fullmatch(p.name)),
        key=_dex_order,
    )


def _scan_smali_handler_facts(
    smali_roots: Path | list[Path] | None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Smali fallback scan for consumed extras, openFile, and PendingIntent mutability.

    Accepts a single smali root or a list (one per dex).  Reported
    ``file``/``location`` paths keep their smali-root directory prefix
    (``smali/...``, ``smali_classes2/...``) so they match the
    apktool-relative form the smali rule scanner reports.  A class name
    seen in two roots (duplicate class across dexes — pathological, apktool
    places a class in exactly one) keeps the first root's record while
    later roots' extras still append into it.
    """
    by_class: dict[str, dict[str, Any]] = {}
    pending_intents: list[dict[str, Any]] = []
    if smali_roots is None:
        return by_class, pending_intents
    roots = [Path(r) for r in smali_roots] if isinstance(smali_roots, list) else [Path(smali_roots)]
    roots = [r for r in roots if r.is_dir()]
    if not roots:
        return by_class, pending_intents
    for smali_root in roots:
        for sf in sorted(smali_root.rglob("*.smali")):
            if sf.is_symlink() or not sf.is_file():
                continue
            try:
                text = sf.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            cls_m = re.search(r"^\s*\.class\b[^\n]*?\s(L[^;\s]+;)", text, re.MULTILINE)
            if not cls_m:
                continue
            raw_smali_cls = cls_m.group(1)
            cls_name = SC.normalize_class_name(raw_smali_cls)
            rel = f"{smali_root.name}/{sf.relative_to(smali_root).as_posix()}"
            info = by_class.setdefault(cls_name, {
                "file": rel,
                "extras": [],
                "uses_get_data": "getData()" in text or "getDataString()" in text,
                "open_file": "openFile(Landroid/net/Uri;" in text,
                "open_file_canonicalized": any(
                    kw in text for kw in ("getCanonicalPath", "canonicalPath", "startsWith")
                ),
                "helpers": set(),
            })
            for em in re.finditer(r'const-string\s+[vp]\d+,\s*"([^"\n]{1,64})"[\s\S]{0,120}?->get\w*Extra\(', text):
                val = C.redact(em.group(1))
                if val not in info["extras"]:
                    info["extras"].append(val)

            if "Landroid/app/PendingIntent;->get" not in text:
                continue

            lines = text.splitlines()
            cur_method = ""
            reg_ints: dict[str, int] = {}
            reg_syms: dict[str, set[str]] = {}
            method_start_idx = 0
            for idx, line in enumerate(lines, start=1):
                stripped = line.strip()
                if stripped.startswith(".method "):
                    cur_method = stripped.rsplit(" ", 1)[-1].split("(", 1)[0]
                    reg_ints = {}
                    reg_syms = {}
                    method_start_idx = idx
                    continue
                if stripped.startswith(".end method"):
                    cur_method = ""
                    reg_ints = {}
                    reg_syms = {}
                    continue

                cm = _SMALI_CONST_INT_RE.match(line)
                if cm:
                    val = _parse_smali_int(cm.group(2))
                    if val is not None:
                        reg_ints[cm.group(1)] = val
                        reg_syms.pop(cm.group(1), None)
                    continue
                sm_flag = _SMALI_SGET_FLAG_RE.match(line)
                if sm_flag:
                    reg_syms[sm_flag.group(1)] = {sm_flag.group(2)}
                    reg_ints.pop(sm_flag.group(1), None)
                    continue
                mm = _SMALI_MOVE_RE.match(line)
                if mm:
                    dst, src_r = mm.group(1), mm.group(2)
                    if src_r in reg_ints:
                        reg_ints[dst] = reg_ints[src_r]
                    if src_r in reg_syms:
                        reg_syms[dst] = set(reg_syms[src_r])
                    continue
                o2 = _SMALI_OR_INT_2_RE.match(line)
                if o2:
                    r1, r2 = o2.group(1), o2.group(2)
                    if r1 in reg_ints and r2 in reg_ints:
                        reg_ints[r1] = reg_ints[r1] | reg_ints[r2]
                    if r1 in reg_syms or r2 in reg_syms:
                        reg_syms[r1] = set(reg_syms.get(r1, ())) | set(reg_syms.get(r2, ()))
                    continue
                o3 = _SMALI_OR_INT_3_RE.match(line)
                if o3:
                    dst, r1, r2 = o3.group(1), o3.group(2), o3.group(3)
                    if r1 in reg_ints and r2 in reg_ints:
                        reg_ints[dst] = reg_ints[r1] | reg_ints[r2]
                    if r1 in reg_syms or r2 in reg_syms:
                        reg_syms[dst] = set(reg_syms.get(r1, ())) | set(reg_syms.get(r2, ()))
                    continue
                ol = _SMALI_OR_LIT_RE.match(line)
                if ol:
                    dst, src_r, raw_l = ol.group(1), ol.group(2), ol.group(3)
                    lv = _parse_smali_int(raw_l)
                    if lv is not None and src_r in reg_ints:
                        reg_ints[dst] = reg_ints[src_r] | lv
                    continue

                pim = _SMALI_PI_CALL_RE.search(line)
                if not pim:
                    continue
                regs = _expand_smali_regs(pim.group(1))
                api_name = pim.group(2)
                flags_reg = regs[3] if len(regs) >= 4 else ""
                f_val = reg_ints.get(flags_reg)
                f_sym = reg_syms.get(flags_reg, set())

                if (f_val is not None and (f_val & 0x04000000) != 0) or ("FLAG_IMMUTABLE" in f_sym):
                    continue

                has_mutable_const = (f_val is not None and (f_val & 0x02000000) != 0) or ("FLAG_MUTABLE" in f_sym)
                has_unsafe_implicit = (
                    (f_val is not None and (f_val & 0x01000000) != 0)
                    or ("FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT" in f_sym)
                )
                explicit_mutable = has_mutable_const or has_unsafe_implicit or (f_val == 0)

                method_slice = "\n".join(lines[max(0, method_start_idx - 1):idx])
                method_full_end = idx
                while method_full_end < len(lines) and not lines[method_full_end].strip().startswith(".end method"):
                    method_full_end += 1
                method_full = "\n".join(lines[max(0, method_start_idx - 1):method_full_end])
                explicit_target = bool(_SMALI_EXPLICIT_INTENT_RE.search(method_slice))
                has_creator_check = bool(_SMALI_CREATOR_CHECK_RE.search(method_full))

                pending_intents.append({
                    "file": rel,
                    "line": idx,
                    "location": f"{rel}:{idx}",
                    "cls": cls_name,
                    "smali_class": raw_smali_cls,
                    "method": cur_method,
                    "api": api_name,
                    "mutable": True,
                    "explicit_mutable_flag": explicit_mutable,
                    "allow_unsafe_implicit_intent": has_unsafe_implicit,
                    "base_intent_implicit": not explicit_target,
                    "lacks_creator_check": not has_creator_check,
                    "confidence": "likely",
                    "smali": True,
                })
    return by_class, pending_intents


_ARRAY_ASSIGN_PREFIX = (
    r"(?:\b(?:final\s+)?(?:android\.content\.)?Intent\s*\[\s*\]\s+"
    r"|\b(?:val|var)\s+|(?:^|[;{}\n]\s*))"
)


def _matching_brace(text: str, open_idx: int) -> int:
    """Return index of matching ``}}`` for ``{{`` at ``open_idx``, or -1."""
    if open_idx < 0 or open_idx >= len(text) or text[open_idx] != "{":
        return -1
    depth = 0
    in_quote = False
    quote_char = ""
    escaped = False
    limit = min(len(text), open_idx + 2400)
    for i in range(open_idx, limit):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote_char:
                in_quote = False
            continue
        if ch in ('"', "'"):
            in_quote = True
            quote_char = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _collect_scope_spans(structural: str) -> tuple[list[tuple[int, int]], list[tuple[int, int]]]:
    """Return ``(method_spans, type_spans)`` as half-open brace intervals."""
    method_spans: list[tuple[int, int]] = []
    type_spans: list[tuple[int, int]] = []
    stack: list[tuple[str, int]] = []
    stmt_start = 0
    for m in _BRACE_OR_SEMI_RE.finditer(structural):
        i = m.start()
        ch = m.group(0)
        if ch != "{":
            if ch == "}" and stack:
                kind, open_pos = stack.pop()
                if kind == "method":
                    method_spans.append((open_pos, i + 1))
                elif kind in ("class", "anon"):
                    type_spans.append((open_pos, i + 1))
            stmt_start = i + 1
        else:
            header = structural[max(stmt_start, i - 400):i]
            kind, _ = _classify_open_brace(header)
            # Trailing lambdas such as ``with(x) {`` or ``launch(ctx) {`` look like
            # ``name(arg)`` at a block brace; inside an active method/block without
            # an intervening class/anon frame, only an explicit Kotlin ``fun`` starts
            # a nested method scope.
            if kind == "method" and stack and stack[-1][0] in ("method", "block"):
                if not _KT_FUN_RE.search(header):
                    kind = "block"
            stack.append((kind, i))
            stmt_start = i + 1
    end = len(structural)
    for kind, open_pos in stack:
        if kind == "method":
            method_spans.append((open_pos, end))
        elif kind in ("class", "anon"):
            type_spans.append((open_pos, end))
    return method_spans, type_spans


def _fallback_statement_bounds(structural: str, pos: int, call_end: int) -> tuple[int, int]:
    """Return containing statement bounds when ``pos`` is outside any braced method."""
    start = 0
    for i in range(pos - 1, -1, -1):
        if structural[i] in (";", "{", "}"):
            start = i + 1
            break
    fun_matches = list(re.finditer(
        r"(?:^|\n)\s*(?:(?:private|public|protected|internal|override|suspend|inline)\s+)*fun\b",
        structural[start:pos],
    ))
    if fun_matches:
        start = start + fun_matches[-1].start()

    end = len(structural)
    scan_from = max(pos, call_end)
    paren = 0
    brace = 0
    bracket = 0
    for i in range(scan_from, min(len(structural), scan_from + 1200)):
        ch = structural[i]
        if ch == "(":
            paren += 1
        elif ch == ")" and paren > 0:
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            if brace > 0:
                brace -= 1
            else:
                end = i
                break
        elif ch == "[":
            bracket += 1
        elif ch == "]" and bracket > 0:
            bracket -= 1
        elif ch == ";" and paren == 0 and brace == 0 and bracket == 0:
            end = i + 1
            break
        elif ch == "\n" and paren == 0 and brace == 0 and bracket == 0:
            end = i
            break
    return start, end


def _resolve_method_scope(
    structural: str,
    method_spans: list[tuple[int, int]],
    type_spans: list[tuple[int, int]],
    pos: int,
    call_end: int,
) -> tuple[int, int]:
    """Return ``(start, end)`` of the innermost enclosing method body for ``pos``."""
    enclosing_methods = [span for span in method_spans if span[0] <= pos < span[1]]
    if enclosing_methods:
        m_start, m_end = max(enclosing_methods, key=lambda span: span[0])
        enclosing_types = [t for t in type_spans if t[0] <= pos < t[1]]
        inner_type_start = max((t[0] for t in enclosing_types), default=-1)
        if inner_type_start < m_start:
            return m_start, m_end
    return _fallback_statement_bounds(structural, pos, call_end)


def _intent_expr_is_explicit(intent_arg: str, method_prior: str) -> bool:
    """Return True when a single Intent expression targets an explicit component/package."""
    expr = intent_arg.strip()
    if not expr:
        return False
    if _INLINE_EXPLICIT_INTENT_RE.search(expr) or _EXPLICIT_INTENT_MOD_RE.search(expr):
        return True
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", expr):
        for nm in _NEW_INTENT_VAR_RE.finditer(method_prior):
            if nm.group(1) == expr:
                ctor_args = nm.group(2)
                if ".class" in ctor_args or "::class" in ctor_args or "ComponentName" in ctor_args:
                    return True
        if re.search(rf"\b{re.escape(expr)}\s*{_EXPLICIT_INTENT_MOD_RE.pattern}", method_prior):
            return True
        if re.search(
            rf"(?:\b(?:final\s+)?(?:android\.content\.)?Intent\s+|\b(?:val|var)\s+){re.escape(expr)}\s*(?::\s*(?:android\.content\.)?Intent\s*)?=[^;{{}}\n]*{_EXPLICIT_INTENT_MOD_RE.pattern}",
            method_prior,
        ):
            return True
    return False


def _extract_array_elements(expr: str, method_prior: str, *, _depth: int = 0) -> list[str] | None:
    """Extract element expressions from an inline or variable ``Intent[]`` literal."""
    s = expr.strip()
    if not s:
        return None
    m_brace = re.match(r"^(?:new\s+(?:android\.content\.)?Intent\s*(?:\[\s*\])?\s*)?\{", s)
    if m_brace:
        open_b = m_brace.end() - 1
        close_b = _matching_brace(s, open_b)
        if close_b == -1:
            return None
        return _split_top_level_args(s[open_b + 1:close_b])
    m_arr_of = re.match(r"^(?:kotlin\.collections\.)?arrayOf\s*(?:<[^>]*>\s*)?\(", s)
    if m_arr_of:
        open_p = m_arr_of.end() - 1
        close_p = _matching_paren(s, open_p)
        if close_p == -1:
            return None
        return _split_top_level_args(s[open_p + 1:close_p])
    if _depth == 0 and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", s):
        assign_re = re.compile(_ARRAY_ASSIGN_PREFIX + re.escape(s) + r"\s*(?::[^=\n]+)?=\s*")
        matches = list(assign_re.finditer(method_prior))
        if not matches:
            return None
        rhs_start = matches[-1].end()
        tail = method_prior[rhs_start:rhs_start + 2400].lstrip()
        m_lit_b = re.match(r"^(?:new\s+(?:android\.content\.)?Intent\s*(?:\[\s*\])?\s*)?\{", tail)
        if m_lit_b:
            open_b = m_lit_b.end() - 1
            close_b = _matching_brace(tail, open_b)
            if close_b != -1:
                return _extract_array_elements(tail[:close_b + 1], method_prior, _depth=_depth + 1)
        m_lit_a = re.match(r"^(?:kotlin\.collections\.)?arrayOf\s*(?:<[^>]*>\s*)?\(", tail)
        if m_lit_a:
            open_p = m_lit_a.end() - 1
            close_p = _matching_paren(tail, open_p)
            if close_p != -1:
                return _extract_array_elements(tail[:close_p + 1], method_prior, _depth=_depth + 1)
    return None


def _intent_array_is_explicit(intent_arg: str, method_prior: str) -> bool:
    """Return True when every Intent in an ``Intent[]`` argument is explicitly targeted."""
    elems = _extract_array_elements(intent_arg, method_prior)
    if not elems:
        return False
    cleaned = [el.strip() for el in elems]
    # Drop a single trailing empty element allowed by Java/Kotlin trailing commas.
    if len(cleaned) > 1 and cleaned[-1] == "":
        cleaned = cleaned[:-1]
    if not cleaned or any(not el for el in cleaned):
        return False
    return all(_intent_expr_is_explicit(el, method_prior) for el in cleaned)


def _extract_method_body(text: str, open_brace_pos: int) -> str:
    depth = 0
    in_quote = False
    quote_char = ""
    escaped = False
    limit = min(len(text), open_brace_pos + 6000)
    for i in range(open_brace_pos, limit):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == quote_char:
                in_quote = False
            continue
        if ch in ('"', "'"):
            in_quote = True
            quote_char = ch
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_pos:i + 1]
    return text[open_brace_pos:limit]


def _collect_handler_facts(
    src_root: Path | None,
    *,
    app_package: str = "",
    extra_skip: list | None = None,
    smali_roots: Path | list[Path] | None = None,
) -> tuple[dict[str, dict[str, Any]], list[dict[str, Any]]]:
    """Index Java/Kotlin (or fallback smali) classes for IPC extras, helpers, openFile, and PendingIntent."""
    by_class: dict[str, dict[str, Any]] = {}
    pending_intents: list[dict[str, Any]] = []

    if not src_root or not Path(src_root).exists():
        return _scan_smali_handler_facts(smali_roots)

    files = sorted(
        p for p in Path(src_root).rglob("*")
        if p.is_file() and not p.is_symlink() and p.suffix in (".java", ".kt")
        and p.name not in ("R.java", "BuildConfig.java") and not p.name.startswith("R$")
    )
    if not files:
        return _scan_smali_handler_facts(smali_roots)

    simple_to_fqcn: dict[str, str] = {}
    file_records: list[tuple[str, str, str]] = []
    for f in files:
        rel = f.relative_to(src_root).as_posix()
        origin, _ = RC.classify_path(rel, app_package=app_package, extra=extra_skip or [])
        if origin != "app":
            continue
        try:
            raw_text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        masked = _strip_comments_preserve_lines(raw_text)
        cls_name, _, _ = _extract_java_kotlin_context(raw_text, min(len(raw_text), 200), rel)
        if not cls_name:
            cls_name = SC.normalize_class_name(rel)
        pkg_m = re.search(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)", masked, re.MULTILINE)
        pkg = pkg_m.group(1) if pkg_m else ""
        # Match all top-level/named classes in this source file.
        class_decl_names = re.findall(r"\bclass\s+([A-Za-z_][A-Za-z0-9_]*)\b", masked)
        primary_cls = (
            f"{pkg}.{class_decl_names[0]}" if (pkg and class_decl_names) else (class_decl_names[0] if class_decl_names else cls_name)
        )
        simple_to_fqcn.setdefault(Path(rel).stem, primary_cls)
        for cname in class_decl_names:
            fq = f"{pkg}.{cname}" if pkg else cname
            simple_to_fqcn.setdefault(cname, fq)
        file_records.append((rel, raw_text, masked))

    method_extras: dict[tuple[str, str], list[str]] = {}
    method_uses_data: dict[tuple[str, str], bool] = {}
    method_helpers: dict[tuple[str, str], set[tuple[str, str]]] = {}

    def _blank_facts() -> dict[str, Any]:
        return {
            "file": "",
            "extras": [],
            "uses_get_data": False,
            "open_file": False,
            "open_file_canonicalized": True,
            "open_file_line": None,
            "helpers": set(),
        }

    def _owner_at(
        pos: int,
        rel: str,
        fallback_cls: str,
        ctx_idx: _JavaKotlinContextIndex,
    ) -> tuple[str, str, dict[str, Any]]:
        """Resolve the class that physically owns the match at *pos*.

        ``_JavaKotlinContextIndex`` returns the innermost enclosing class
        (``pkg.Outer$Inner``); manifest components are top-level classes, so
        strip the inner-class chain.  A file may declare several classes, so
        attributing every match to the file's first declaration would move one
        class's IPC surface onto its sibling.
        """
        enc_cls, enc_meth = ctx_idx.class_method_at(pos)
        owner = (enc_cls or fallback_cls).split("$", 1)[0]
        info = by_class.get(owner)
        if info is None:
            info = {**_blank_facts(), "file": rel}
            by_class[owner] = info
        return owner, enc_meth, info

    def _var_has_flag(non_method_txt: str, method_prior_txt: str, flags_arg: str, flag_name: str) -> bool:
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", flags_arg):
            return False
        if re.search(rf"\b{re.escape(flags_arg)}\s*(?:\|=|=)[^;\n]*\b{re.escape(flag_name)}\b", method_prior_txt):
            return True
        return bool(re.search(
            rf"\b(?:static|final|val|const)\b[^;\n]*\b{re.escape(flags_arg)}\s*(?::[^=\n]+)?=[^;\n]*\b{re.escape(flag_name)}\b",
            non_method_txt,
        ))

    started = time.monotonic()
    last_hb = started
    total_records = len(file_records)
    for rec_idx, (rel, raw_text, masked) in enumerate(file_records, 1):
        now = time.monotonic()
        if now - last_hb >= 30.0:
            C.info(
                f"still building component graph ({rec_idx}/{total_records} files, "
                f"{max(1, int(round(now - started)))}s elapsed)"
            )
            last_hb = now
        file_cls = simple_to_fqcn.get(Path(rel).stem) or SC.normalize_class_name(rel)
        if file_cls not in by_class:
            by_class[file_cls] = {**_blank_facts(), "file": rel}
        ctx_idx: _JavaKotlinContextIndex | None = None

        def _get_ctx() -> _JavaKotlinContextIndex:
            nonlocal ctx_idx
            if ctx_idx is None:
                ctx_idx = _JavaKotlinContextIndex(raw_text, rel)
            return ctx_idx

        var_types: dict[str, str] = {}
        for tm in _VAR_TYPE_DECL_RE.finditer(masked):
            if tm.group(1) and tm.group(2):
                fq = simple_to_fqcn.get(tm.group(1))
                if fq:
                    var_types.setdefault(tm.group(2), fq)
            elif tm.group(3) and (tm.group(4) or tm.group(5)):
                fq = simple_to_fqcn.get(tm.group(4) or tm.group(5))
                if fq:
                    var_types.setdefault(tm.group(3), fq)
            elif tm.group(6) and tm.group(7):
                fq = simple_to_fqcn.get(tm.group(7))
                if fq:
                    var_types.setdefault(tm.group(6), fq)

        for m in _EXTRA_KEY_RE.finditer(masked):
            val = C.redact(m.group(1))
            owner_cls, enc_meth, info = _owner_at(m.start(), rel, file_cls, _get_ctx())
            if val not in info["extras"] and len(info["extras"]) < 25:
                info["extras"].append(val)
            if enc_meth:
                m_list = method_extras.setdefault((owner_cls, enc_meth), [])
                if val not in m_list and len(m_list) < 25:
                    m_list.append(val)
        for dm in _GET_DATA_RE.finditer(masked):
            owner_cls, enc_meth, info = _owner_at(dm.start(), rel, file_cls, _get_ctx())
            info["uses_get_data"] = True
            if enc_meth:
                method_uses_data[(owner_cls, enc_meth)] = True

        # Helper calls within app classes mapped by (callee_fq, method_name)
        for hm in _HELPER_CALL_RE.finditer(masked):
            callee_simple = hm.group(1) or hm.group(3)
            callee_meth = hm.group(2) or hm.group(4) or ""
            callee_fq = simple_to_fqcn.get(callee_simple)
            if not (callee_fq and callee_meth):
                continue
            owner_cls, enc_meth, info = _owner_at(hm.start(), rel, file_cls, _get_ctx())
            if callee_fq != owner_cls or (enc_meth and callee_meth != enc_meth):
                info["helpers"].add((callee_fq, callee_meth))
                if enc_meth:
                    method_helpers.setdefault((owner_cls, enc_meth), set()).add((callee_fq, callee_meth))
        for vm in _VAR_METHOD_CALL_RE.finditer(masked):
            var_name, callee_meth = vm.group(1), vm.group(2)
            callee_fq = var_types.get(var_name)
            if not callee_fq:
                continue
            owner_cls, enc_meth, info = _owner_at(vm.start(), rel, file_cls, _get_ctx())
            if callee_fq != owner_cls or (enc_meth and callee_meth != enc_meth):
                info["helpers"].add((callee_fq, callee_meth))
                if enc_meth:
                    method_helpers.setdefault((owner_cls, enc_meth), set()).add((callee_fq, callee_meth))

        # ContentProvider openFile() analysis — skip interface/abstract declarations
        for om in _OPENFILE_METHOD_RE.finditer(masked):
            # Only treat as an implementation when a brace follows within
            # the matched signature (allowing an optional `throws ...` clause
            # in Java while skipping interface/abstract declarations that end in `;`).
            after_match = masked[om.end():om.end() + 180].lstrip()
            after_throws = re.sub(
                r"^throws\s+[A-Za-z_][A-Za-z0-9_$.]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_$.]*)*\s*",
                "",
                after_match,
            ).lstrip()
            if not after_throws.startswith("{"):
                # No body brace — abstract or interface declaration
                continue
            brace = masked.index("{", om.end())
            body = _extract_method_body(masked, brace)
            _, _, info = _owner_at(om.start(), rel, file_cls, _get_ctx())
            info["open_file"] = True
            info["open_file_line"] = raw_text.count("\n", 0, om.start()) + 1
            if not _CANONICAL_PATH_RE.search(body):
                info["open_file_canonicalized"] = False

        # PendingIntent creator / mutability analysis
        pi_matches = list(_PI_CALL_RE.finditer(masked))
        if not pi_matches:
            continue
        cidx = _get_ctx()
        structural = cidx.masked
        method_spans, type_spans = _collect_scope_spans(structural)
        if method_spans:
            non_method_chars = list(masked)
            for ms, me in method_spans:
                for idx_c in range(max(0, ms), min(len(non_method_chars), me)):
                    if non_method_chars[idx_c] != "\n":
                        non_method_chars[idx_c] = " "
            non_method_masked = "".join(non_method_chars)
        else:
            non_method_masked = masked
        for pm in pi_matches:
            open_p = masked.find("(", pm.start())
            if open_p == -1:
                continue
            close_p = _matching_paren(masked, open_p)
            args = _split_top_level_args(masked[open_p + 1:close_p]) if close_p != -1 else []
            flags_arg = args[3].strip() if len(args) >= 4 else ""
            intent_arg = args[2].strip() if len(args) >= 3 else ""

            if "FLAG_IMMUTABLE" in flags_arg:
                continue
            call_end = close_p + 1 if close_p != -1 else pm.end()
            scope_start, scope_end = _resolve_method_scope(
                structural, method_spans, type_spans, pm.start(), call_end,
            )
            method_prior = masked[scope_start:pm.start()]
            method_body = masked[scope_start:scope_end]
            has_method_creator_check = bool(_CREATOR_VALIDATION_RE.search(method_body))

            # Check variable flag assignment in enclosing method or as a class/file constant.
            if _var_has_flag(non_method_masked, method_prior, flags_arg, "FLAG_IMMUTABLE"):
                continue

            # Determine whether base intent (or all intents for getActivities) is explicit.
            api_name = pm.group(1)
            if api_name == "getActivities":
                explicit_target = _intent_array_is_explicit(intent_arg, method_prior)
            else:
                explicit_target = _intent_expr_is_explicit(intent_arg, method_prior)

            line_no = raw_text.count("\n", 0, pm.start()) + 1
            cls_ctx, method_ctx, smali_ctx = cidx.at(pm.start())
            has_unsafe_implicit_flag = (
                "FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT" in flags_arg
                or _var_has_flag(non_method_masked, method_prior, flags_arg, "FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT")
            )
            has_mutable_flag = (
                "FLAG_MUTABLE" in flags_arg
                or _var_has_flag(non_method_masked, method_prior, flags_arg, "FLAG_MUTABLE")
            )
            explicit_mutable = has_mutable_flag or has_unsafe_implicit_flag or flags_arg == "0"
            pending_intents.append({
                "file": rel,
                "line": line_no,
                "location": f"{rel}:{line_no}",
                "cls": cls_ctx or file_cls,
                "smali_class": smali_ctx or SC.to_smali_class(file_cls),
                "method": method_ctx or "",
                "api": api_name,
                "mutable": True,
                "explicit_mutable_flag": explicit_mutable,
                "allow_unsafe_implicit_intent": has_unsafe_implicit_flag,
                "base_intent_implicit": not explicit_target,
                "lacks_creator_check": not has_method_creator_check,
                "confidence": "likely",
            })

    # Merge bounded multi-hop intra-package helpers (max depth 3, cycle-guarded, method-scoped).
    for _cls_name, info in by_class.items():
        merged_extras = list(info["extras"])
        uses_data = bool(info["uses_get_data"])
        queue: deque[tuple[str, str, int]] = deque(
            (h_cls, h_meth, 1) for h_cls, h_meth in sorted(info.get("helpers") or ())
        )
        visited: set[tuple[str, str]] = set()
        while queue:
            h_cls, h_meth, depth = queue.popleft()
            if (h_cls, h_meth) in visited or depth > _MAX_HELPER_HOPS:
                continue
            visited.add((h_cls, h_meth))
            for ex in method_extras.get((h_cls, h_meth)) or []:
                if ex not in merged_extras and len(merged_extras) < 25:
                    merged_extras.append(ex)
            uses_data = uses_data or bool(method_uses_data.get((h_cls, h_meth)))
            if depth < _MAX_HELPER_HOPS:
                for nxt_cls, nxt_meth in sorted(method_helpers.get((h_cls, h_meth)) or ()):
                    if (nxt_cls, nxt_meth) not in visited:
                        queue.append((nxt_cls, nxt_meth, depth + 1))
        info["resolved_extras"] = merged_extras
        info["resolved_uses_get_data"] = uses_data

    # Enrich classes absent from jadx with smali fallback facts when available.
    if smali_roots:
        smali_by_cls, smali_pis = _scan_smali_handler_facts(smali_roots)
        decompiled_clses = set(by_class)
        for s_cls, s_info in smali_by_cls.items():
            if s_cls not in decompiled_clses:
                by_class[s_cls] = {
                    **s_info,
                    "resolved_extras": list(s_info.get("extras") or []),
                    "resolved_uses_get_data": bool(s_info.get("uses_get_data")),
                }
        for spi in smali_pis:
            if spi.get("cls") not in decompiled_clses:
                pending_intents.append(spi)

    # Also register unique simple-name aliases for variant/renamed packages.
    simple_counts: dict[str, list[str]] = {}
    for fq in by_class:
        simple_counts.setdefault(fq.rsplit(".", 1)[-1], []).append(fq)
    by_class_with_aliases = dict(by_class)
    for simp, fqs in simple_counts.items():
        if len(fqs) == 1:
            by_class_with_aliases.setdefault(f"__simple__:{simp}", by_class[fqs[0]])
    return by_class_with_aliases, pending_intents


def _classify_path_permissions(
    path_perms: list[dict[str, Any]],
    fp_paths: list[dict[str, Any]],
    *,
    custom_map: dict[str, str],
    uses_perms: set[str],
    app_package: str,
) -> tuple[str, str] | None:
    """Return (verdict, reason) when <path-permission> guards all exposed provider paths."""
    if not path_perms:
        return None
    guarded: list[tuple[dict[str, Any], str, str]] = []
    for pp in path_perms:
        if not isinstance(pp, dict):
            continue
        perm = str(pp.get("permission") or "").strip()
        if not perm and pp.get("readPermission") and pp.get("writePermission"):
            perm = f"{pp['readPermission']}+{pp['writePermission']}"
        if not perm:
            continue
        sub_levels = [
            (_perm_level(sp.strip(), custom_map, uses_perms, app_package)[0] or "custom/external").lower()
            for sp in perm.split("+") if sp.strip()
        ]
        if any(sl == "normal" for sl in sub_levels):
            merged_lvl = "normal"
        elif sub_levels and all("signature" in sl and "privileged" not in sl for sl in sub_levels):
            merged_lvl = "signature"
        elif sub_levels and all("privileged" in sl for sl in sub_levels):
            merged_lvl = "privileged"
        elif len(sub_levels) == 1:
            merged_lvl = sub_levels[0]
        elif any("dangerous" in sl for sl in sub_levels):
            # Mixed non-normal pairs (e.g. signature + dangerous/custom) must fall through to permission_guarded.
            merged_lvl = "dangerous"
        else:
            merged_lvl = "custom/external"
        guarded.append((pp, perm, merged_lvl))
    if not guarded:
        return None

    def _norm_pp_path(raw_val: Any) -> str:
        s = str(raw_val or "").strip()
        if s in ("", ".", "/"):
            return "/"
        if s.startswith("./"):
            s = s[2:]
        s = "/" + s.lstrip("/")
        return s.rstrip("/") or "/"

    def _covers_root(pp: dict[str, Any]) -> bool:
        return (
            _norm_pp_path(pp.get("pathPrefix")) == "/" and pp.get("pathPrefix") is not None
            or _norm_pp_path(pp.get("path")) == "/" and pp.get("path") is not None
            or pp.get("pathPattern") in ("/.*", ".*")
        )

    def _covers_path(pp: dict[str, Any], target_path: str) -> bool:
        if _covers_root(pp):
            return True
        if pp.get("path") and _norm_pp_path(pp.get("path")) == target_path:
            return True
        if pp.get("pathPrefix"):
            pref = _norm_pp_path(pp.get("pathPrefix"))
            if pref == "/" or target_path == pref or target_path.startswith(pref + "/"):
                return True
        return False

    covering: list[tuple[str, str]] = []
    root_guards = [(perm, lvl) for pp, perm, lvl in guarded if _covers_root(pp)]
    if root_guards:
        covering = root_guards
    elif fp_paths:
        for pe in fp_paths:
            norm_p = _norm_pp_path(pe.get("path"))
            matched = [(perm, lvl) for pp, perm, lvl in guarded if _covers_path(pp, norm_p)]
            if not matched:
                return None
            covering.extend(matched)
    else:
        return None

    levels = [lvl for _, lvl in covering]
    perms_str = ", ".join(dict.fromkeys(perm for perm, _ in covering))
    if all("signature" in ln and "privileged" not in ln for ln in levels):
        return ("same_signer", f"Guarded by signature <path-permission> `{perms_str}` (same signer only)")
    if all("privileged" in ln for ln in levels):
        return ("privileged", f"Guarded by privileged <path-permission> `{perms_str}`")
    if any(ln == "normal" for ln in levels):
        return ("weak_permission_guarded", f"Guarded by normal <path-permission> `{perms_str}` (any app may request)")
    return ("permission_guarded", f"Exported provider guarded by <path-permission> `{perms_str}`")


def _determine_reachability(
    comp: dict[str, Any],
    *,
    effective_perm: str | None,
    perm_level: str | None,
    inherited: bool,
    target_sdk: int,
    custom_map: dict[str, str] | None = None,
    uses_perms: set[str] | None = None,
    app_package: str = "",
    fileprovider_paths: list[dict[str, Any]] | None = None,
) -> tuple[str, str]:
    """Determine (verdict, human_explanation) for one manifest component."""
    tag = str(comp.get("tag") or "component")
    if comp.get("enabled") is False or comp.get("enabled_attr") == "false":
        return ("internal", f'Disabled ({tag}, android:enabled="false"); not instantiable externally')
    exported = bool(comp.get("exported"))
    exported_attr = comp.get("exported_attr")
    filters = comp.get("intent_filters") or []
    implicit_api31_blocked = (
        target_sdk >= 31 and bool(comp.get("has_filters")) and exported_attr is None
    )

    if not exported:
        return ("internal", f"Not exported ({tag}); accessible only inside the same app UID")
    if implicit_api31_blocked:
        return ("internal", f"Implicit intent-filter without android:exported on targetSdk={target_sdk} (blocked by platform)")

    launcher_only = (
        is_launcher_exempt(comp)
        and all(is_launcher_filter(f) for f in filters)
        and not comp.get("deeplinks")
    )
    if launcher_only and not effective_perm:
        return ("launcher", "Exported strictly as MAIN/LAUNCHER home-screen entry point")

    if effective_perm:
        lvl = (perm_level or "").lower()
        inherit_note = " via <application android:permission>" if inherited else ""
        if "signature" in lvl:
            if "privileged" in lvl:
                return ("privileged", f"Guarded by privileged/signature permission `{effective_perm}`{inherit_note}")
            return ("same_signer", f"Guarded by signature permission `{effective_perm}`{inherit_note} (same signer only)")
        if "privileged" in lvl:
            return ("privileged", f"Guarded by platform/privileged permission `{effective_perm}`{inherit_note}")
        if lvl == "normal":
            return (
                "weak_permission_guarded",
                f"Guarded only by normal protectionLevel permission `{effective_perm}`{inherit_note} (granted automatically to any requesting app)",
            )
        if lvl in ("dangerous", "appop"):
            grant_ctx = (
                "runtime permission granted by the user"
                if lvl == "dangerous"
                else "special app access granted by the user in Settings"
            )
            return (
                "permission_guarded",
                f"Exported and guarded by permission `{effective_perm}`{inherit_note} ({lvl}; a caller must hold it, but any app may request it as {grant_ctx})",
            )
        if lvl == "platform_unknown":
            return (
                "permission_guarded",
                f"Guarded by platform permission `{effective_perm}`{inherit_note} whose protection level is not in the reviewed permission data (not assumed privileged)",
            )
        return (
            "permission_guarded",
            f"Exported and guarded by permission `{effective_perm}`{inherit_note} ({lvl or 'custom/external'})",
        )

    # Provider partial guard (readPermission or writePermission without full guard)
    if tag == "provider" and (comp.get("readPermission") or comp.get("writePermission")):
        r_perm = str(comp.get("readPermission") or "").strip()
        w_perm = str(comp.get("writePermission") or "").strip()
        if r_perm and w_perm:
            r_lvl, _ = _perm_level(r_perm, custom_map or {}, uses_perms or set(), app_package)
            w_lvl, _ = _perm_level(w_perm, custom_map or {}, uses_perms or set(), app_package)
            lvls = [str(r_lvl or "").lower(), str(w_lvl or "").lower()]
            if any(ln == "normal" for ln in lvls):
                return (
                    "weak_permission_guarded",
                    f"Guarded by separate read ({r_perm}) and write ({w_perm}) permissions including normal-level guard",
                )
            if all("signature" in ln and "privileged" not in ln for ln in lvls):
                return (
                    "same_signer",
                    f"Guarded by separate signature read ({r_perm}) and write ({w_perm}) permissions (same signer only)",
                )
            if all("privileged" in ln for ln in lvls):
                return (
                    "privileged",
                    f"Guarded by separate privileged read ({r_perm}) and write ({w_perm}) permissions",
                )
            return ("permission_guarded", f"Guarded by separate read ({r_perm}) and write ({w_perm}) permissions")
        missing_dir = "write" if r_perm else "read"
        return (
            "any_app",
            f"Exported provider leaves {missing_dir} path unguarded by permission",
        )

    if tag == "provider" and comp.get("path_permissions"):
        pp_res = _classify_path_permissions(
            comp.get("path_permissions") or [],
            fileprovider_paths or [],
            custom_map=custom_map or {},
            uses_perms=uses_perms or set(),
            app_package=app_package,
        )
        if pp_res is not None:
            return pp_res

    return ("any_app", f"Exported {tag} reachable by any third-party app without permission guard")


# Most-exposed first.  Used only to aggregate per-occurrence reachability
# into a group verdict without ever overstating a known constraint: an
# unknown owner is ranked just below any_app because it could be one.
_REACHABILITY_EXPOSURE_ORDER = (
    "any_app", "unknown", "weak_permission_guarded", "permission_guarded",
    "privileged", "same_signer", "launcher", "internal",
)


def _worst_reachability(values: list[str]) -> str:
    """Most-exposed verdict among per-occurrence reachability values."""
    vals = [str(v).strip() for v in values if str(v or "").strip()]
    if not vals:
        return "unknown"
    for reach in _REACHABILITY_EXPOSURE_ORDER:
        if reach in vals:
            return reach
    return vals[0]


def build_component_graph(
    manifest_data: dict[str, Any],
    *,
    ap: Path | None = None,
    java_src: Path | None = None,
    smali_root: Path | None = None,
    fileprovider_paths: list[dict[str, Any]] | None = None,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """Build a bounded component/permission/deep-link/provider reachability graph."""
    c = C.as_config(cfg)
    enabled = bool(c.get("scan.graph_enabled", True))
    max_nodes = _positive_bound(c.get("scan.graph_max_nodes"), _DEFAULT_MAX_NODES)
    max_edges = _positive_bound(c.get("scan.graph_max_edges"), _DEFAULT_MAX_EDGES)

    if not enabled or not isinstance(manifest_data, dict):
        pkg_early = str(manifest_data.get("package_attr") or "") if isinstance(manifest_data, dict) else ""
        return {
            "schema_version": GRAPH_SCHEMA_VERSION,
            "enabled": False,
            "package": pkg_early,
            "components": [],
            "edges": [],
            "unresolved_edges": [],
            "pending_intents": [],
            "chains": [],
            "summary": {
                "components_total": 0,
                "exported_total": 0,
                "by_reachability": {},
                "unresolved_edges": 0,
                "truncated": False,
            },
        }

    pkg = str(manifest_data.get("package_attr") or "").strip()
    flags = manifest_data.get("flags") or {}
    sdk = manifest_data.get("sdk") or {}
    try:
        target_sdk = int(str(sdk.get("targetSdkVersion") or 0) or 0)
    except ValueError:
        target_sdk = 0

    app_perm = str(flags.get("permission") or manifest_data.get("app_permission") or "").strip() or None
    custom_perms_raw = manifest_data.get("permissions_declared") or manifest_data.get("custom_perms") or []
    custom_map: dict[str, str] = {}
    for cp in custom_perms_raw:
        if isinstance(cp, dict) and cp.get("name"):
            custom_map[str(cp["name"]).strip()] = str(cp.get("protectionLevel") or "normal").strip().lower()
    uses_perms = {str(p).strip() for p in (manifest_data.get("uses_permissions") or []) if str(p).strip()}

    extra_skip = list(c.get("scan.skip_thirdparty_paths", []) or [])
    # Every apktool smali root (smali/, smali_classes2/, ...), so handler
    # facts cover multi-dex trees.  An explicit `smali_root` argument is an
    # ADDITIONAL root merged in front when distinct — it widens, never
    # narrows, the scan (the discovery result is already the full set).
    smali_roots = _smali_roots(ap)
    if smali_root is not None:
        cand = Path(smali_root)
        if cand.is_dir() and cand not in smali_roots:
            smali_roots.insert(0, cand)
    handler_facts, pending_intents = _collect_handler_facts(
        java_src,
        app_package=pkg,
        extra_skip=extra_skip,
        smali_roots=smali_roots,
    )

    fp_entries = fileprovider_paths if fileprovider_paths is not None else (_paths_findings(ap) if ap else [])
    fp_refs = _provider_paths_refs(manifest_data)
    assetlinks = _read_local_assetlinks(ap)

    resolved_fp_by_provider: dict[str, list[dict[str, Any]]] = {}
    for entry in fp_entries:
        stem = Path(str(entry.get("file") or "")).stem
        prov_name = fp_refs.get(f"@xml/{stem}")
        if prov_name:
            norm_prov = SC.normalize_class_name(prov_name, package=pkg)
            resolved_fp_by_provider.setdefault(norm_prov, []).append(entry)

    comp_nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    unresolved_edges: list[dict[str, Any]] = []
    truncated = False

    def _add_edge(edge: dict[str, Any]) -> None:
        nonlocal truncated
        if len(edges) >= max_edges:
            truncated = True
            return
        edges.append(edge)

    manifest_activity_names: set[str] = set()
    for comp in (manifest_data.get("components") or []):
        if comp.get("tag") == "activity" and comp.get("name"):
            manifest_activity_names.add(SC.normalize_class_name(str(comp["name"]), package=pkg))

    app_perm_level, app_perm_unres = _perm_level(app_perm, custom_map, uses_perms, pkg)
    if app_perm and app_perm_unres and not manifest_data.get("unparsed"):
        unresolved_edges.append({
            "from": pkg or "application",
            "to": app_perm,
            "kind": "undeclared_permission",
            "reason": "application android:permission is not declared in manifest",
        })

    components_raw = manifest_data.get("components") or []
    # Sort exported components first so they are processed before the cap
    # (exported components are the security-relevant ones for chain detection).
    components_sorted = sorted(
        components_raw,
        key=lambda c: (0 if c.get("exported") else 1, str(c.get("name") or "")),
    )
    for raw_c in components_sorted:
        if len(comp_nodes) >= max_nodes:
            truncated = True
            break
        raw_name = str(raw_c.get("name") or "unknown").strip()
        tag = str(raw_c.get("tag") or "component").strip()
        cls_norm = SC.normalize_class_name(raw_name, package=pkg) or raw_name
        comp_perm = str(raw_c.get("permission") or "").strip() or None
        inherited = bool(not comp_perm and app_perm)
        effective_perm = comp_perm or app_perm

        perm_level, perm_unres = _perm_level(effective_perm, custom_map, uses_perms, pkg)
        if effective_perm and not inherited and perm_unres and not manifest_data.get("unparsed"):
            unresolved_edges.append({
                "from": cls_norm,
                "to": effective_perm,
                "kind": "undeclared_permission",
                "reason": "component android:permission is not declared in manifest",
            })

        filters = raw_c.get("intent_filters") or []
        deeplinks: list[dict[str, Any]] = []
        applink_entries: list[dict[str, Any]] = []
        for filt in filters:
            actions = list(filt.get("actions") or [])
            cats = list(filt.get("categories") or [])
            is_auto = bool(filt.get("auto_verify"))
            for de in (filt.get("data_entries") or []):
                scheme = de.get("scheme")
                host = de.get("host")
                if scheme:
                    dl_item = {
                        "scheme": scheme,
                        "host": host or "*",
                        "path": (
                            de.get("path")
                            or de.get("pathPrefix")
                            or de.get("pathPattern")
                            or de.get("pathSuffix")
                            or de.get("pathAdvancedPattern")
                            or ""
                        ),
                        "browsable": "android.intent.category.BROWSABLE" in cats,
                        "actions": actions,
                    }
                    uri_groups = filt.get("uri_relative_filter_groups") or []
                    if uri_groups:
                        dl_item["uri_relative_filter_groups"] = uri_groups
                    deeplinks.append(dl_item)
                    if scheme in ("http", "https"):
                        if not is_auto:
                            al_status = "missing_autoverify"
                        elif assetlinks["present"]:
                            if assetlinks["error"]:
                                al_status = "invalid_local_assetlinks"
                            elif pkg and pkg in assetlinks["packages"]:
                                # The package name alone is not verification:
                                # the statement must also grant URL handling
                                # for this host, otherwise the app is merely
                                # self-attesting.
                                if _grants_url_handling(assetlinks, host):
                                    al_status = "verified_local"
                                else:
                                    al_status = "local_assetlinks_no_url_relation"
                            else:
                                al_status = "local_assetlinks_mismatch"
                        else:
                            al_status = "autoverify_declared"
                        applink_entries.append({
                            "scheme": scheme,
                            "host": host or "*",
                            "auto_verify": is_auto,
                            "status": al_status,
                        })
            # Android 15 <uri-relative-filter-group> ordering check: an unconstrained
            # or wildcard allow=true group before an allow=false exclusion shadows it.
            uri_groups = filt.get("uri_relative_filter_groups") or []
            saw_broad_allow = False
            for g in uri_groups:
                g_data = g.get("data") or []
                is_broad_allow = bool(g.get("allow")) and (
                    not g_data
                    or any(
                        d.get("pathPattern") == ".*"
                        or d.get("queryPattern") == ".*"
                        or d.get("fragmentPattern") == ".*"
                        for d in g_data
                    )
                )
                if is_broad_allow:
                    saw_broad_allow = True
                elif not g.get("allow") and saw_broad_allow:
                    unresolved_edges.append({
                        "from": cls_norm,
                        "to": "uri-relative-filter-group",
                        "kind": "uri_relative_filter_shadowed_deny",
                        "reason": "broad allow=true uri-relative-filter-group precedes allow=false rule (Android 15 first-match semantics)",
                    })
                    break
            # Fallback if data_entries wasn't populated (direct parse_manifest mock dicts)
            if not filt.get("data_entries"):
                for scheme, host in (filt.get("schemes") or []):
                    if not scheme:
                        continue
                    dl_item = {
                        "scheme": scheme,
                        "host": host or "*",
                        "path": "",
                        "browsable": "android.intent.category.BROWSABLE" in cats,
                        "actions": actions,
                    }
                    if uri_groups:
                        dl_item["uri_relative_filter_groups"] = uri_groups
                    deeplinks.append(dl_item)
                    if scheme in ("http", "https"):
                        applink_entries.append({
                            "scheme": scheme,
                            "host": host or "*",
                            "auto_verify": is_auto,
                            "status": "autoverify_declared" if is_auto else "missing_autoverify",
                        })

        prov_fp_paths = list(resolved_fp_by_provider.get(cls_norm, []))
        verdict, verdict_reason = _determine_reachability(
            {**raw_c, "deeplinks": deeplinks},
            effective_perm=effective_perm,
            perm_level=perm_level,
            inherited=inherited,
            target_sdk=target_sdk,
            custom_map=custom_map,
            uses_perms=uses_perms,
            app_package=pkg,
            fileprovider_paths=prov_fp_paths,
        )

        # Structural manifest edge checks (zero false positives on clean manifests)
        if tag == "activity-alias":
            tgt = SC.normalize_class_name(str(raw_c.get("targetActivity") or ""), package=pkg)
            if tgt:
                _add_edge({"from": cls_norm, "to": tgt, "kind": "aliases_target", "detail": "targetActivity"})
                if manifest_activity_names and tgt not in manifest_activity_names:
                    unresolved_edges.append({
                        "from": cls_norm,
                        "to": tgt,
                        "kind": "missing_target_activity",
                        "reason": "activity-alias targetActivity does not match any <activity>",
                    })
            else:
                # Empty or missing targetActivity — record an unresolved edge
                unresolved_edges.append({
                    "from": cls_norm,
                    "to": "",
                    "kind": "missing_target_activity",
                    "reason": "activity-alias has empty or missing android:targetActivity",
                })

        # FileProvider <paths> & missing XML reference check
        if tag == "provider" and ap is not None:
            for meta in (raw_c.get("metadata") or []):
                if "FILE_PROVIDER_PATHS" in str(meta.get("name") or ""):
                    xml_ref = str(meta.get("value") or "").strip()
                    if xml_ref.startswith("@xml/"):
                        xml_stem = xml_ref.split("/", 1)[1]
                        xml_matches = list((Path(ap) / "res").glob(f"xml*/{xml_stem}.xml")) if (Path(ap) / "res").exists() else []
                        if (Path(ap) / "AndroidManifest.xml").is_file() and not xml_matches:
                            unresolved_edges.append({
                                "from": cls_norm,
                                "to": xml_ref,
                                "kind": "missing_fileprovider_paths_xml",
                                "reason": f"FILE_PROVIDER_PATHS resource {xml_ref} missing under res/",
                            })

        facts = handler_facts.get(cls_norm) or handler_facts.get(f"__simple__:{cls_norm.rsplit('.', 1)[-1]}") or {}
        if tag == "activity-alias" and not facts and raw_c.get("targetActivity"):
            tgt_cls = SC.normalize_class_name(str(raw_c.get("targetActivity") or ""), package=pkg)
            facts = handler_facts.get(tgt_cls) or handler_facts.get(f"__simple__:{tgt_cls.rsplit('.', 1)[-1]}") or {}

        consumed_extras = list(facts.get("resolved_extras") or facts.get("extras") or [])
        uses_get_data = bool(facts.get("resolved_uses_get_data") or facts.get("uses_get_data"))
        open_file_exposed = bool(facts.get("open_file"))
        open_file_canon = bool(facts.get("open_file_canonicalized", True))
        grant_uri = str(raw_c.get("grantUriPermissions") or "").lower() == "true"

        entrypoints: list[str] = []
        for dl in deeplinks:
            entrypoints.append(f"{dl['scheme']}://{dl['host']}{dl['path']}")
        for filt in filters:
            for act in (filt.get("actions") or []):
                if act and act != "android.intent.action.MAIN" and act not in entrypoints:
                    entrypoints.append(act)
        if tag == "provider" and raw_c.get("authorities"):
            for auth in str(raw_c["authorities"]).split(";"):
                auth_s = auth.strip()
                if auth_s:
                    entrypoints.append(f"content://{auth_s}")
        entrypoints = entrypoints[:12]

        node = {
            "id": cls_norm,
            "name": raw_name,
            "tag": tag,
            "exported": bool(raw_c.get("exported")),
            "effective_exported": verdict != "internal",
            "launcher_exempt": is_launcher_exempt(raw_c),
            "component_permission": comp_perm,
            "inherited_permission": app_perm if inherited else None,
            "effective_permission": effective_perm,
            "protection_level": perm_level,
            "provider_read_permission": raw_c.get("readPermission"),
            "provider_write_permission": raw_c.get("writePermission"),
            "reachability": verdict,
            "reachability_reason": verdict_reason,
            "entrypoints": entrypoints,
            "deeplinks": deeplinks,
            "applinks": applink_entries,
            "handler_file": facts.get("file") or "",
            "consumes_extras": consumed_extras,
            "uses_get_data": uses_get_data,
            "fileprovider_paths": prov_fp_paths,
            "open_file": {
                "present": open_file_exposed,
                "canonicalized": open_file_canon,
                "line": facts.get("open_file_line"),
            },
            "grant_uri_permissions": grant_uri,
        }
        if raw_c.get("enabled") is False or raw_c.get("enabled_attr") == "false":
            node["enabled"] = False
        comp_nodes.append(node)

        # Build edges for this component
        if effective_perm:
            _add_edge({
                "from": cls_norm,
                "to": effective_perm,
                "kind": "inherited_permission" if inherited else "enforced_permission",
                "detail": perm_level or "declared",
            })
        if verdict != "internal":
            caller = "launcher_home" if verdict == "launcher" else (
                "same_signer_app" if verdict == "same_signer" else (
                    "privileged_caller" if verdict == "privileged" else "third_party_app"
                )
            )
            _add_edge({
                "from": caller,
                "to": cls_norm,
                "kind": "can_invoke",
                "detail": ", ".join(entrypoints[:3]) if entrypoints else tag,
            })
        for ex in consumed_extras[:10]:
            _add_edge({
                "from": cls_norm,
                "to": f"extra:{ex}",
                "kind": "consumes_extra",
                "detail": ex,
            })
        if tag == "provider":
            for pe in prov_fp_paths:
                _add_edge({
                    "from": cls_norm,
                    "to": f"{pe.get('tag')}:{pe.get('path')}",
                    "kind": "exposes_file_root",
                    "detail": str(pe.get("severity") or "medium"),
                })

    # Detect traversal & PendingIntent hijack chains
    chains: list[dict[str, Any]] = []
    for node in comp_nodes:
        if node["tag"] != "provider":
            continue
        if node["reachability"] in ("internal", "same_signer", "privileged"):
            continue
        broad_paths = node["fileprovider_paths"]
        unsafe_openfile = node["open_file"]["present"] and not node["open_file"]["canonicalized"]
        if broad_paths or unsafe_openfile:
            steps = [
                {"file": "AndroidManifest.xml", "detail": f"provider {node['name']} reachability={node['reachability']}"},
            ]
            if broad_paths:
                first_p = broad_paths[0]
                steps.append({
                    "file": str(first_p.get("file") or "res/xml/paths.xml"),
                    "detail": f"{first_p.get('tag')}:{first_p.get('path')}",
                })
            if unsafe_openfile:
                steps.append({
                    "file": node["handler_file"] or f"{node['id'].replace('.', '/')}.java",
                    "line": node["open_file"].get("line"),
                    "detail": "openFile() lacks canonicalPath normalization",
                })
            chains.append({
                "rule_id": "CHAIN-EXPORTED-PROVIDER-TRAVERSAL",
                "component": node["name"],
                "cls": node["id"],
                "reachability": node["reachability"],
                "severity": "high",
                "confidence": "likely",
                "broad_paths": broad_paths,
                "unsafe_openfile": unsafe_openfile,
                "steps": steps,
            })

    # Correlate PendingIntent instances with component reachability where available
    comp_by_id = {n["id"]: n for n in comp_nodes}
    seen_pi_keys: set[tuple[str, str, int]] = set()
    for pi in pending_intents:
        if not (pi.get("mutable") and pi.get("base_intent_implicit") and pi.get("lacks_creator_check")):
            continue
        pi_key = (str(pi.get("cls") or ""), str(pi.get("api") or ""), int(pi.get("line") or 0))
        if pi_key in seen_pi_keys:
            continue
        seen_pi_keys.add(pi_key)
        comp_node = comp_by_id.get(str(pi.get("cls") or ""))
        # A PendingIntent whose owning class does not map to a manifest
        # component has an unknown code owner; claiming any-app reachability
        # would invent exposure that was never analyzed.
        comp_reach = comp_node["reachability"] if comp_node else "unknown"
        step_detail = (
            f"PendingIntent.{pi['api']} mutable with implicit base Intent"
            + (" + FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT" if pi.get("allow_unsafe_implicit_intent") else "")
            + " and no creator check"
        )
        chains.append({
            "rule_id": "CHAIN-PENDINGINTENT-HIJACK",
            "cls": pi["cls"],
            "smali_class": pi["smali_class"],
            "method": pi.get("method") or "",
            "location": pi["location"],
            "file": pi["file"],
            "line": pi["line"],
            "api": pi["api"],
            "allow_unsafe_implicit_intent": bool(pi.get("allow_unsafe_implicit_intent")),
            "reachability": comp_reach,
            "severity": "high",
            "confidence": "likely",
            "steps": [
                {"file": pi["file"], "line": pi["line"], "detail": step_detail},
            ],
        })

    by_reach: dict[str, int] = {}
    exported_total = 0
    applinks_unverified = 0
    for node in comp_nodes:
        r = node["reachability"]
        by_reach[r] = by_reach.get(r, 0) + 1
        if node["effective_exported"]:
            exported_total += 1
        for al in node["applinks"]:
            if not al.get("auto_verify") or al.get("status") in (
                "missing_autoverify", "invalid_local_assetlinks", "local_assetlinks_mismatch",
                "local_assetlinks_no_url_relation",
            ):
                applinks_unverified += 1

    return C.redact_data({
        "schema_version": GRAPH_SCHEMA_VERSION,
        "enabled": True,
        "package": pkg,
        "target_sdk": target_sdk,
        "application": {
            "app_permission": app_perm,
            "app_permission_level": app_perm_level,
        },
        "permissions": {
            name: lvl for name, lvl in sorted(custom_map.items())
        },
        "assetlinks": assetlinks,
        "components": comp_nodes,
        "edges": edges,
        "unresolved_edges": unresolved_edges,
        "pending_intents": pending_intents,
        "chains": chains,
        "summary": {
            "components_total": len(comp_nodes),
            "exported_total": exported_total,
            "by_reachability": by_reach,
            "edges_total": len(edges),
            "unresolved_edges": len(unresolved_edges),
            "applinks_unverified": applinks_unverified,
            "provider_traversal_chains": sum(1 for ch in chains if ch["rule_id"] == "CHAIN-EXPORTED-PROVIDER-TRAVERSAL"),
            "pending_intent_chains": sum(1 for ch in chains if ch["rule_id"] == "CHAIN-PENDINGINTENT-HIJACK"),
            "truncated": truncated,
        },
    })


def graph_findings(
    manifest_data: dict[str, Any],
    *,
    graph: dict[str, Any] | None = None,
    ap: Path | None = None,
    java_src: Path | None = None,
    cfg: C.Config | dict | None = None,
) -> list[RM.Finding]:
    """Emit chain findings derived from the component/permission graph."""
    g = graph if graph is not None else build_component_graph(
        manifest_data,
        ap=ap,
        java_src=java_src,
        cfg=cfg,
    )
    out: list[RM.Finding] = []
    chains = g.get("chains") or []
    prov_chains = [ch for ch in chains if ch.get("rule_id") == "CHAIN-EXPORTED-PROVIDER-TRAVERSAL"]
    for ch in prov_chains:
        comp_name = str(ch.get("component") or "unknown")
        reach = str(ch.get("reachability") or "any_app")
        parts: list[str] = [f"provider {comp_name} (reachability={reach})"]
        if ch.get("broad_paths"):
            bp = ch["broad_paths"][0]
            parts.append(f"broad <{bp.get('tag')}> path=\"{bp.get('path')}\" in {bp.get('file')}")
        if ch.get("unsafe_openfile"):
            parts.append("openFile() lacks canonicalPath validation")
        loc = "AndroidManifest.xml"
        if ch.get("unsafe_openfile") and ch.get("steps"):
            last_step = ch["steps"][-1]
            if last_step.get("file"):
                loc = f"{last_step['file']}:{last_step['line']}" if last_step.get("line") else str(last_step["file"])
        elif ch.get("broad_paths"):
            loc = str(ch["broad_paths"][0].get("file") or loc)
        out.append(_mk(
            "CHAIN-EXPORTED-PROVIDER-TRAVERSAL",
            "likely",
            "; ".join(parts),
            severity="high",
            location=loc,
            reachability=reach,
            reachability_annotation=f"(reachable by {reach.replace('_', ' ')} — path traversal chain exposed)",
            extra={
                "cls": ch.get("cls") or "",
                "smali_class": SC.to_smali_class(str(ch.get("cls") or "")) if ch.get("cls") else "",
                "component": comp_name,
                "code_flows": list(ch.get("steps") or []),
            },
        ))

    pi_chains = [ch for ch in chains if ch.get("rule_id") == "CHAIN-PENDINGINTENT-HIJACK"]
    if pi_chains:
        first_pi = pi_chains[0]
        reaches = [str(ch.get("reachability") or "unknown") for ch in pi_chains]
        # Per-occurrence reachability stays with each location; the grouped
        # verdict is the most-exposed one actually observed, never the first
        # site's and never an invented any-app claim.
        group_reach = reaches[0] if len(set(reaches)) == 1 else _worst_reachability(reaches)
        locs = [
            {
                "file": str(ch.get("file") or ""),
                "line": ch.get("line"),
                "cls": str(ch.get("cls") or ""),
                "method": str(ch.get("method") or ""),
                "smali_class": str(ch.get("smali_class") or ""),
                "reachability": str(ch.get("reachability") or "unknown"),
            }
            for ch in pi_chains
        ]
        flows = [step for ch in pi_chains for step in (ch.get("steps") or [])]
        ev = (
            f"{len(pi_chains)} mutable PendingIntent call(s) using an implicit base Intent "
            f"without creator verification (first: PendingIntent.{first_pi.get('api')} at {first_pi.get('location')})"
        )
        if len(set(reaches)) > 1:
            ev += "; per-occurrence reachability: " + ", ".join(
                dict.fromkeys(reaches)
            )
        out.append(_mk(
            "CHAIN-PENDINGINTENT-HIJACK",
            "likely",
            ev,
            severity="high",
            location=str(first_pi.get("location") or ""),
            reachability=group_reach,
            reachability_annotation="(mutable PendingIntent with implicit base Intent and no creator check)",
            extra={
                "occurrences": len(pi_chains),
                "locations": locs,
                "cls": first_pi.get("cls") or "",
                "smali_class": first_pi.get("smali_class") or "",
                "method": first_pi.get("method") or "",
                "code_flows": flows,
            },
        ))

    assetlinks_bad = []
    for node in g.get("components") or []:
        cname = str(node.get("name") or "")
        for al in node.get("applinks") or []:
            st = str(al.get("status") or "")
            if st in ("invalid_local_assetlinks", "local_assetlinks_mismatch", "local_assetlinks_no_url_relation"):
                assetlinks_bad.append({
                    "component": cname,
                    "scheme": al.get("scheme", "https"),
                    "host": al.get("host", "*"),
                    "status": st,
                })
    if assetlinks_bad:
        al_loc = str((g.get("assetlinks") or {}).get("path") or "assets/.well-known/assetlinks.json")
        # Confidence stays below confirmed: the verdict compares the manifest
        # against the app's own bundled statement, while the authoritative
        # hosted statement (https://<host>/.well-known/assetlinks.json) and the
        # signer-fingerprint check were never retrieved or run — the offline
        # toolkit cannot reach them.  Severity is unchanged: the local
        # inconsistency itself is real and worth acting on.
        out.append(_mk(
            "MANIFEST-APPLINK-MISMATCH",
            "likely",
            "; ".join(
                f"{item['component']} ({item['scheme']}://{item['host']}): {item['status']}"
                for item in assetlinks_bad
            )
            + " (the bundled assetlinks.json does not support the manifest's "
            "autoVerify claim; verified locally only — the hosted statement at "
            "https://<host>/.well-known/assetlinks.json was not retrieved and "
            "no signer-fingerprint comparison ran. Complete verification with "
            "`adb shell pm verify-app-links --re-verify <package>` and inspect "
            "the platform verdict via `adb shell pm get-app-links <package>`)",
            location=al_loc,
            extra={"applink_mismatches": assetlinks_bad},
        ))
    return out


def annotate_component_reachability(
    findings: list[RM.Finding] | list[dict],
    graph: dict[str, Any] | None,
) -> list[RM.Finding] | list[dict]:
    """Attach graph reachability verdicts to manifest and IPC findings."""
    if not isinstance(graph, dict) or not graph.get("components"):
        return findings

    pkg = str(graph.get("package") or "")
    by_cls: dict[str, dict[str, Any]] = {}
    by_name: dict[str, dict[str, Any]] = {}
    for node in graph["components"]:
        cid = str(node.get("id") or "")
        cname = str(node.get("name") or "")
        if cid:
            by_cls[cid] = node
        if cname:
            by_name[cname] = node
            norm = SC.normalize_class_name(cname, package=pkg)
            if norm:
                by_name[norm] = node

    summary = graph.get("summary") or {}
    by_reach = summary.get("by_reachability") or {}

    def _find_node(f: RM.Finding | dict) -> dict[str, Any] | None:
        if isinstance(f, dict):
            ext = f.get("extra") if isinstance(f.get("extra"), dict) else {}
            candidates = [
                f.get("component") or ext.get("component"),
                f.get("cls") or ext.get("cls"),
            ]
        else:
            candidates = [f.extra.get("component"), f.extra.get("cls")]
        for cand in candidates:
            if not cand:
                continue
            cs = str(cand)
            if cs in by_name:
                return by_name[cs]
            if cs in by_cls:
                return by_cls[cs]
            norm = SC.normalize_class_name(cs, package=pkg)
            if norm in by_cls:
                return by_cls[norm]
        return None

    def _set_fields(f: RM.Finding | dict, *, reach: str, note: str, meta: dict[str, Any] | None = None) -> None:
        if isinstance(f, dict):
            if f.get("reachability") == "permission_not_declared":
                return
            f["reachability"] = reach
            f["reachability_annotation"] = note
            if meta is not None:
                f["component_reachability"] = meta
        else:
            if f.reachability == "permission_not_declared":
                return
            f.reachability = reach
            f.reachability_annotation = note
            if meta is not None:
                f.extra["component_reachability"] = meta

    _COMPONENT_REACHABILITY_RULES = frozenset({
        "MANIFEST-EXPORTED-NO-PERM",
        "MANIFEST-WEAK-PERM-GUARD",
        "MANIFEST-EXPORTED-COMPONENTS",
        "MANIFEST-DEEPLINK",
        "MANIFEST-AUTOVERIFY",
        "MANIFEST-APPLINK-MISMATCH",
        "MANIFEST-EXPORTED-PROVIDER-PATH",
        "MANIFEST-FILEPROVIDER-PATHS",
        "MANIFEST-TASKAFFINITY",
        "MANIFEST-ACCESSIBILITY-SERVICE",
        "MANIFEST-PRIVILEGED-SERVICE",
        "PLAT-MEDIA-PROJECTION",
        "PRIV-BROADCAST",
    })

    for f in findings:
        rid = str(f.get("rule_id") if isinstance(f, dict) else f.rule_id)
        if not (rid.startswith(("IPC-", "CHAIN-", "WEB-")) or rid in _COMPONENT_REACHABILITY_RULES):
            continue
        if rid == "MANIFEST-EXPORTED-COMPONENTS":
            parts = [f"{v} {k.replace('_', ' ')}" for k, v in sorted(by_reach.items()) if v]
            verdict_summary = ", ".join(parts) or "analyzed"
            worst_reach = "any_app" if by_reach.get("any_app") else (
                "weak_permission_guarded" if by_reach.get("weak_permission_guarded") else (
                    "permission_guarded" if by_reach.get("permission_guarded") else (
                        "same_signer" if by_reach.get("same_signer") else "launcher"
                    )
                )
            )
            _set_fields(
                f,
                reach=worst_reach,
                note=f"({verdict_summary}; {summary.get('unresolved_edges', 0)} unresolved edge(s))",
                meta={
                    "by_reachability": dict(by_reach),
                    "exported_total": summary.get("exported_total", 0),
                    "unresolved_edges": summary.get("unresolved_edges", 0),
                },
            )
            continue

        node = _find_node(f)
        if node is None and rid in ("MANIFEST-DEEPLINK", "MANIFEST-AUTOVERIFY", "MANIFEST-APPLINK-MISMATCH"):
            ext = f.get("extra", {}) if isinstance(f, dict) else f.extra
            dls = ext.get("deeplinks") or ext.get("unverified_applinks") or ext.get("applink_mismatches") or []
            if dls and isinstance(dls[0], dict):
                node = by_name.get(str(dls[0].get("component") or ""))
        if node is None and rid == "MANIFEST-FILEPROVIDER-PATHS":
            providers = [n for n in graph["components"] if n["tag"] == "provider" and n.get("fileprovider_paths")]
            if providers:
                node = providers[0]
        if rid == "CHAIN-PENDINGINTENT-HIJACK":
            # A grouped chain carries per-occurrence reachability on each
            # location and a most-exposed group verdict; when the occurrences
            # disagree, anchoring the whole group to the first member's
            # component would re-introduce first-site attribution.
            locs = (
                (f.get("extra") or {}).get("locations")
                if isinstance(f, dict)
                else f.extra.get("locations")
            ) or []
            loc_reaches = {
                str(ln.get("reachability") or "")
                for ln in locs
                if isinstance(ln, dict) and ln.get("reachability")
            }
            if len(loc_reaches) > 1:
                continue
        if node is None:
            continue

        extras = node.get("consumes_extras") or []
        extras_note = f"; consumes extras: {', '.join(extras[:6])}" if extras else ""
        guard = node.get("effective_permission")
        guard_note = f" via {guard} ({node.get('protection_level') or 'declared'})" if guard else ""
        note = f"({node['reachability_reason']}{guard_note}{extras_note})"
        _set_fields(
            f,
            reach=str(node["reachability"]),
            note=note,
            meta={
                "component": node["name"],
                "tag": node["tag"],
                "exported": node["effective_exported"],
                "effective_permission": node.get("effective_permission"),
                "protection_level": node.get("protection_level"),
                "inherited_permission": bool(node.get("inherited_permission")),
                "entrypoints": node.get("entrypoints") or [],
                "consumes_extras": extras,
            },
        )
    return findings
