"""Shared primitives for the static stage: coverage context, config
resolution, finding construction, comment-stripping, source scanning, and the
AndroidManifest namespace used by every static sub-module."""
from __future__ import annotations

import contextvars
import re
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from . import secrets

NS = "{http://schemas.android.com/apk/res/android}"
_ACTIVE_COVERAGE: contextvars.ContextVar[dict | None] = contextvars.ContextVar(
    "_ACTIVE_COVERAGE", default=None
)
_ACTIVE_CFG: contextvars.ContextVar[C.Config | None] = contextvars.ContextVar(
    "_ACTIVE_CFG", default=None
)
_EXTERNAL_STAGE_RECORDER: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_EXTERNAL_STAGE_RECORDER", default=False
)


def _cov_sink(explicit: dict | None) -> dict | None:
    return explicit if explicit is not None else _ACTIVE_COVERAGE.get()


def _effective_cfg(explicit: C.Config | dict | None = None) -> C.Config:
    if explicit is not None:
        return C.as_config(explicit)
    active = _ACTIVE_CFG.get()
    return active if active is not None else C.as_config(None)


def _java_env(cfg: C.Config | dict | None = None) -> dict:
    return C.java_env(cfg=cfg)


def _mk(rule_id, confidence, evidence, severity=None, **overrides):
    """Build a Finding carrying the rule's CWE and remediation metadata."""
    r = RM.lookup(rule_id)
    fields = {
        "title": r["title"],
        "severity": severity or r["severity"],
        "masvs": r["masvs"],
        "cwe": r.get("cwe", ""),
        "description": r.get("description", ""),
        "impact": r.get("impact", ""),
        "remediation": r.get("remediation", ""),
        "verify": r.get("verify", ""),
    }
    fields.update(overrides)
    return RM.Finding(
        rule_id=rule_id,
        confidence=confidence,
        evidence=evidence,
        **fields,
    )


_JAVA_COMMENT_OR_STR_RE = re.compile(
    r'"""[\s\S]*?"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r'|//[^\n]*'
    r'|/\*[\s\S]*?\*/'
)
_NON_NEWLINE_RE = re.compile(r'[^\n]')
_CODE_PINNING_RE = re.compile(
    r'\bCertificatePinner\b|\bTrustKit\b|Lokhttp3/CertificatePinner[;$]'
)


def _strip_comments_preserve_lines(text: str, *, smali: bool = False) -> str:
    """Blank out comments while preserving byte offsets, line numbers, and string literals."""
    if smali:
        return re.sub(r'#[^\n]*', lambda m: _NON_NEWLINE_RE.sub(' ', m.group(0)), text)

    def _repl(m: re.Match) -> str:
        tok = m.group(0)
        if tok.startswith('//') or tok.startswith('/*'):
            return _NON_NEWLINE_RE.sub(' ', tok)
        return tok

    return _JAVA_COMMENT_OR_STR_RE.sub(_repl, text)


def _blank_comments_and_strings(text: str) -> str:
    """Blank out comments and string literals while keeping structural tokens."""
    return _JAVA_COMMENT_OR_STR_RE.sub(lambda m: _NON_NEWLINE_RE.sub(" ", m.group(0)), text)


_PKG_DECL_RE = re.compile(r"^\s*package\s+([A-Za-z_][A-Za-z0-9_.]*)\s*;?", re.MULTILINE)
_TYPE_DECL_RE = re.compile(
    r"\b(?:class|interface|object|enum(?:\s+class)?)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
_COMPANION_DECL_RE = re.compile(r"\bcompanion\s+object(?:\s+([A-Za-z_][A-Za-z0-9_]*))?\b")
_ANON_TYPE_RE = re.compile(
    r"(?:\bnew\s+([A-Za-z_][A-Za-z0-9_.]*)(?:\s*<[^>]*>)?\s*\([^;{}]*\)"
    r"|\bobject\s*:\s*([A-Za-z_][A-Za-z0-9_.]*)(?:\s*<[^>]*>)?(?:\s*\([^;{}]*\))?)\s*$"
)
_KT_FUN_RE = re.compile(
    r"\bfun\s+(?:<[^>]+>\s*)?(?:[A-Za-z0-9_.<>?]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\("
)
_KT_EXPR_FUN_RE = re.compile(
    r"\bfun\s+(?:<[^>]+>\s*)?(?:[A-Za-z0-9_.<>?]+\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\([^)]*\)\s*(?::[^=\n]+)?="
)
_JAVA_METHOD_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:throws\b[^;{}]*)?$")
_SMALI_CLASS_RE = re.compile(r"^\s*\.class\b[^\n]*?\s(L[^;\s]+;)", re.MULTILINE)
_SMALI_METHOD_OR_END_RE = re.compile(
    r"^\s*(?:\.method\b[^\n]*?\s([A-Za-z0-9_$<>-]+)\(|\.end\s+method\b)",
    re.MULTILINE,
)
_CTRL_KEYWORDS = frozenset({
    "if", "else", "for", "while", "switch", "catch", "try", "finally",
    "synchronized", "when", "do", "new", "return", "throw", "super", "this",
    "assert", "class", "interface", "enum", "object",
})


def _classify_open_brace(header: str) -> tuple[str, str | None]:
    """Classify the Java/Kotlin construct opening at ``{``."""
    h = header.strip()
    if not h:
        return ("block", None)
    m_comp = _COMPANION_DECL_RE.search(h)
    if m_comp:
        return ("class", m_comp.group(1) or "Companion")
    if "=" in h.split("(", 1)[0]:
        m_anon_eq = _ANON_TYPE_RE.search(h)
        if m_anon_eq:
            return ("anon", (m_anon_eq.group(1) or m_anon_eq.group(2) or "").split(".")[-1])
        m_kt = _KT_FUN_RE.search(h)
        if m_kt:
            return ("method", m_kt.group(1))
        return ("block", None)
    m_type = _TYPE_DECL_RE.search(h)
    if m_type:
        return ("class", m_type.group(1))
    m_anon = _ANON_TYPE_RE.search(h)
    if m_anon:
        return ("anon", (m_anon.group(1) or m_anon.group(2) or "").split(".")[-1])
    m_kt = _KT_FUN_RE.search(h)
    if m_kt:
        return ("method", m_kt.group(1))
    m_jm = _JAVA_METHOD_RE.search(h)
    if m_jm:
        name = m_jm.group(1)
        prefix = h[:m_jm.start()].rstrip()
        if (
            name not in _CTRL_KEYWORDS
            and not prefix.endswith((".", "::", "new", "return", "throw"))
        ):
            return ("method", name)
    return ("block", None)


def _extract_java_kotlin_context(text: str, pos: int, rel_path: str) -> tuple[str, str, str]:
    """Extract enclosing ``(class_name, method_name, smali_class)`` at offset ``pos``."""
    masked = _blank_comments_and_strings(text[:pos])
    pkg_m = _PKG_DECL_RE.search(masked[:1000])
    pkg = pkg_m.group(1) if pkg_m else ""

    stack: list[tuple[str, str | None]] = []
    stmt_start = 0
    for i, ch in enumerate(masked):
        if ch in (";", "}"):
            if ch == "}" and stack:
                stack.pop()
            stmt_start = i + 1
        elif ch == "{":
            header = masked[max(stmt_start, i - 400):i]
            stack.append(_classify_open_brace(header))
            stmt_start = i + 1

    classes = [name for kind, name in stack if kind == "class" and name]
    if classes:
        cls_chain = "$".join(classes)
        cls_name = f"{pkg}.{cls_chain}" if pkg else cls_chain
    else:
        cls_name = SC.normalize_class_name(rel_path, package=pkg)

    method_name = ""
    for kind, name in reversed(stack):
        if kind == "method" and name:
            method_name = name
            break
    if not method_name:
        tail = masked[max(0, len(masked) - 240):]
        m_expr = _KT_EXPR_FUN_RE.search(tail)
        if m_expr:
            method_name = m_expr.group(1)

    smali_cls = SC.to_smali_class(cls_name) if cls_name else ""
    return cls_name, method_name, smali_cls


def _extract_smali_context(text: str, pos: int, rel_path: str) -> tuple[str, str, str]:
    """Extract enclosing ``(class_name, method_name, smali_class)`` from smali."""
    m_cls = _SMALI_CLASS_RE.search(text)
    if m_cls:
        smali_cls = m_cls.group(1)
        cls_name = SC.normalize_class_name(smali_cls)
    else:
        cls_name = SC.normalize_class_name(rel_path)
        smali_cls = SC.to_smali_class(cls_name) if cls_name else ""

    method_name = ""
    for m in _SMALI_METHOD_OR_END_RE.finditer(text, 0, pos):
        if m.group(1):
            method_name = m.group(1)
        else:
            method_name = ""
    return cls_name, method_name, smali_cls


def _scan_files_for_any(
    pattern: re.Pattern[str] | tuple[str, ...],
    path: Path,
    *,
    app_package: str = "",
    cfg: C.Config | dict | None = None,
    skip_thirdparty: bool = False,
    strip_comments: bool = False,
) -> bool:
    if not path or not path.exists():
        return False
    c = C.as_config(cfg) if skip_thirdparty else None
    skip = c.get("scan.skip_thirdparty_paths", []) if c is not None else []
    targets = (
        [path]
        if path.is_file()
        else [p for p in path.rglob("*") if p.is_file() and p.suffix in (".java", ".kt", ".smali")]
    )
    for f in targets:
        if skip_thirdparty and not path.is_file():
            rel = str(f.relative_to(path))
            origin, _ = RC.classify_path(rel, app_package=app_package, extra=skip)
            if origin in ("platform", "sdk"):
                continue
        try:
            content = f.read_text(encoding="utf-8", errors="replace")
            if strip_comments:
                content = _strip_comments_preserve_lines(content, smali=(f.suffix == ".smali"))
            if isinstance(pattern, re.Pattern):
                if pattern.search(content):
                    return True
            else:
                for pat in pattern:
                    if pat in content:
                        return True
        except Exception:
            continue
    return False


def _has_code_pinning(src: Path, app_package: str = "",
                      cfg: C.Config | dict | None = None) -> bool:
    return _scan_files_for_any(
        _CODE_PINNING_RE,
        src,
        app_package=app_package,
        cfg=cfg,
        skip_thirdparty=True,
        strip_comments=True,
    )


def _has_flag_secure(src: Path, app_package: str = "",
                     cfg: C.Config | dict | None = None) -> bool:
    return _scan_files_for_any(
        ("FLAG_SECURE",),
        src,
        app_package=app_package,
        cfg=cfg,
        skip_thirdparty=False,
        strip_comments=True,
    )


_evidence_locations_cap = C.evidence_locations_cap


def _get_secrets_config(cfg: C.Config | dict | None = None) -> tuple[float, int, int, int]:
    c = C.as_config(cfg)
    scan_cfg = c.get("scan") if isinstance(c, dict) else {}
    sec_cfg = scan_cfg.get("secrets") if isinstance(scan_cfg, dict) else {}
    if not isinstance(sec_cfg, dict):
        sec_cfg = {}
    try:
        min_ent = float(sec_cfg.get("min_entropy", 3.5))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.min_entropy in config; using default 3.5")
        min_ent = 3.5
    try:
        min_len = int(sec_cfg.get("min_length", 16))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.min_length in config; using default 16")
        min_len = 16
    try:
        max_file_bytes = int(sec_cfg.get("resource_file_max_bytes", 2 * 1024 * 1024))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.resource_file_max_bytes in config; using default 2097152")
        max_file_bytes = 2 * 1024 * 1024
    try:
        max_total_bytes = int(sec_cfg.get("resource_total_max_bytes", 20 * 1024 * 1024))
    except (ValueError, TypeError):
        C.warn("invalid scan.secrets.resource_total_max_bytes in config; using default 20971520")
        max_total_bytes = 20 * 1024 * 1024
    return min_ent, min_len, max_file_bytes, max_total_bytes


def annotate_permission_reachability(
    findings: list[RM.Finding] | list[dict],
    declared_permissions: set[str] | list[str] | None,
) -> list[RM.Finding] | list[dict]:
    """Annotate findings whose sensitive API calls require permissions not declared by the app.

    For hard-gated requirements (where the Android platform throws SecurityException when
    the required permission is missing), demote the finding severity to info and record
    the reachability state and explanation. For soft-gated requirements, preserve severity
    and attach the reachability annotation.
    """
    declared = set(declared_permissions or [])
    for f in findings:
        if isinstance(f, dict):
            rule_id = f.get("rule_id")
            if rule_id in RC.PERMISSION_REQUIREMENTS:
                req_perms, gate_type = RC.PERMISSION_REQUIREMENTS[rule_id]
                if not any(p in declared for p in req_perms):
                    short_names = " or ".join(p.split(".")[-1] for p in req_perms)
                    f["reachability"] = "permission_not_declared"
                    f["reachability_annotation"] = f"(unreachable at runtime — no {short_names} declared)"
                    if gate_type == "hard":
                        f["severity"] = "info"
        elif isinstance(f, RM.Finding):
            rule_id = f.rule_id
            if rule_id in RC.PERMISSION_REQUIREMENTS:
                req_perms, gate_type = RC.PERMISSION_REQUIREMENTS[rule_id]
                if not any(p in declared for p in req_perms):
                    short_names = " or ".join(p.split(".")[-1] for p in req_perms)
                    f.reachability = "permission_not_declared"
                    f.reachability_annotation = f"(unreachable at runtime — no {short_names} declared)"
                    if gate_type == "hard":
                        f.severity = "info"
    return findings


def _matching_paren(text: str, start: int, *, max_scan: int = 1200) -> int:
    """Return index of matching ')' for '(' at ``start``, or -1 if unmatched."""
    depth = 0
    in_quote = False
    quote_char = ""
    escaped = False
    for i in range(start, min(len(text), start + max_scan)):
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
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        elif ch == ";" and depth <= 0:
            break
    return -1


def _split_top_level_args(arg_text: str) -> list[str]:
    """Split comma-separated call arguments at bracket/quote depth 0."""
    args: list[str] = []
    cur: list[str] = []
    depth = 0
    in_quote = False
    quote_char = ""
    escaped = False
    for ch in arg_text:
        if in_quote:
            cur.append(ch)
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
            cur.append(ch)
        elif ch in ("(", "[", "{"):
            depth += 1
            cur.append(ch)
        elif ch in (")", "]", "}"):
            if depth > 0:
                depth -= 1
            cur.append(ch)
        elif ch == "," and depth == 0:
            args.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or args:
        args.append(tail)
    return args


def extract_declared_permissions(manifest_data: dict, badging_data: dict | None = None) -> set[str]:
    """Collect declared permissions from decoded manifest data and aapt badging lines."""
    declared = set(manifest_data.get("uses_permissions") or [])
    if badging_data:
        badging_lines = badging_data.get("lines", badging_data)
        if isinstance(badging_lines, dict):
            for key in ("uses-permission", "uses-permission:"):
                for line in (badging_lines.get(key) or []):
                    m = re.search(r"name='([^']+)'", line)
                    if m:
                        declared.add(m.group(1))
    return declared
