"""Shared primitives for the static stage: coverage context, config
resolution, finding construction, comment-stripping, source scanning, the
AndroidManifest namespace used by every static sub-module, and the
work-dir path relocation that makes finding identity independent of where the
pipeline ran (also applied by the report loader for the other engines)."""
from __future__ import annotations

import bisect
import contextvars
import functools
import os
import re
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC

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
    r'"""(?:\\[\s\S]|[^"\\]|"(?!")|""(?!"))*"""'
    r'|"(?:\\.|[^"\\\n])*"'
    r"|'(?:\\.|[^'\\\n])*'"
    r'|//[^\n]*'
    r'|/\*[\s\S]*?\*/'
)
_NON_NEWLINE_RE = re.compile(r'[^\n]')
# A usable OkHttp pin literal: "sha256/<base64>" or "sha1/<base64>".  The
# base64 payload is the digest itself, so it is long (>= 27 chars for a
# 20-byte SHA-1, 43 for a 32-byte SHA-256) and base64-padded; requiring the
# padding terminator keeps short placeholder strings and unrelated hex
# digests from reading as pin evidence.
_CODE_PIN_LITERAL_RE = re.compile(r'["\'](?:sha256|sha1)/[A-Za-z0-9+/]{20,}={1,2}["\']')
_CODE_PINNING_TYPE_RE = re.compile(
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
_BRACE_OR_SEMI_RE = re.compile(r"[{};]")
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


class _JavaKotlinContextIndex:
    """Single-pass precomputed enclosing class/method index for a Java/Kotlin file."""

    __slots__ = (
        "masked",
        "pkg",
        "fallback_cls",
        "_positions",
        "_states",
        "_smali_cache",
    )

    def __init__(self, text: str, rel_path: str) -> None:
        masked = _blank_comments_and_strings(text)
        self.masked = masked
        pkg_m = _PKG_DECL_RE.search(masked[:1000])
        pkg = pkg_m.group(1) if pkg_m else ""
        self.pkg = pkg
        self.fallback_cls = SC.normalize_class_name(rel_path, package=pkg)

        stack: list[tuple[str, str | None]] = []
        class_names: list[str] = []
        method_names: list[str] = []
        positions = [0]
        states: list[tuple[str, str]] = [(self.fallback_cls, "")]
        stmt_start = 0

        for m in _BRACE_OR_SEMI_RE.finditer(masked):
            i = m.start()
            ch = m.group(0)
            if ch != "{":
                if ch == "}" and stack:
                    kind, name = stack.pop()
                    if kind == "class" and name:
                        class_names.pop()
                        cls_name = (
                            (f"{pkg}.{'$'.join(class_names)}" if pkg else "$".join(class_names))
                            if class_names
                            else self.fallback_cls
                        )
                        meth = method_names[-1] if method_names else ""
                        if (cls_name, meth) != states[-1]:
                            positions.append(i + 1)
                            states.append((cls_name, meth))
                    elif kind == "method" and name:
                        method_names.pop()
                        cls_name = states[-1][0]
                        meth = method_names[-1] if method_names else ""
                        if (cls_name, meth) != states[-1]:
                            positions.append(i + 1)
                            states.append((cls_name, meth))
                stmt_start = i + 1
            else:
                header = masked[max(stmt_start, i - 400):i]
                kind, name = _classify_open_brace(header)
                stack.append((kind, name))
                if kind == "class" and name:
                    class_names.append(name)
                    cls_name = f"{pkg}.{'$'.join(class_names)}" if pkg else "$".join(class_names)
                    meth = method_names[-1] if method_names else ""
                    if (cls_name, meth) != states[-1]:
                        positions.append(i + 1)
                        states.append((cls_name, meth))
                elif kind == "method" and name:
                    method_names.append(name)
                    cls_name = states[-1][0]
                    if (cls_name, name) != states[-1]:
                        positions.append(i + 1)
                        states.append((cls_name, name))
                stmt_start = i + 1

        self._positions = positions
        self._states = states
        self._smali_cache: dict[str, str] = {}

    def class_method_at(self, pos: int) -> tuple[str, str]:
        idx = bisect.bisect_right(self._positions, pos) - 1
        cls_name, method_name = self._states[idx]
        if not method_name:
            tail = self.masked[max(0, pos - 240):pos]
            m_expr = _KT_EXPR_FUN_RE.search(tail)
            if m_expr:
                method_name = m_expr.group(1)
        return cls_name, method_name

    def at(self, pos: int) -> tuple[str, str, str]:
        cls_name, method_name = self.class_method_at(pos)
        if not cls_name:
            return "", method_name, ""
        smali_cls = self._smali_cache.get(cls_name)
        if smali_cls is None:
            smali_cls = SC.to_smali_class(cls_name)
            self._smali_cache[cls_name] = smali_cls
        return cls_name, method_name, smali_cls


def _extract_java_kotlin_context(text: str, pos: int, rel_path: str) -> tuple[str, str, str]:
    """Extract enclosing ``(class_name, method_name, smali_class)`` at offset ``pos``."""
    masked = _blank_comments_and_strings(text[:pos])
    pkg_m = _PKG_DECL_RE.search(masked[:1000])
    pkg = pkg_m.group(1) if pkg_m else ""

    stack: list[tuple[str, str | None]] = []
    stmt_start = 0
    for m in _BRACE_OR_SEMI_RE.finditer(masked):
        i = m.start()
        if m.group(0) != "{":
            if m.group(0) == "}" and stack:
                stack.pop()
            stmt_start = i + 1
        else:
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


def _has_code_pinning(src: Path, app_package: str = "",
                      cfg: C.Config | dict | None = None) -> bool:
    """True when app-owned code carries actual certificate-pinning evidence.

    A ``CertificatePinner`` type mention alone pins nothing - an empty
    ``new CertificatePinner.Builder().build()`` configures no pins - so OkHttp
    evidence additionally requires a ``sha256/``-style pin literal in the same
    file (the digest a ``Builder().add(host, pin)`` pair installs).  TrustKit
    stays a single-token signal because its pin set lives in bundled XML
    configuration rather than in the code that initialises it.
    """
    if not src or not Path(src).exists():
        return False
    c = _effective_cfg(cfg)
    skip = c.get("scan.skip_thirdparty_paths", [])
    targets = (
        [Path(src)]
        if Path(src).is_file()
        else [p for p in Path(src).rglob("*") if p.is_file() and p.suffix in (".java", ".kt", ".smali")]
    )
    for f in targets:
        if not Path(src).is_file():
            rel = str(f.relative_to(src))
            origin, _ = RC.classify_path(rel, app_package=app_package, extra=skip)
            if origin in ("platform", "sdk"):
                continue
        try:
            content = _strip_comments_preserve_lines(
                f.read_text(encoding="utf-8", errors="replace"),
                smali=(f.suffix == ".smali"),
            )
        except Exception:
            continue
        if not _CODE_PINNING_TYPE_RE.search(content):
            continue
        if "TrustKit" in content or _CODE_PIN_LITERAL_RE.search(content):
            return True
    return False


_FLAG_SECURE_CODE_RE = re.compile(
    r'\bFLAG_SECURE\b'
    r'|(?:setFlags|addFlags)\s*\([^)]*\b(?:8192|0x2000)\s*,\s*(?:8192|0x2000)\b'
    r'|getWindow\s*\(\s*\)\s*(?:\.|->)?\s*(?:setFlags|addFlags)\s*\([^)]*\b(?:8192|0x2000)\b'
)
_CLEAR_FLAG_SECURE_RE = re.compile(r'\.clearFlags\s*\([^)]*(?:\bFLAG_SECURE\b|\b(?:8192|0x2000)\b)[^)]*\)')


def _has_flag_secure(src: Path, app_package: str = "",
                     cfg: C.Config | dict | None = None) -> bool:
    if not src or not Path(src).exists():
        return False
    targets = (
        [Path(src)]
        if Path(src).is_file()
        else [p for p in Path(src).rglob("*") if p.is_file() and p.suffix in (".java", ".kt", ".smali")]
    )
    for f in targets:
        try:
            content = _strip_comments_preserve_lines(
                f.read_text(encoding="utf-8", errors="replace"),
                smali=(f.suffix == ".smali"),
            )
            cleaned = _CLEAR_FLAG_SECURE_RE.sub('', content)
            if _FLAG_SECURE_CODE_RE.search(cleaned):
                return True
        except Exception:
            continue
    return False


_RECENTS_DISABLED_RE = re.compile(
    r'\.setRecentsScreenshotEnabled\s*\(\s*false\s*\)'
    r'|SecureFlagPolicy\s*\.\s*SecureOn\b'
)
_INPUT_SENSITIVE_RE = re.compile(
    r'\b(?:password|passwd|pwd|passcode|pin|otp|cvv|cvc|ssn|secret|token|mnemonic|seed|passphrase|card[\s_]?number)\b',
    re.I,
)
_AUTOFILL_CREDENTIAL_RE = re.compile(
    r'\b(?:password|passwd|pwd|username|user[\s_]?name|login|email|passphrase|credential)\b',
    re.I,
)
_AUTOFILL_TRANSIENT_RE = re.compile(
    r'\b(?:otp|pin|cvv|cvc|totp|one[\s_]?time|2fa|mfa|captcha|verification[\s_]?code)\b',
    re.I,
)


def _normalize_ident_words(text: str) -> str:
    """Split underscore and camelCase boundaries so identifier checks work cleanly with \\b."""
    return re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', text.replace('_', ' '))


def _file_has_screen_protection(path: Path) -> bool:
    """Return True when a source file sets FLAG_SECURE, disables recents screenshots, or sets SecureOn."""
    try:
        content = _strip_comments_preserve_lines(path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return False
    cleaned = _CLEAR_FLAG_SECURE_RE.sub('', content)
    return bool(_FLAG_SECURE_CODE_RE.search(cleaned) or _RECENTS_DISABLED_RE.search(cleaned))


_evidence_locations_cap = C.evidence_locations_cap

_OCCURRENCE_PROSE_RE = re.compile(r"^\d+ occurrence\(s\) across \d+ file\(s\)")
_OCCURRENCE_PROSE_FILES_RE = re.compile(r"^\d+ occurrence\(s\) across (\d+) file\(s\)")
_SMALI_OCCURRENCE_PROSE_RE = re.compile(r"^\d+ occurrence\(s\) in smali\b")


def _occurrence_prose(occurrences: int, files: int) -> str:
    """The canonical "N occurrence(s) across M file(s)" evidence lead-in.

    scan_code builds it from its full hit list; fold/merge steps that adjust
    a finding's occurrence count must rebuild it (via
    ``_rewrite_occurrence_prose``) so the evidence never contradicts the
    ``extra["occurrences"]`` value rendered beside it.
    """
    return f"{occurrences} occurrence(s) across {files} file(s)"


def _occurrence_prose_suffix(evidence: str) -> str:
    """Whatever follows a canonical occurrence lead-in ("" when absent).

    Used by rewrites that replace the lead-in wholesale so qualifiers such
    as ``"; test/mock source path"`` survive the change.
    """
    ev = evidence or ""
    m = _OCCURRENCE_PROSE_RE.match(ev) or _SMALI_OCCURRENCE_PROSE_RE.match(ev)
    return ev[m.end():] if m else ""


def _rewrite_occurrence_prose(finding: RM.Finding, occurrences: int, files: int) -> bool:
    """Replace a finding's leading occurrence prose, keeping any suffix.

    Handles both engine lead-ins — scan_code's
    "N occurrence(s) across M file(s)" and scan_smali's
    "N occurrence(s) in smali" (which carries no file count, so ``files``
    is ignored for it).  Returns False when the evidence carries neither
    (e.g. a manifest/graph evidence string); the caller then leaves the
    evidence untouched rather than inventing a different shape.
    """
    ev = finding.evidence or ""
    m = _OCCURRENCE_PROSE_RE.match(ev)
    if m:
        finding.evidence = _occurrence_prose(occurrences, files) + ev[m.end():]
        return True
    m = _SMALI_OCCURRENCE_PROSE_RE.match(ev)
    if m:
        finding.evidence = f"{occurrences} occurrence(s) in smali" + ev[m.end():]
        return True
    return False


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


_REACHABILITY_SEV_DOWNGRADE = {
    "critical": "high",
    "high": "medium",
    "medium": "low",
    "low": "info",
}
_CONSTRAINED_COMPONENT_REACHABILITIES = frozenset({"internal", "launcher", "same_signer"})


def modulate_reachability_severity(
    findings: list[RM.Finding] | list[dict],
) -> list[RM.Finding] | list[dict]:
    """Reduce severity by one band when component reachability is constrained.

    WebView, IPC, and chain findings inside non-exported (``internal``),
    ``launcher``-only, or ``same_signer`` components cannot be triggered directly
    by arbitrary untrusted apps. Skips positive controls, info-level findings,
    and findings already calibrated to ``trusted_local_only``. Preserves the
    original severity in ``extra["pre_reachability_severity"]``.
    """
    for f in findings:
        if isinstance(f, dict):
            if f.get("positive"):
                continue
            rid = str(f.get("rule_id") or "")
            if not rid.startswith(("WEB-", "IPC-", "CHAIN-")):
                continue
            reach = str(f.get("reachability") or "").strip()
            if reach not in _CONSTRAINED_COMPONENT_REACHABILITIES:
                continue
            extra = f.get("extra") if isinstance(f.get("extra"), dict) else {}
            if f.get("pre_reachability_severity") or extra.get("pre_reachability_severity"):
                continue
            if (f.get("trust_boundary") or extra.get("trust_boundary")) == "trusted_local_only":
                continue
            orig_sev = str(f.get("severity") or "info").lower()
            new_sev = _REACHABILITY_SEV_DOWNGRADE.get(orig_sev)
            if not new_sev or new_sev == orig_sev:
                continue
            f["pre_reachability_severity"] = orig_sev
            if isinstance(f.get("extra"), dict):
                f["extra"]["pre_reachability_severity"] = orig_sev
            f["severity"] = new_sev
            note_add = f"severity reduced {orig_sev}->{new_sev} (constrained reachability: {reach})"
            existing = str(f.get("reachability_annotation") or "").strip()
            if note_add not in existing:
                f["reachability_annotation"] = f"{existing}; {note_add}" if existing else note_add
        elif isinstance(f, RM.Finding):
            if f.positive:
                continue
            rid = str(f.rule_id or "")
            if not rid.startswith(("WEB-", "IPC-", "CHAIN-")):
                continue
            reach = str(f.reachability or "").strip()
            if reach not in _CONSTRAINED_COMPONENT_REACHABILITIES:
                continue
            if f.extra.get("pre_reachability_severity"):
                continue
            if f.extra.get("trust_boundary") == "trusted_local_only":
                continue
            orig_sev = str(f.severity or "info").lower()
            new_sev = _REACHABILITY_SEV_DOWNGRADE.get(orig_sev)
            if not new_sev or new_sev == orig_sev:
                continue
            f.extra["pre_reachability_severity"] = orig_sev
            f.severity = new_sev
            note_add = f"severity reduced {orig_sev}->{new_sev} (constrained reachability: {reach})"
            existing = str(f.reachability_annotation or "").strip()
            if note_add not in existing:
                f.reachability_annotation = f"{existing}; {note_add}" if existing else note_add
    return findings


def _matching_delim(
    text: str,
    start: int,
    open_ch: str,
    close_ch: str,
    *,
    require_open: bool = False,
    max_scan: int = 1200,
) -> int:
    """Return index of matching ``close_ch`` for ``open_ch`` at ``start``, or -1."""
    if start < 0 or start >= len(text):
        return -1
    if require_open and text[start] != open_ch:
        return -1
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
        elif ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return i
        elif ch == ";" and depth <= 0:
            break
    return -1


def _matching_paren(text: str, start: int, *, max_scan: int = 1200) -> int:
    """Return index of matching ')' for '(' at ``start``, or -1 if unmatched."""
    return _matching_delim(text, start, "(", ")", max_scan=max_scan)


def _matching_brace(text: str, start: int, *, max_scan: int = 2500) -> int:
    """Return index of matching '}' for '{' at ``start``, or -1 if unmatched."""
    return _matching_delim(text, start, "{", "}", require_open=True, max_scan=max_scan)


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


# Characters that may continue a path component.  Anything else - whitespace,
# brackets, quotes, ``:`` ``,`` ``;`` ``=`` - *ends* the path, so a work-dir
# reference followed by one of those is still a complete reference and must be
# relocated (an evidence line reads ``... (work/<slug>/apktool/x.xml)``, where a
# closing parenthesis ends the path just as a separator does).
_PATH_CHARS = r"A-Za-z0-9_.\-~+@"

# A pattern that can never match, used for a prefix that carries no component
# (``/``) so a root-level work dir can never be turned into a strip-everything
# substitution.
_NO_MATCH = re.compile(r"(?!)")


@functools.lru_cache(maxsize=64)
def _compile_prefix(prefix: str, *, anchored: bool) -> "re.Pattern[str]":
    """Compile one spelling of a work-directory prefix into a match pattern.

    Results are cached: the report loader runs this once per engine artefact,
    and every call otherwise recompiled the same handful of patterns.

    Three properties make the pattern safe to run over evidence prose:

    * every separator position accepts *either* spelling (``/`` or ``\\``), so a
      POSIX ``base`` relocates a path that a Windows-built tool reported with
      backslashes (and the reverse) instead of silently missing it;
    * *all* leading separators are kept, so a UNC work dir
      (``\\\\host\\share\\...``, which starts with two) matches; dropping them
      would leave a stray separator behind and let the pattern match inside a
      longer path;
    * the match is delimited on both sides.  A preceding separator or path
      character means the prefix sits inside a longer path
      (``sibling/<base>/x.xml``) and is therefore *not* the work root; a
      following path character means the prefix is only part of a longer name
      (``<base>.bak``, ``<base>-notes``).  A following *separator* is the
      wanted case: that is the boundary between the work dir and the in-tree
      remainder, which is what gets kept.

    ``anchored`` replaces the leading delimiter guard with ``\\A``, because
    ``location`` and per-location ``file`` values *are* the path and start with
    it: a work-directory name that only appears mid-string must be left alone.
    """
    parts = [p for p in re.split(r"[/\\]", prefix) if p]
    if not parts:
        return _NO_MATCH
    # ``Path("")`` and ``"/"`` are already excluded, so ``parts`` is non-empty
    # exactly when there is something to strip.
    leading = re.match(r"[/\\]+", prefix)
    body = (r"[/\\]" * len(leading.group(0)) if leading else "") + \
        r"[/\\]".join(re.escape(p) for p in parts)
    head = r"\A" if anchored else r"(?<![%s/\\])" % _PATH_CHARS
    # A following separator is the boundary between the work dir and its
    # in-tree remainder and is consumed with the prefix; a following path
    # character means the prefix is only part of a longer name, so the whole
    # match fails and nothing is stripped.
    return re.compile(head + body + r"(?:[/\\]|(?![%s]))" % _PATH_CHARS)


def relocate_work_paths(findings: list, base: Path) -> list:
    """Rewrite work-directory paths in findings to stable in-tree ones.

    Evidence and location strings are hashed into ``evidence_sha256`` and, from
    there, ``finding_id``.  A finding whose evidence embeds the work-directory
    path therefore gets a different identity every time the pipeline runs from a
    different directory (a temporary work dir, another checkout, or another
    machine), which silently breaks stable finding ids, accepted-risk
    suppressions keyed on them, and run-to-run diffs.

    Stripping the work-dir prefix leaves the in-tree path (for example
    ``apktool/res/xml/network_security_config.xml``) so identity depends only
    on the APK content.  Six properties keep the rewrite safe:

    * the prefix is only stripped where a path ends - at a separator, at a
      non-path character (``)``, ``:``, ``,``, ``;``, whitespace, ...) or at the
      end of the string - so a sibling directory or file whose name merely
      starts with the work-directory name (``com.example.app`` versus
      ``com.example.app.bak``) is never mangled, and a reference embedded in
      prose is still relocated;
    * both separators are accepted at every position of the prefix, so a
      POSIX ``base`` relocates backslash-spelled paths and vice versa, and every
      leading separator is kept so a UNC work dir matches;
    * four spellings are stripped - resolved, as-given, normalised and
      absolute-but-unresolved - because a relative ``--work-dir`` leaves the
      decoded paths relative to the current directory (the absolute form alone
      would never match), a tool that normpaths its output disagrees with a base
      written containing ``..``, and ``resolve`` deliberately returns the
      *physical* path, which a tool handed the symlinked spelling never reports;
    * location and per-location file are anchored to the start of the string,
      because they *are* the path, while evidence, snippet and entity id embed
      paths inside prose and must be matched wherever they appear - but never
      *inside* a longer path, which a leading delimiter guard excludes;
    * a degenerate base (``None``, or ``Path("")`` which pathlib folds to
      ``Path(".")`` and which stays truthy) is a no-op, so it can never compile
      the current working directory into a pattern and strip it out of a real
      finding;
    * a reference that ends the string is stripped to nothing, which is
      deterministic: a work dir that cannot be resolved is still stable, and a
      trailing space left in prose is far cheaper than an unstable finding id.

    Only the fields that can carry a work-dir path are rewritten: ``location``,
    ``evidence``, ``snippet``, ``locations[].file``, ``locations[].snippet`` and
    ``entity.id``.  Rule metadata (title, description, impact, remediation,
    verify) comes from the rule tables and never names a file, and the remaining
    keys do not feed ``evidence_sha256``/``finding_id``, so they are left exactly
    as their engine wrote them.

    A finding whose strings were rewritten also loses any ``finding_id``,
    ``evidence_sha256`` and ``runtime_join_key`` it arrived with, so that the
    canonical adapter re-derives them from the rewritten text instead of reusing
    an identity and a correlation key that were hashed over the work-directory
    paths.  Findings that compare equal - the static stage's own output, an
    already-relocated artefact - keep the values they carry.

    The input is never mutated: the caller keeps the findings it passed in and
    receives a new list with rewritten copies, so a shared list cannot be
    changed underneath another caller.
    """
    if not findings or base is None:
        return findings

    base_path = Path(base)
    if base_path == Path(""):
        return findings

    resolved = str(base_path.resolve())
    as_given = str(base_path)
    # A tool that hands back normpath'd output (``work/<slug>/...``) will not
    # match the as-given spelling of a base written with ``..`` in it, so the
    # normalised form is tried too.  ``abspath`` covers the absolute *logical*
    # spelling, which ``resolve`` deliberately does not: when the work dir is
    # reached through a symlink, ``resolve`` returns the physical path while a
    # tool that was handed the symlinked path reports the logical one.
    normalized = os.path.normpath(as_given)
    absolute = os.path.abspath(as_given)
    # dict.fromkeys keeps the first occurrence of each distinct spelling.
    prefixes = [
        p for p in dict.fromkeys((resolved, as_given, normalized, absolute)) if p
    ]
    if not prefixes:
        return findings

    _anywhere = tuple(_compile_prefix(p, anchored=False) for p in prefixes)
    _at_start = tuple(_compile_prefix(p, anchored=True) for p in prefixes)

    def _rel(text: object, patterns) -> object:
        if not isinstance(text, str):
            return text
        for pattern in patterns:
            text = pattern.sub("", text)
        return text

    def _rel_loc(loc: object) -> object:
        if not isinstance(loc, dict):
            return loc
        new_loc = dict(loc)
        if "file" in new_loc:
            new_loc["file"] = _rel(new_loc.get("file"), _at_start)
        if "snippet" in new_loc:
            new_loc["snippet"] = _rel(new_loc.get("snippet"), _anywhere)
        return new_loc

    out: list = []
    for finding in findings:
        if not isinstance(finding, dict):
            out.append(finding)
            continue
        new_finding = dict(finding)
        if "location" in new_finding:
            new_finding["location"] = _rel(new_finding.get("location"), _at_start)
        for key in ("evidence", "snippet"):
            if key in new_finding:
                new_finding[key] = _rel(new_finding.get(key), _anywhere)
        locs = new_finding.get("locations")
        if isinstance(locs, list):
            new_finding["locations"] = [_rel_loc(loc) for loc in locs]
        entity = new_finding.get("entity")
        if isinstance(entity, dict):
            # ``schema._adapt_common`` *preserves* an incoming entity rather
            # than re-deriving it from the location, so a canonical artefact
            # whose ``entity.id`` embeds the work dir keeps an absolute path in
            # the report, in ``runtime_join_key.entity_id`` and in correlation.
            new_entity = dict(entity)
            if "id" in new_entity:
                new_entity["id"] = _rel(new_entity.get("id"), _anywhere)
            new_finding["entity"] = new_entity
        if new_finding != finding:
            # The identity is hashed from the very strings that were just
            # rewritten, so a finding that already carries one - sca.json,
            # mobsf.json and every plugin artefact pass through
            # ``schema.adapt_findings`` before they are written - would keep a
            # path-dependent ``finding_id`` and defeat the rewrite entirely.
            # Dropping both makes ``schema._adapt_common`` derive them from the
            # rewritten text; an already-relocated finding compares equal, so the
            # id its artefact was written with survives untouched.
            new_finding.pop("finding_id", None)
            new_finding.pop("evidence_sha256", None)
            # ``runtime_join_key`` is derived (``schema.derive_runtime_join_key``
            # preserves an incoming one, including a ``smali_class`` it built from
            # an unrelocated location) and its ``join_id`` embeds the entity id,
            # so it is dropped for the same reason and re-derived from the
            # rewritten location/entity.
            new_finding.pop("runtime_join_key", None)
        out.append(new_finding)
    return out
