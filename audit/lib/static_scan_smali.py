"""Smali scanning: the fallback when jadx yields no Java sources.

Reuses the canonical rule ids so its findings dedupe with jadx-based hits."""
from __future__ import annotations

import re
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM

from .static_common import _evidence_locations_cap, _extract_smali_context, _strip_comments_preserve_lines
from .static_scan_code import CRYPTO_LEGACY_NON_SECURITY_KEYWORDS



def _smali_outer_class_stem(rel_smali: str) -> str:
    """Map smali/com/example/Foo$1.smali to outer class stem com/example/Foo."""
    stripped = re.sub(r'^smali(?:_classes\d+)?/', '', rel_smali.lstrip('/'))
    no_ext = stripped[:-6] if stripped.endswith('.smali') else stripped
    dir_part, _, cls_name = no_ext.rpartition('/')
    outer = cls_name.split('$', 1)[0]
    return f"{dir_part}/{outer}" if dir_part else outer


def _find_undecompiled_smali(ap_root: Path, java_root: Path) -> list[Path]:
    """Identify .smali classes omitted by jadx or whose .java output has decompilation errors."""
    if not ap_root.exists() or not java_root.exists():
        return []
    clean_java_sources: dict[str, str] = {}
    for jf in java_root.rglob("*"):
        if not jf.is_file() or jf.suffix not in (".java", ".kt"):
            continue
        rel_j = str(jf.relative_to(java_root))
        rel_j = re.sub(r'^(?:jadx/)?sources/', '', rel_j.lstrip('/'))
        stem = rel_j.rsplit('.', 1)[0]
        try:
            head_text = jf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        if ("Method not decompiled:" in head_text
                or "JADX INFO: Can't recover code" in head_text
                or "JADX ERROR:" in head_text):
            continue
        clean_java_sources[stem] = head_text

    missing: list[Path] = []
    for sm in sorted(p for p in ap_root.rglob("*.smali") if p.is_file()):
        name = sm.name
        if name == "R.smali" or name.startswith("R$") or name == "BuildConfig.smali":
            continue
        rel = str(sm.relative_to(ap_root))
        stripped = re.sub(r'^smali(?:_classes\d+)?/', '', rel.lstrip('/'))
        full_stem = stripped[:-6] if stripped.endswith('.smali') else stripped
        if full_stem in clean_java_sources:
            continue
        dir_part, _, cls_name = full_stem.rpartition('/')
        if '$' in cls_name:
            outer_name, inner_name = cls_name.split('$', 1)
            outer_stem = f"{dir_part}/{outer_name}" if dir_part else outer_name
            inner_tail = inner_name.rsplit('$', 1)[-1]
            is_synthetic = (
                inner_tail.isdigit()
                or inner_name.startswith('$')
                or 'ExternalSynthetic' in inner_name
                or 'Lambda' in inner_name
            )
            if outer_stem in clean_java_sources:
                outer_text = clean_java_sources[outer_stem]
                if is_synthetic:
                    continue
                if inner_name in ("Companion", "DefaultImpls") and (
                    "@kotlin.Metadata" in outer_text or "@Metadata" in outer_text
                ):
                    continue
                if re.search(rf'\b{re.escape(cls_name.replace("$", "$"))}\b', outer_text):
                    continue
                if inner_tail and re.search(
                    rf'\b(?:class|interface|enum|object)\s+{re.escape(inner_tail)}\b',
                    outer_text,
                ):
                    continue
        missing.append(sm)
    return missing


def scan_smali(root: Path, app_package: str = "",
               include_sdk_sources: bool | None = None,
               cfg: C.Config | dict | None = None,
               files: list[Path] | None = None,
               coverage: dict | None = None) -> list[RM.Finding]:
    """Scan apktool smali output.

    Used when jadx produces no Java sources, or selectively on `.smali` classes
    that failed or were omitted during partial jadx decompilation.  Findings
    reuse canonical rule ids so they merge with jadx findings without
    double-counting.
    """
    if not root.exists():
        return []
    target_files = sorted(files) if files is not None else sorted(p for p in root.rglob("*.smali") if p.is_file())
    if not target_files:
        return []
    c = C.as_config(cfg)
    if include_sdk_sources is None:
        include_sdk_sources = bool(c.get("scan.include_sdk_scan", False))
    skip = c.get("scan.skip_thirdparty_paths", [])
    C.log(f"scanning {len(target_files)} smali files with {len(RC.SMALI_COMPILED)} rules")
    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in target_files:
        rel = str(f.relative_to(root))
        origin, sdk_pkg = RC.classify_path(rel, app_package=app_package, extra=skip)
        if origin == "platform":
            continue
        if origin == "sdk" and not include_sdk_sources:
            continue
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        comment_mask = _strip_comments_preserve_lines(text, smali=True)
        for entry in RC.SMALI_COMPILED:
            for m in entry["regex_c"].finditer(text):
                rule_id = entry["id"]
                in_comment = not comment_mask[m.start():m.end()].strip()
                if in_comment and rule_id in RC.POSITIVE:
                    continue
                sev = entry["severity"]
                context_bucket = ""
                if rule_id in ("CRYPTO-KEYSTORE", "CODE-ZIP-SLIP"):
                    m_start_w = max(0, text.rfind(".method", 0, m.start()))
                    m_end_w = text.find(".end method", m.end())
                    m_win = text[m_start_w:m_end_w if m_end_w != -1 else m.end() + 400]
                    if rule_id == "CRYPTO-KEYSTORE" and any(ks in m_win for ks in ("AndroidKeyStore", "KeyAgreement", "SecretKeyFactory", "KeyGenerator")):
                        continue
                    if rule_id == "CODE-ZIP-SLIP" and any(safe in m_win for safe in ("getCanonicalPath", "canonicalPath", "startsWith")):
                        continue
                if rule_id == "CRYPTO-LEGACY":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end].lower()
                    if any(kw in window for kw in CRYPTO_LEGACY_NON_SECURITY_KEYWORDS):
                        context_bucket = "non_security_likely"
                        sev = "info"
                    else:
                        context_bucket = "unclassified"
                        sev = "medium"

                start = text.rfind("\n", 0, m.start()) + 1
                end = text.find("\n", m.end())
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = (text[start:end if end > 0 else None] or "").strip()[:300]
                ctx_cls, ctx_method, ctx_smali = _extract_smali_context(text, m.start(), rel)
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "severity": sev,
                    "context_bucket": context_bucket,
                    "in_comment": in_comment,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                    "cls": ctx_cls,
                    "method": ctx_method,
                    "smali_class": ctx_smali,
                })
    out: list[RM.Finding] = []
    comment_only_occ = 0
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        meta = RC.RULE_META.get(rule_id, {})
        positive = rule_id in RC.POSITIVE
        comment_locs = [ln for ln in locs if ln.get("in_comment")]
        live_locs = [ln for ln in locs if not ln.get("in_comment")]
        comment_only_occ += len(comment_locs)
        comment_only = not live_locs
        if live_locs and comment_locs:
            locs = live_locs
        if positive or comment_only:
            sev = "info"
        else:
            live_sevs = [ln.get("severity", rule["severity"]) for ln in locs if not ln.get("in_comment")]
            sev = C.max_sev(live_sevs) if live_sevs else locs[0].get("severity", rule["severity"])
        by_file = {loc["file"]: loc for loc in locs}
        first = next(iter(by_file.values()))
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
            loc_entries.append(item)
        extra = {
            "occurrences": len(locs),
            "locations": loc_entries,
            "locations_truncated": len(locs) > cap,
            "engine": "smali",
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
        if sdk_pkg:
            extra["sdk_package"] = sdk_pkg
        if context_bucket:
            extra["context"] = context_bucket
        conf = "potential" if comment_only else rule["confidence"]
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            # same schema as scan_code: positive rules are info and flagged
            severity=sev,
            masvs=rule["masvs"],
            confidence=conf,
            evidence=f"{len(locs)} occurrence(s) in smali",
            location=f"{first['file']}:{first['line']}",
            snippet=first["snippet"],
            cwe=rule.get("cwe", ""),
            description=rule.get("note", ""),
            impact=rule.get("note", ""),
            remediation=meta.get("remediation", ""),
            verify=meta.get("verify", ""),
            origin=origin,
            sdk_package=sdk_pkg,
            locations_truncated=(len(locs) > cap),
            extra=extra,
        ))
    if isinstance(coverage, dict):
        code_ids = {r["id"] for r in RC.RULES}
        smali_ids = {r["id"] for r in RC.SMALI_RULES}
        covered_n = len(code_ids & smali_ids)
        coverage["code_rules_total"] = len(code_ids)
        coverage["code_rules_smali_covered"] = covered_n
        coverage["code_rules_skipped_fallback"] = max(0, len(code_ids) - covered_n)
        coverage["comment_only_occurrences"] = int(coverage.get("comment_only_occurrences", 0)) + comment_only_occ
    return out
