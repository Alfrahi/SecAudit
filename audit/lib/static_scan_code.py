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

from .static_common import _evidence_locations_cap, _extract_java_kotlin_context, _get_secrets_config, _strip_comments_preserve_lines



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


def _matching_paren(text: str, start: int) -> int:
    depth = 0
    in_quote = False
    quote_char = None
    escaped = False
    for i in range(start, min(len(text), start + 800)):
        ch = text[i]
        if in_quote:
            if escaped:
                escaped = False
                continue
            if ch == "\\":
                escaped = True
                continue
            if ch == quote_char:
                in_quote = False
        else:
            if ch in ('"', "'"):
                in_quote = True
                quote_char = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    return i
            elif ch == ";":
                break
    return -1


_METHOD_BOUNDARY_RE = re.compile(
    r'\n\s*(?:(?:public|private|protected|override|internal|suspend)\s+|fun\s+\w)'
)
_USER_AUTH_TRUE_RE = re.compile(r'setUserAuthenticationRequired\s*\(\s*true\s*\)')
_REALM_ENC_KEY_RE = re.compile(r'\.encryptionKey\s*\(')
_ROOM_HELPER_FACTORY_RE = re.compile(r'\.openHelperFactory\s*\(')
_CLIPBOARD_SENSITIVE_FLAG_RE = re.compile(
    r'(?:EXTRA_IS_SENSITIVE|"android\.content\.extra\.IS_SENSITIVE")[\s\S]{0,120}?\btrue\b'
)
_NOTIF_SENSITIVE_TERM_RE = re.compile(
    r'(?i)\b(?:otp|passcode|password|pin|token|verification|secret|balance|payment|2fa|auth_?code)\b'
)
_NOTIF_PRIVATE_VIS_RE = re.compile(
    r'\.set(?:Lockscreen)?Visibility\s*\(\s*(?:Notification(?:Compat)?\s*\.\s*)?VISIBILITY_(?:PRIVATE|SECRET)\s*\)'
)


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
    w_start, _ = _method_window(text, match_start, back=1500, forward=0)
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


def _mmkv_lacks_crypt_key(text: str, m: re.Match) -> bool:
    """Return True when MMKV.defaultMMKV / mmkvWithID omits a non-null cryptKey."""
    open_p = text.find("(", m.start())
    if open_p == -1:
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


def scan_code(src: Path, target_sdk: int | None = None,
              app_package: str = "",
              include_sdk_sources: bool | None = None,
              cfg: C.Config | dict | None = None) -> list[RM.Finding]:
    if not src.exists():
        return []
    c = C.as_config(cfg)
    if include_sdk_sources is None:
        include_sdk_sources = bool(c.get("scan.include_sdk_scan", False))
    skip = c.get("scan.skip_thirdparty_paths", [])
    findings: list[RM.Finding] = []
    files = sorted(p for p in src.rglob("*") if p.is_file() and p.suffix in (".java", ".kt"))
    C.log(f"scanning {len(files)} decompiled sources with {len(RC.COMPILED)} rules")
    hits: dict[tuple[str, str, str, str], list[dict]] = {}
    for f in files:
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
        for entry in RC.COMPILED:
            min_sdk = entry.get("min_target_sdk")
            if min_sdk and target_sdk and target_sdk < min_sdk:
                # The rule only describes a defect on newer platforms; the
                # manifest's targetSdkVersion makes that decision, not a guess.
                continue
            glob_pat = entry.get("glob", "*")
            if glob_pat == "*.kt":
                is_kt_source = (f.suffix == ".kt") or ("compiled from: " in text and ".kt" in text) or ("@kotlin.Metadata" in text or "@Metadata" in text)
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

                if rule_id == "STORE-PLAINTEXT":
                    key = next((g for g in (m.groups() if m.lastindex else ()) if g is not None), None)
                    if not key:
                        q_m = re.search(r'"([^"]*)"', m.group(0))
                        key = q_m.group(1) if q_m else ""
                    if m.group(0).startswith(".putString"):
                        arg2 = _extract_second_arg(comment_mask[m.end():m.end() + 1000])
                        if arg2 and _is_store_plaintext_metric_val(arg2):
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
                    min_ent, min_len, _, _ = _get_secrets_config()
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
                    open_p = comment_mask.find("(", m.start())
                    close_p = _matching_paren(comment_mask, open_p) if open_p != -1 else -1
                    call_expr = comment_mask[m.start():close_p + 1] if close_p != -1 else m.group(0)
                    if "FLAG_IMMUTABLE" in call_expr:
                        continue
                    flags_arg = call_expr.rsplit(",", 1)[-1].rstrip(");").strip()
                    if re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', flags_arg):
                        prior = comment_mask[max(0, m.start() - 500):m.start()]
                        if re.search(r'\b' + re.escape(flags_arg) + r'\s*(?:\|=|=)[^;]*FLAG_IMMUTABLE', prior):
                            continue

                elif rule_id == "STORE-PLAINTEXT-DB":
                    w_start = max(0, m.start() - 300)
                    w_end = min(len(comment_mask), m.end() + 300)
                    window = comment_mask[w_start:w_end]
                    if any(sqlc in window or sqlc in comment_mask for sqlc in ("net.sqlcipher", "SQLiteDatabase.loadLibs", "SQLCipher")):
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

                start = text.rfind("\n", 0, m.start()) + 1
                end = text.find("\n", m.end())
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = (text[start:end if end > 0 else None] or "").strip()[:300]
                ctx_cls, ctx_method, ctx_smali = _extract_java_kotlin_context(text, m.start(), rel)
                confidence = c_conf if rule_id == "SECRET-ASSIGN" else entry.get("confidence", "potential")
                hits.setdefault((rule_id, context_bucket, origin, sdk_pkg), []).append({
                    "rule": entry, "file": rel, "line": line_no,
                    "snippet": C.redact(snippet),
                    "match": C.redact(m.group(0))[:120],
                    "severity": sev,
                    "confidence": confidence,
                    "context_bucket": context_bucket,
                    "in_comment": in_comment,
                    "key": C.redact(key) if key else None,
                    "origin": origin,
                    "sdk_package": sdk_pkg,
                    "cls": ctx_cls,
                    "method": ctx_method,
                    "smali_class": ctx_smali,
                })
    for (rule_id, context_bucket, origin, sdk_pkg), locs in hits.items():
        rule = locs[0]["rule"]
        positive = (rule_id in RC.POSITIVE) or (context_bucket == "public_client_key")
        comment_only = all(l.get("in_comment") for l in locs)
        if positive:
            sev = "info"
        elif comment_only:
            sev = "info"
        else:
            live_sevs = [l.get("severity", rule["severity"]) for l in locs if not l.get("in_comment")]
            sev = C.max_sev(live_sevs) if live_sevs else locs[0].get("severity", rule["severity"])
        # group by file to keep evidence readable
        by_file: dict[str, list[dict]] = {}
        for loc in locs:
            by_file.setdefault(loc["file"], []).append(loc)
        first_file, first_locs = next(iter(by_file.items()))
        cap = _evidence_locations_cap(cfg=c)
        loc_entries = []
        for l in locs[:cap]:
            item = {"file": l["file"], "line": l["line"], "snippet": l["snippet"]}
            if l.get("cls"):
                item["cls"] = l["cls"]
            if l.get("method"):
                item["method"] = l["method"]
            if l.get("smali_class"):
                item["smali_class"] = l["smali_class"]
            loc_entries.append(item)
        extra = {
            "occurrences": len(locs),
            "locations": loc_entries,
            "locations_truncated": len(locs) > cap,
            "positive": positive,
            "origin": origin,
        }
        unique_cls = list(dict.fromkeys(l["cls"] for l in locs if l.get("cls")))
        unique_methods = list(dict.fromkeys(l["method"] for l in locs if l.get("method")))
        unique_smali = list(dict.fromkeys(l["smali_class"] for l in locs if l.get("smali_class")))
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
        if rule_id == "STORE-PLAINTEXT":
            k = locs[0].get("key")
            if k:
                extra["key"] = k
        conf = "potential" if comment_only else (locs[0].get("confidence") or rule.get("confidence", "potential"))
        findings.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=sev,
            masvs=rule["masvs"],
            confidence=conf,
            evidence=(f"{len(locs)} occurrence(s) across {len(by_file)} file(s); "
                      f"impact: {rule.get('note', '')}"),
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
    return findings
