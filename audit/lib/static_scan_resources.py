"""Resource/asset scanning for embedded secrets and configuration.

Bounded reads (per-file size and total-bytes caps) with binary/NUL-byte
skips recorded as coverage markers, mapping candidates through the secrets
classifier."""
from __future__ import annotations

import codecs
import json
import re
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import secrets

from .static_common import (
    NS,
    _AUTOFILL_CREDENTIAL_RE,
    _AUTOFILL_TRANSIENT_RE,
    _INPUT_SENSITIVE_RE,
    _cov_sink,
    _get_secrets_config,
    _normalize_ident_words,
)


_LAYOUT_INPUT_TAGS = (
    "EditText",
    "AutoCompleteTextView",
    "MultiAutoCompleteTextView",
    "AppCompatEditText",
    "TextInputEditText",
)
_LAYOUT_KEYBOARD_SAFE_RE = re.compile(r'(?:textPassword|numberPassword|textWebPassword|textVisiblePassword|textNoSuggestions)')
_LAYOUT_AUTOFILL_HINT_RE = re.compile(
    r'\b(?:password|newPassword|username|emailAddress|creditCardNumber|creditCardSecurityCode)\b'
)


def _mk_layout_finding(rule_id: str, rel_path: str, line_no: int, snippet: str,
                       evidence: str, *, confidence: str = "") -> RM.Finding:
    rule_info = next((r for r in RC.RULES if r["id"] == rule_id), {})
    meta = RC.RULE_META.get(rule_id, {})
    positive = rule_id in RC.POSITIVE
    sev = "info" if positive else str(rule_info.get("severity") or "low")
    note = str(rule_info.get("note") or "")
    return RM.Finding(
        rule_id=rule_id,
        title=str(rule_info.get("title") or rule_id),
        severity=sev,
        masvs=str(rule_info.get("masvs") or "MASVS-PLATFORM-3"),
        # An id missing from the rule table must never silently mint a
        # locally-authoritative claim, so the last-resort default is the
        # weakest band (every registered rule carries its own confidence).
        confidence=confidence or str(rule_info.get("confidence") or "potential"),
        evidence=evidence,
        location=f"{rel_path}:{line_no}",
        snippet=C.redact(snippet.strip())[:300],
        cwe=str(rule_info.get("cwe") or ""),
        description=note,
        impact=note,
        remediation=str(meta.get("remediation") or ""),
        verify=str(meta.get("verify") or ""),
        source="static",
        origin="app",
        positive=positive,
        extra={"surface": "resource", "positive": positive, "origin": "app"},
    )


_XML_COMMENT_RE = re.compile(r'<!--.*?-->', re.DOTALL)


def _read_xml_text_bounded(xml_path: Path, max_bytes: int = C.DEFAULT_MAX_XML_BYTES) -> str | None:
    """Read an XML file up to ``max_bytes``, returning None if oversized."""
    with xml_path.open("rb") as fh:
        raw = fh.read(max_bytes + 1)
    if len(raw) > max_bytes:
        return None
    return raw.decode("utf-8", errors="replace")


def _scan_layout_xml(ap_root: Path, findings: list[RM.Finding], seen: set[tuple[str, str]],
                     deadline: C.StageDeadline | None = None,
                     coverage: dict | None = None) -> bool:
    """Scan res/layout*/*.xml for tapjacking, keyboard-cache, and autofill attributes.

    Returns True when the pass was cut by the stage deadline (recorded in the
    coverage sink), so the caller's resource-scan summary stays truthful.
    """
    res_dir = ap_root / "res"
    if not res_dir.exists():
        return False
    for xml_path in sorted(res_dir.glob("layout*/*.xml")):
        if deadline is not None and deadline.expired():
            # An interrupted pass is recorded like every other cut: the hardening
            # signals the remaining layouts would carry stay unreported, so the
            # coverage sink must not claim a complete resource scan.
            cov = _cov_sink(coverage)
            if cov is not None:
                cov.setdefault("interrupted", (
                    "stage deadline exceeded while scanning layout XML"))
            return True
        try:
            text = _read_xml_text_bounded(xml_path)
            if text is None:
                continue
            tree = C.safe_xml_fromstring(text)
        except Exception:
            continue
        rel_path = str(xml_path.relative_to(ap_root))
        lines = text.splitlines()
        masked_xml = _XML_COMMENT_RE.sub(lambda m: re.sub(r'[^\n]', ' ', m.group(0)), text)
        char_cursor = 0
        for elem in tree.iter():
            raw_tag = elem.tag.split("}")[-1]
            tag_short = raw_tag.split(".")[-1]
            def _xml_attr(name: str) -> str:
                return str(elem.get(NS + name) or elem.get(name) or "").strip()

            line_no = 1
            view_id = _xml_attr("id")
            m_tag = re.search(rf"<{re.escape(raw_tag)}(?=[\s/>])", masked_xml[char_cursor:])
            if m_tag:
                abs_pos = char_cursor + m_tag.start()
                line_no = text.count("\n", 0, abs_pos) + 1
                char_cursor = abs_pos + len(raw_tag) + 1
            elif view_id:
                m_id = re.search(
                    rf'\bandroid:id\s*=\s*["\']{re.escape(view_id)}["\']',
                    masked_xml[char_cursor:],
                )
                if m_id:
                    abs_pos = char_cursor + m_id.start()
                    line_no = text.count("\n", 0, abs_pos) + 1
                    char_cursor = abs_pos + len(view_id)
            snippet = lines[line_no - 1] if 1 <= line_no <= len(lines) else f"<{tag_short}/>"

            ftwo = _xml_attr("filterTouchesWhenObscured").lower()
            if ftwo == "true" and ("PLAT-TAPJACKING-PROTECTED", f"{rel_path}:{line_no}") not in seen:
                seen.add(("PLAT-TAPJACKING-PROTECTED", f"{rel_path}:{line_no}"))
                findings.append(_mk_layout_finding(
                    "PLAT-TAPJACKING-PROTECTED", rel_path, line_no, snippet,
                    f"android:filterTouchesWhenObscured=\"true\" declared on {tag_short}",
                ))
            elif ftwo == "false" and ("PLAT-TAPJACKING-DISABLED", f"{rel_path}:{line_no}") not in seen:
                seen.add(("PLAT-TAPJACKING-DISABLED", f"{rel_path}:{line_no}"))
                findings.append(_mk_layout_finding(
                    "PLAT-TAPJACKING-DISABLED", rel_path, line_no, snippet,
                    f"android:filterTouchesWhenObscured=\"false\" declared on {tag_short}",
                ))

            if tag_short not in _LAYOUT_INPUT_TAGS:
                continue
            hint = _xml_attr("hint")
            autofill_hints = _xml_attr("autofillHints")
            input_type = _xml_attr("inputType")
            imp_autofill = _xml_attr("importantForAutofill")
            descriptor = _normalize_ident_words(" ".join((view_id, hint, autofill_hints)))

            if _INPUT_SENSITIVE_RE.search(descriptor):
                if _LAYOUT_KEYBOARD_SAFE_RE.search(input_type):
                    if ("PLAT-KEYBOARD-CACHE-DISABLED", f"{rel_path}:{line_no}") not in seen:
                        seen.add(("PLAT-KEYBOARD-CACHE-DISABLED", f"{rel_path}:{line_no}"))
                        findings.append(_mk_layout_finding(
                            "PLAT-KEYBOARD-CACHE-DISABLED", rel_path, line_no, snippet,
                            f"{tag_short} sets inputType=\"{input_type}\" to suppress IME caching",
                        ))
                elif ("PLAT-KEYBOARD-CACHE", f"{rel_path}:{line_no}") not in seen:
                    seen.add(("PLAT-KEYBOARD-CACHE", f"{rel_path}:{line_no}"))
                    findings.append(_mk_layout_finding(
                        "PLAT-KEYBOARD-CACHE", rel_path, line_no, snippet,
                        f"Sensitive {tag_short} ({view_id or hint}) omits Password or textNoSuggestions inputType (inputType=\"{input_type or 'default'}\")",
                    ))

            if _LAYOUT_AUTOFILL_HINT_RE.search(autofill_hints) and ("AUTH-CREDENTIAL-AUTOFILL", f"{rel_path}:{line_no}") not in seen:
                seen.add(("AUTH-CREDENTIAL-AUTOFILL", f"{rel_path}:{line_no}"))
                findings.append(_mk_layout_finding(
                    "AUTH-CREDENTIAL-AUTOFILL", rel_path, line_no, snippet,
                    f"{tag_short} declares android:autofillHints=\"{autofill_hints}\"",
                ))
            if (
                imp_autofill in ("no", "noExcludeDescendants")
                and _AUTOFILL_CREDENTIAL_RE.search(descriptor)
                and not _AUTOFILL_TRANSIENT_RE.search(descriptor)
                and ("AUTH-AUTOFILL-BLOCKED", f"{rel_path}:{line_no}") not in seen
            ):
                seen.add(("AUTH-AUTOFILL-BLOCKED", f"{rel_path}:{line_no}"))
                findings.append(_mk_layout_finding(
                    "AUTH-AUTOFILL-BLOCKED", rel_path, line_no, snippet,
                    f"Credential input {tag_short} ({view_id or hint}) sets android:importantForAutofill=\"{imp_autofill}\"",
                ))
    return False


_BINARY_RESOURCE_EXTS = {
    ".so", ".dex", ".zip", ".jar", ".apk", ".aar",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico",
    ".ttf", ".otf", ".woff", ".woff2",
    ".mp3", ".mp4", ".ogg", ".wav", ".webm", ".avi", ".mov", ".flac",
    ".bin", ".dat", ".class", ".arsc",
}


def _is_binary_resource(path: Path) -> bool:
    if path.suffix.lower() in _BINARY_RESOURCE_EXTS:
        return True
    try:
        with open(path, "rb") as f:
            chunk = f.read(512)
        if not chunk:
            return False
        if chunk.startswith(b"PK\x03\x04") or chunk.startswith(b"\x7fELF") or chunk.startswith(b"dex\n"):
            return True
        if b"\x00" in chunk:
            return True
        # Use incremental UTF-8 decoding so valid multi-byte characters split at
        # the 512-byte read boundary are not misclassified as binary.
        codecs.getincrementaldecoder("utf-8")(errors="strict").decode(
            chunk, final=(len(chunk) < 512)
        )
        return False
    except Exception:
        return True


def _resource_rule_id(candidate: str) -> str:
    if "sk_live_" in candidate or "pk_live_" in candidate:
        return "SECRET-STRIPE-KEY"
    if re.search(r'\bAKIA[0-9A-Z]{16}\b', candidate):
        return "SECRET-AWS-KEY"
    if re.search(r'\bAIza[0-9A-Za-z\-_]{35}\b', candidate):
        return "SECRET-GOOGLE-API"
    if "hooks.slack.com" in candidate:
        return "SECRET-SLACK-WEBHOOK"
    if "BEGIN" in candidate and "PRIVATE KEY" in candidate:
        return "SECRET-PRIVATEKEY"
    if secrets.is_jwt(candidate):
        return "SECRET-JWT-TOKEN"
    return "SECRET-ASSIGN"


def _mk_resource_finding(rule_id: str,
                         val: str,
                         key: str,
                         rel_path: str,
                         line_no: int,
                         snippet: str,
                         kind: str,
                         sev: str,
                         conf: str,
                         reason: str) -> RM.Finding:
    rule_info = next((r for r in RC.RULES if r["id"] == rule_id), {})
    if kind == "public_client_key":
        if rule_id == "SECRET-STRIPE-KEY" or val.startswith("pk_live_"):
            title = "Stripe publishable client key"
        elif rule_id == "SECRET-GOOGLE-API":
            title = "Hardcoded Google API key"
        elif rule_id == "SECRET-ASSIGN":
            title = "Public client configuration"
        else:
            title = rule_info.get("title") or "Public client configuration"
    else:
        title = rule_info.get("title") or "Hardcoded credential-shaped literal"
    meta = RC.RULE_META.get(rule_id, {})
    remediation = meta.get("remediation", "")
    verify = meta.get("verify", "")
    note = rule_info.get("note", "")

    positive = (kind == "public_client_key") or (rule_id in RC.POSITIVE)
    final_sev = "info" if positive else sev

    redacted_snippet = C.redact(snippet.strip())
    if kind == "credential" and val and val in redacted_snippet:
        redacted_snippet = redacted_snippet.replace(val, "[REDACTED]")

    return RM.Finding(
        rule_id=rule_id,
        title=title,
        severity=final_sev,
        masvs="MASVS-STORAGE-2",
        confidence=conf,
        evidence=f"Hardcoded {kind} in resource file ({reason}); surface: resource",
        location=f"{rel_path}:{line_no}",
        snippet=redacted_snippet[:300],
        cwe="CWE-798",
        description=note,
        impact=note,
        remediation=remediation,
        verify=verify,
        source="static",
        origin="app",
        extra={
            "surface": "resource",
            "positive": positive,
            "key": C.redact(key) if key else None,
            "origin": "app",
        },
    )


_RE_KV_QUOTED = re.compile(r'"([^"\\]{3,64})"\s*[,:]?\s*"?\s*[:=]\s*"([^"\\]{8,})"')
_RE_KV_UNQUOTED = re.compile(r'(?i)\b([A-Za-z0-9_.-]{3,64})\s*[:=]\s*([^\s"\'#;]{8,})')
# Unquoted key with a quoted value (`api_key = "a1b2..."`): the two patterns
# above are mutually exclusive here — _RE_KV_QUOTED requires a quoted key and
# _RE_KV_UNQUOTED's value class excludes quotes — so this form was silent.
# The value class consumes backslash escapes (a JS/properties literal may
# carry the credential as "ab\"cd…"), mirroring the URL redaction fix.
_RE_KV_UNQUOTED_KEY_QUOTED = re.compile(r'(?i)\b([A-Za-z0-9_.-]{3,64})\s*[:=]\s*"((?:\\.|[^"\\]){8,})"')
_KV_PATTERNS = (_RE_KV_QUOTED, _RE_KV_UNQUOTED, _RE_KV_UNQUOTED_KEY_QUOTED)
_RE_FORMAT_SCAN = re.compile(
    r'\b(?:sk_live_[0-9a-zA-Z]{16,}|pk_live_[0-9a-zA-Z]{16,}|AKIA[0-9A-Z]{16}|'
    r'AIza[0-9A-Za-z\-_]{35}|gh[pousr]_[0-9A-Za-z]{36}|github_pat_[0-9A-Za-z_]{22,}|'
    r'xox[baprs]-[0-9A-Za-z\-]{10,})\b|'
    r'https://hooks\.slack\.com/services/T[0-9A-Z_]+/B[0-9A-Z_]+/[0-9A-Za-z]+|'
    r'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----|BEGIN [A-Z0-9 ]*PRIVATE KEY'
)


def _scan_json_obj(obj, rel_path: str, lines: list[str],
                   findings: list[RM.Finding], seen: set[tuple[str, str]],
                   min_ent: float, min_len: int):
    pairs: list[tuple[str, str]] = []

    def _walk(o, prefix=""):
        if isinstance(o, dict):
            for k, v in o.items():
                p = f"{prefix}.{k}" if prefix else str(k)
                if isinstance(v, str):
                    pairs.append((str(k), v))
                elif isinstance(v, (dict, list)):
                    _walk(v, p)
        elif isinstance(o, list):
            for item in o:
                if isinstance(item, str):
                    pairs.append(("", item))
                elif isinstance(item, (dict, list)):
                    _walk(item, prefix)

    _walk(obj)
    for key, val in pairs:
        kind, sev, conf, reason = secrets.classify(
            val, key_hint=key, min_entropy=min_ent, min_length=min_len
        )
        if kind == "non_secret":
            continue
        rule_id = _resource_rule_id(val)
        line_no = 1
        snippet = f'"{key}": "{val}"' if key else f'"{val}"'
        for idx, line in enumerate(lines, 1):
            if (key and f'"{key}"' in line) or (val in line):
                line_no = idx
                snippet = line
                break
        loc_key = (rule_id, f"{rel_path}:{line_no}", val)
        if loc_key not in seen:
            seen.add(loc_key)
            findings.append(_mk_resource_finding(
                rule_id, val, key, rel_path, line_no, snippet, kind, sev, conf, reason
            ))


def _scan_text_lines(lines: list[str], fpath: Path, rel_path: str,
                     findings: list[RM.Finding], seen: set[tuple[str, str]],
                     min_ent: float, min_len: int):
    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        # Direct format checks
        for fm in _RE_FORMAT_SCAN.finditer(line):
            val = fm.group(0)
            kind, sev, conf, reason = secrets.classify(
                val, min_entropy=min_ent, min_length=min_len
            )
            if kind != "non_secret":
                rule_id = _resource_rule_id(val)
                # The value is part of the dedupe key so distinct secrets
                # sharing one line (a minified JSON blob, a joined properties
                # line) each survive; overlapping patterns emitting the same
                # value still collapse.
                loc_key = (rule_id, f"{rel_path}:{idx}", val)
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, "", rel_path, idx, line, kind, sev, conf, reason
                    ))
        # Key-value checks
        for kv_re in _KV_PATTERNS:
            for m in kv_re.finditer(line):
                key, val = m.group(1), m.group(2)
                # Unescape escaped characters so entropy classifies the real
                # value; a no-op for the two patterns whose value classes
                # exclude backslashes outright.
                val = re.sub(r"\\(.)", r"\1", val)
                kind, sev, conf, reason = secrets.classify(
                    val, key_hint=key, min_entropy=min_ent, min_length=min_len
                )
                if kind != "non_secret":
                    rule_id = _resource_rule_id(val)
                    loc_key = (rule_id, f"{rel_path}:{idx}", val)
                    if loc_key not in seen:
                        seen.add(loc_key)
                        findings.append(_mk_resource_finding(
                            rule_id, val, key, rel_path, idx, line, kind, sev, conf, reason
                        ))


def scan_resources(ap_root: Path, cfg: C.Config | dict | None = None,
                   *, coverage: dict | None = None,
                   deadline: C.StageDeadline | None = None) -> list[RM.Finding]:
    """Scan assets, raw resources, and XML values for hardcoded credentials.

    Skips binary files, archives, and files exceeding size thresholds.
    Emits findings with source: 'static' and extra['surface'] = 'resource'.
    Resources and assets are merged into a flat namespace during packaging and
    lack package ownership boundaries, so resource findings default to origin 'app'.
    Identical secrets declared across multiple resource variants or locales are
    deduplicated by key and value.
    """
    if not ap_root or not ap_root.exists():
        return []

    c = C.as_config(cfg)
    min_ent, min_len, max_file_bytes, max_total_bytes = _get_secrets_config(cfg=c)

    findings: list[RM.Finding] = []
    seen: set[tuple[str, str]] = set()
    seen_secrets: set[tuple[str, str, str]] = set()  # (rule_id, key, val)
    total_bytes = 0
    binary_skipped = 0
    file_size_skipped = 0
    deadline_interrupted = False

    def _deadline_spent(what: str) -> bool:
        """Record and report a spent stage deadline; the caller stops its loop."""
        nonlocal deadline_interrupted
        if deadline is None or not deadline.expired():
            return False
        if not deadline_interrupted:
            deadline_interrupted = True
            cov = _cov_sink(coverage)
            if cov is not None:
                cov.setdefault("interrupted", f"stage deadline exceeded while {what}")
        return True

    # 1. Scan res/values*/*.xml (e.g. strings.xml across base, variants, and locales)
    res_dir = ap_root / "res"
    if res_dir.exists():
        xml_files = sorted(res_dir.glob("values*/*.xml"))
        for xml_path in xml_files:
            if _deadline_spent("scanning resource values XML"):
                break
            try:
                text = _read_xml_text_bounded(xml_path)
                if text is None:
                    continue
            except Exception:
                continue
            rel_path = str(xml_path.relative_to(ap_root))
            lines = text.splitlines()
            try:
                tree = C.safe_xml_fromstring(text)
            except Exception:
                continue
            for elem in tree.iter():
                key = elem.get("name") or ""
                val = (elem.text or "").strip()
                if not val:
                    continue
                kind, sev, conf, reason = secrets.classify(
                    val, key_hint=key, min_entropy=min_ent, min_length=min_len
                )
                if kind == "non_secret":
                    continue
                rule_id = _resource_rule_id(val)
                secret_key = (rule_id, key, val)
                if secret_key in seen_secrets:
                    continue
                seen_secrets.add(secret_key)
                line_no = 1
                snippet = f'<{elem.tag} name="{key}">{val}</{elem.tag}>'
                for idx, line in enumerate(lines, 1):
                    if (key and f'name="{key}"' in line) or (val in line):
                        line_no = idx
                        snippet = line
                        break
                # The value joins the location key so two distinct secrets on
                # one XML line are both reported; identical (rule, key, value)
                # declarations stay deduplicated by seen_secrets above.
                loc_key = (rule_id, f"{rel_path}:{line_no}", val)
                if loc_key not in seen:
                    seen.add(loc_key)
                    findings.append(_mk_resource_finding(
                        rule_id, val, key, rel_path, line_no, snippet, kind, sev, conf, reason
                    ))

    # 1b. Scan res/layout*/*.xml for UI input/tapjacking/autofill configuration
    if _scan_layout_xml(ap_root, findings, seen, deadline=deadline, coverage=coverage):
        deadline_interrupted = True

    # 2. Scan assets/** and res/raw/**
    scan_dirs = [ap_root / "assets", ap_root / "res" / "raw"]
    cap_reached = False
    for s_dir in scan_dirs:
        if not s_dir.exists() or cap_reached:
            continue
        for fpath in sorted(p for p in s_dir.rglob("*") if p.is_file()):
            if _deadline_spent("scanning assets and raw resources"):
                break
            rel_path = str(fpath.relative_to(ap_root))
            if _is_binary_resource(fpath):
                C.log(f"skipping binary resource: {rel_path}")
                binary_skipped += 1
                continue
            try:
                f_size = fpath.stat().st_size
            except OSError:
                continue
            if f_size > max_file_bytes:
                C.log(f"skipping resource {rel_path}: size {f_size} exceeds {max_file_bytes} bytes cap")
                file_size_skipped += 1
                continue
            if total_bytes + f_size > max_total_bytes:
                C.log(f"resource scan cap reached ({max_total_bytes} bytes); stopping resource scan")
                cap_reached = True
                break
            total_bytes += f_size
            try:
                content = fpath.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            lines = content.splitlines()

            if fpath.suffix.lower() == ".json" or content.lstrip().startswith(("{", "[")):
                try:
                    data = json.loads(content)
                    _scan_json_obj(data, rel_path, lines, findings, seen,
                                   min_ent, min_len)
                    continue
                except Exception:
                    pass

            _scan_text_lines(lines, fpath, rel_path, findings, seen, min_ent, min_len)

    cov = _cov_sink(coverage)
    if cov is not None:
        cov["resource_scan"] = {
            "binary_skipped": binary_skipped,
            "file_size_skipped": file_size_skipped,
            "total_cap_reached": cap_reached,
            "file_bytes_limit": max_file_bytes,
            "total_bytes_limit": max_total_bytes,
            "interrupted_deadline": deadline_interrupted,
        }
        if deadline_interrupted:
            cov.setdefault("notes", []).append(
                "resource scan stopped early: stage deadline exceeded"
            )
        if binary_skipped:
            cov.setdefault("notes", []).append(
                f"resource scan skipped {binary_skipped} binary or NUL-byte file(s)"
            )
        if file_size_skipped:
            cov.setdefault("notes", []).append(
                f"resource scan skipped {file_size_skipped} oversized file(s) (> {max_file_bytes} bytes cap)"
            )
        if cap_reached:
            cov.setdefault("notes", []).append(
                f"resource scan truncated at {max_total_bytes} bytes total cap"
            )

    return findings
