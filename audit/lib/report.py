"""Report rendering: per-app markdown + machine-readable JSON + cross-app summary."""
from __future__ import annotations

import math
import re
from pathlib import Path

from . import common as C

# Rules that describe a good defensive control, not a defect.  Component and
# permission inventories are *not* controls even though they are informational.
POSITIVE_IDS = {
    "MANIFEST-PINNING", "PLAT-ENCRYPTED-SP", "DYN-DETECTOR", "PLAT-TAPJACKING-PROTECTED",
}

# Cross-engine duplicates.  MobSF keys are derived from its own rule names;
# map them onto the equivalent local rule so one issue is counted once.
DEDUPE_ALIASES = {
    "mobsf-android_aes_ecb": "CRYPTO-ECB",
    "mobsf-android_md5": "CRYPTO-LEGACY",
    "mobsf-android_sha1": "CRYPTO-LEGACY",
    "mobsf-android_sha-1": "CRYPTO-LEGACY",
    "mobsf-android_webview_allow_file_from_url": "WEB-FILE-ACCESS",
    "mobsf-android_webview_ignore_ssl": "WEB-SSL-ERROR",
    "mobsf-android_read_write_external": "STORE-EXTERNAL",
    "mobsf-android_hardcoded": "SECRET-ASSIGN",
    "mobsf-android_logging": "LOG-SENSITIVE",
    "mobsf-android_cleartext": "NET-CLEARTEXT",
    "mobsf-android_webview_js_enabled": "WEB-JS-ENABLED",
    "mobsf-android_allow_backup": "MANIFEST-ALLOWBACKUP",
    "mobsf-android_debuggable": "MANIFEST-DEBUGGABLE",
    "dyn-crypto-ecb": "CRYPTO-ECB",
    "dyn-crypto-legacy": "CRYPTO-LEGACY",
    "dyn-net-cleartext": "NET-CLEARTEXT",
    "dyn-store-external": "STORE-EXTERNAL",
    "dyn-log-sensitive": "LOG-SENSITIVE",
    "dyn-ipc-extras": "IPC-EXPLICIT-INTENT",
    "dyn-ssl-trust": "NET-TRUST-ALL",
}

TEMPLATE = """# Security Assessment Report — {pkg}

**Target:** {pkg} ({version})
**APK:** `{apk}`
**SHA-256:** `{sha}`
**Assessed:** {ts}
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

## 1. Summary

| Severity | Count |
|---|---|
{sev_table}

**Risk score: {score}/100** — {rating}

## 2. Positive controls

{positives}

## 3. Findings

{findings}

## 4. Methodology

1. Inventory: certificate + manifest metadata (`audit inventory`).
2. Static: apktool decode + jadx decompile + MASVS-aligned rule scan.
3. Dependency scan: OWASP dependency-check against bundled libraries.
4. Static cross-check: MobSF rule engine (Docker, REST API).
5. Dynamic: Frida hooks on a local emulator — crypto, storage, network, TLS
   trust, WebView, IPC, logging.
6. Proxy: ZAP in **passive** mode only; no active scanning of third parties.

## 5. Limitations

- Client-side assessment: server-side behaviour was not attacked or probed.
- Native libraries (`.so`) and non-Java frameworks (Flutter/React Native)
  yield partial coverage.
- Runtime testing was performed with test accounts owned by the operator.
"""

# Marginal penalty and maximum contribution per severity.  The cap/diminishing
# curve prevents a long list of repeated low-value issues (or the same issue
# reported by both static analysis and MobSF) from saturating the score at 0,
# while the weights ensure a single critical/high issue materially lowers it.
SEV_WEIGHT = {"critical": 40.0, "high": 18.0, "medium": 6.0, "low": 2.0, "info": 0.0}
SEV_CAP = {"critical": 80.0, "high": 50.0, "medium": 25.0, "low": 10.0, "info": 0.0}
SCORE_FLOOR = 5
CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}


def _canonical_rule_id(rule_id: str | None) -> str:
    rid = (rule_id or "").strip()
    return DEDUPE_ALIASES.get(rid.lower(), rid)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _sources(finding: dict) -> set[str]:
    src = finding.get("sources")
    if isinstance(src, (list, tuple, set)):
        return {str(s) for s in src if s}
    source = str(finding.get("source") or "").strip()
    return {source} if source else set()


def _engine_sources(finding: dict) -> set[str]:
    """Sources for dedupe decisions, inferring an engine when it is omitted.

    Findings loaded from the pipeline always carry ``source``; this fallback
    keeps direct/partial callers (and older result files) working.
    """
    sources = _sources(finding)
    if sources:
        return sources
    dynamic = str(finding.get("rule_id") or "").lower().startswith("dyn-")
    return {"dynamic"} if dynamic else {"static"}


def _merge_into(dst: dict, src: dict) -> None:
    """Merge a duplicate finding into dst, keeping the strongest attributes."""
    if C.SEV_ORDER.get(src.get("severity", "info"), 0) > C.SEV_ORDER.get(dst.get("severity", "info"), 0):
        dst["severity"] = src["severity"]
    if CONF_RANK.get(src.get("confidence", ""), 0) > CONF_RANK.get(dst.get("confidence", ""), 0):
        dst["confidence"] = src["confidence"]
    for key in ("cwe", "description", "impact", "remediation", "verify"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    if not dst.get("evidence") and src.get("evidence"):
        dst["evidence"] = src["evidence"]
    for key in ("location", "snippet", "cvss", "cve", "dependency"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    locs = list(dst.get("locations") or [])
    for loc in src.get("locations") or []:
        if loc not in locs:
            locs.append(loc)
    # Cross-engine merges retain both primary locations as well as any
    # structured locations (static findings carry file:line details).
    for primary in (dst.get("location"), src.get("location")):
        if primary:
            known = {str(l.get("file")) for l in locs if isinstance(l, dict)}
            covered = str(primary) in known or any(
                known_file and str(primary).startswith(f"{known_file}:")
                for known_file in known)
            if not covered:
                locs.append({"file": primary})
    if locs:
        dst["locations"] = locs
    sources = sorted(_sources(dst) | _sources(src))
    if sources:
        dst["sources"] = sources
        dst["source"] = "+".join(sources)
    aliases = set(dst.get("also_reported_as") or [])
    if src.get("rule_id") and src.get("rule_id") != dst.get("rule_id"):
        aliases.add(str(src["rule_id"]))
    aliases.update(src.get("also_reported_as") or [])
    if aliases:
        dst["also_reported_as"] = sorted(aliases)


def _merge_duplicates(findings: list[dict]) -> list[dict]:
    """Canonicalise rule IDs and merge cross-engine duplicates.

    Findings from the same engine with different evidence are preserved (for
    example five separate exported components), but a MobSF observation, or a
    static and dynamic observation of the same canonical rule, is folded into
    one finding with both sources.
    """
    merged: list[dict] = []
    exact: dict[tuple, dict] = {}
    by_rule: dict[str, list[dict]] = {}
    for original in findings:
        f = dict(original)
        raw_id = str(f.get("rule_id") or "")
        canonical = _canonical_rule_id(raw_id)
        f["rule_id"] = canonical
        if raw_id and raw_id != canonical:
            f["also_reported_as"] = [raw_id]
        if not _sources(f):
            # Infer before the canonical ID strips the DYN- prefix.
            f["source"] = next(iter(_engine_sources(original)))
        key = (canonical, _norm(f.get("evidence", ""))[:120], _norm(f.get("location", "")))
        if key in exact:
            _merge_into(exact[key], f)
            continue
        rule_hits = by_rule.setdefault(canonical, [])
        if "mobsf" in _sources(f):
            # Prefer folding engine duplicates into the local static/dynamic
            # finding rather than creating a second entry.
            match = next((m for m in rule_hits if "mobsf" not in _sources(m)), None)
            if match is not None:
                _merge_into(match, f)
                exact[key] = match
                continue
        else:
            # Fold a MobSF observation into our own finding, then handle the
            # static <-> dynamic case.  Both engines can independently report
            # the same canonical issue (e.g. CRYPTO-ECB / DYN-CRYPTO-ECB) and
            # must produce one finding with both sources.
            sources = _engine_sources(f)
            match = next((m for m in rule_hits if _sources(m) == {"mobsf"}), None)
            if match is None:
                for candidate in rule_hits:
                    other = _engine_sources(candidate)
                    if other & {"static", "dynamic"} and not (sources & other):
                        match = candidate
                        break
            if match is not None:
                _merge_into(match, f)
                exact[key] = match
                continue
        merged.append(f)
        exact[key] = f
        rule_hits.append(f)
    return merged


def _score(findings: list[dict]) -> tuple[int, str]:
    counts: dict[str, int] = {}
    for f in _merge_duplicates(findings):
        if f.get("positive"):
            continue
        sev = str(f.get("severity", "info")).lower()
        if sev not in SEV_WEIGHT or sev == "info":
            continue
        counts[sev] = counts.get(sev, 0) + 1
    if not counts:
        return 100, "no material findings"

    penalty = 0.0
    for sev, count in counts.items():
        weight = SEV_WEIGHT[sev]
        cap = SEV_CAP[sev]
        # Diminishing returns: the first issue of a class matters most, while
        # the total contribution asymptotically approaches the severity cap.
        penalty += cap * (1.0 - math.exp(-(count * weight) / cap))
    score = max(SCORE_FLOOR, min(100, round(100 - penalty)))
    rating = ("critical" if score < 30 else "poor" if score < 55 else
              "acceptable" if score < 75 else "good")

    # Severity clamps: the numeric curve must never let a critical issue look
    # acceptable (or two criticals look merely poor).
    critical = counts.get("critical", 0)
    high = counts.get("high", 0)
    if critical >= 2 or score < 30:
        score = min(score, 29)
        rating = "critical"
    elif critical == 1:
        score = min(score, 54)
        rating = "poor"
    elif high >= 1:
        score = min(score, 74)
        rating = "acceptable" if score >= 55 else "poor"
    return score, rating


def _table(findings: list[dict]) -> str:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.get("severity", "info")] = counts.get(f.get("severity", "info"), 0) + 1
    lines = []
    for sev in ("critical", "high", "medium", "low", "info"):
        lines.append(f"| {C.SEV_LABEL[sev]} | {counts.get(sev, 0)} |")
    return "\n".join(lines)


def _block(f: dict, idx: int) -> str:
    loc = f.get("location") or ""
    snip = (f.get("snippet") or "").strip()
    if snip:
        snip = f"\n```text\n{snip[:600]}\n```"
    cve = f" (CVSS {f.get('cvss')})" if f.get("cvss") else ""
    files = f.get("files") or []
    extra = ""
    if files:
        extra = "\n**Files:** " + ", ".join(f"`{x}`" for x in files[:8])
    if f.get("locations"):
        more = []
        for item in f["locations"][:8]:
            if not isinstance(item, dict) or not item.get("file"):
                continue
            line = item.get("line")
            more.append(f"`{item['file']}:{line}`" if line else f"`{item['file']}`")
        if more:
            extra += "\n**More:** " + ", ".join(more)

    cwe = f.get("cwe") or f.get("cwes") or ""
    if isinstance(cwe, (list, tuple)):
        cwe = ", ".join(str(c.get("id") if isinstance(c, dict) else c) for c in cwe)
    lines = []
    for label, key in (("CWE", None), ("Description", "description"),
                       ("Impact", "impact"), ("Remediation", "remediation"),
                       ("Verification", "verify")):
        value = cwe if key is None else f.get(key)
        if value:
            lines.append(f"- **{label}:** {value}")
    metadata = ("\n" + "\n".join(lines)) if lines else ""
    return f"""### {idx}. {f['title']}

- **ID:** {f.get('rule_id')}
- **Severity:** {C.SEV_LABEL.get(f.get('severity', 'info'), f.get('severity'))}
- **MASVS:** {f.get('masvs')}
- **Confidence:** {f.get('confidence', 'potential')}
- **Source:** {f.get('source', 'static')}
- **Location:** `{loc}`
- **Evidence:** {f.get('evidence', '')}{cve}{extra}{metadata}{snip}
"""


def load_findings(slug: str) -> list[dict]:
    base = C.work_dir() / slug
    out: list[dict] = []
    for name in ("static.json", "sca.json", "mobsf.json"):
        d = C.read_json(base / name)
        if d and d.get("findings"):
            src = name.split(".")[0]
            for f in d["findings"]:
                f.setdefault("source", src)
                out.append(f)
    dyn = C.read_json(base / "dynamic" / "findings.json")
    if dyn:
        out.extend(dyn.get("findings", []))
    zapd = C.read_json(base / "dynamic" / "zap" / "zap_passive.json")
    if zapd:
        for a in zapd.get("alerts", []):
            risk = str(a.get("risk", "")).lower()
            out.append({
                "rule_id": f"ZAP-{(a.get('alert') or 'passive')[:24]}".upper().replace(" ", "-"),
                "title": f"Passive proxy alert: {a.get('alert')}",
                "severity": ("high" if risk in ("high", "critical") else
                             "medium" if risk == "medium" else "low"),
                "masvs": "MASVS-NETWORK-1",
                "confidence": "likely",
                "evidence": f"{a.get('url', '')} — {a.get('evidence', '')}"[:400],
                "location": a.get("url", ""),
                "snippet": "",
                "source": "zap",
                "cwes": [c.get("id") for c in (a.get("cweid") or [])] if isinstance(a.get("cweid"), list) else [],
            })
    uniq = _merge_duplicates(out)
    return sorted(uniq, key=lambda f: -C.SEV_ORDER.get(f.get("severity", "info"), 0))


def render_app(apk: Path) -> Path:
    slug = C.workdir_for(apk).name
    findings = load_findings(slug)
    inv = C.read_json(C.work_dir() / slug / "inventory.json") or {}
    score, rating = _score(findings)
    pos = [f for f in findings if f.get("positive")
           or f.get("rule_id") in POSITIVE_IDS]
    pos_block = "\n".join(f"- {f['title']} — {f.get('evidence', '')}"
                          for f in pos[:10]) or "- none detected"
    ver = ""
    badging = (inv.get("badging") or {}).get("lines", {})
    pkg_line = (badging.get("package") or [""])[0]
    m = re.search(r"versionName='([^']+)'", pkg_line)
    if m:
        ver = m.group(1)
    elif badging.get("versionName"):
        ver = badging["versionName"][0]
    text = TEMPLATE.format(
        pkg=inv.get("package") or slug, version=ver, apk=str(apk),
        sha=inv.get("sha256", "n/a"), ts=C.now_iso(), sev_table=_table(findings),
        score=score, rating=rating, positives=pos_block,
        findings="\n".join(_block(f, i) for i, f in enumerate(findings, 1)) or "None.",
    )
    out = C.reports_dir() / f"{slug}-report.md"
    out.write_text(text, encoding="utf-8")
    C.write_json(C.reports_dir() / f"{slug}-findings.json", findings)
    C.write_json(C.work_dir() / slug / "findings.all.json", findings)
    return out


def run(apks: list[Path]) -> int:
    if not apks:
        C.warn("no APKs to report on")
        return 1
    made = []
    for apk in apks:
        p = render_app(apk)
        made.append(p)
        C.ok(f"report -> {p}")
    summary = C.reports_dir() / "SUMMARY.md"
    rows = []
    for apk in apks:
        slug = C.workdir_for(apk).name
        inv = C.read_json(C.work_dir() / slug / "inventory.json") or {}
        fs = load_findings(slug)
        score, rating = _score(fs)
        crit = sum(1 for f in fs if f.get("severity") == "critical")
        high = sum(1 for f in fs if f.get("severity") == "high")
        med = sum(1 for f in fs if f.get("severity") == "medium")
        rows.append(f"| {inv.get('package') or slug} | {score}/100 ({rating}) "
                    f"| {crit} | {high} | {med} | {len(fs)} |")
    body = ("\n# Engagement Summary\n\n"
            "| Application | Risk | Critical | High | Medium | Total |\n"
            "|---|---|---|---|---|---|\n" + "\n".join(rows) + "\n\n"
            f"Generated {C.now_iso()}. Client-side assessment only.\n")
    summary.write_text(body, encoding="utf-8")
    C.ok(f"summary -> {summary}")
    return 0
