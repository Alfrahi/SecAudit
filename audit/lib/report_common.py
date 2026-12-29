"""Shared constants and low-level helpers for report rendering.

These pure helpers and lookup tables are imported by the baseline, arbitration,
loading, scoring, and rendering modules so every report path agrees on the same
severity weights, confidence vocabulary, and redaction primitives.
"""
from __future__ import annotations

import re

from . import common as C
from . import schema as SC

# Rules that describe a good defensive control, not a defect.  Component and
# permission inventories are *not* controls even though they are informational.
POSITIVE_IDS = {
    "MANIFEST-PINNING", "DYN-DETECTOR", "PLAT-TAPJACKING-PROTECTED",
    "NET-CERT-PINNING", "SECRET-GOOGLE-API", "NATIVE-CERT-PINNING", "STORE-ENCRYPTED-DB",
    "STORE-ENCRYPTED-DATASTORE", "WEB-ASSET-LOADER", "WEB-RENDER-CRASH", "DYN-SSL-PINNING-ACTIVE",
    "MANIFEST-SIGNING-MODERN",
    "PLAT-SCREEN-PROTECTION", "PLAT-KEYBOARD-CACHE-DISABLED", "AUTH-CREDENTIAL-AUTOFILL",
    "CRYPTO-DEVICE-LOCK-CHECK", "NET-GMS-PROVIDER-UPDATED", "CODE-ENFORCED-UPDATE",
    "RES-APP-INTEGRITY-CHECK", "RES-DEVICE-ATTESTATION", "RES-DEBUGGER-DETECTION",
    "RES-EMULATOR-DETECTION",
    "DYN-CRYPTO-DEVICE-LOCK", "DYN-CODE-ENFORCED-UPDATE", "DYN-RES-DEBUGGER-DETECT",
    "DYN-RES-EMULATOR-DETECT",
}

# Cross-engine duplicates.  Shared single source of truth with schema.py.
DEDUPE_ALIASES = SC.CANONICAL_ALIASES

# Marginal penalty and maximum contribution per severity.  The cap/diminishing
# curve prevents a long list of repeated low-value issues (or the same issue
# reported by both static analysis and MobSF) from saturating the score at 0,
# while the weights ensure a single critical/high issue materially lowers it.
SEV_WEIGHT = {"critical": 40.0, "high": 18.0, "medium": 6.0, "low": 2.0, "info": 0.0}
SEV_CAP = {"critical": 80.0, "high": 50.0, "medium": 25.0, "low": 10.0, "info": 0.0}
SCORE_FLOOR = 5
CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}
CONF_WEIGHT = {"confirmed": 1.0, "likely": 0.75, "potential": 0.35}

# Evidence-location cap used when rendering file/line lists.  Bound to the
# common helper so a single config change governs every renderer.
_evidence_locations_cap = C.evidence_locations_cap


def _canonical_rule_id(rule_id: str | None) -> str:
    return SC._canonical_rule_id(rule_id)


def _norm(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip().lower())


def _sources(finding: dict) -> set[str]:
    src = finding.get("sources")
    if isinstance(src, (list, tuple, set)):
        return {str(s) for s in src if s}
    source = str(finding.get("source") or "").strip()
    return {source} if source else set()


def _is_positive(f: dict) -> bool:
    if bool(f.get("positive")):
        return True
    rid = f.get("rule_id")
    # Compare inputs include operator-supplied snapshot files, so a malformed
    # (non-string) rule_id must degrade to "not a positive control" instead of
    # raising TypeError on the set-membership test — the same posture as
    # report_score._is_refuted for malformed arbitration fields.
    if not isinstance(rid, str):
        return False
    if rid in POSITIVE_IDS:
        return True
    if rid.startswith(("IOS-", "DYN-IOS-")):
        from .ios import rules_ios as RI
        return rid in RI.IOS_POSITIVE_IDS
    return False


def _worst_severity(findings: list[dict]) -> str:
    return max((str(f.get("severity", "info")) for f in findings),
               key=lambda s: C.SEV_ORDER.get(s, 0), default="info")


def _occurrence_count(f: dict) -> int:
    """Return a finding's occurrence count, falling back to locations length or 1."""
    extra = f.get("extra")
    extra_occ = extra.get("occurrences") if isinstance(extra, dict) else None
    for raw in (f.get("occurrences"), extra_occ):
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
    locs = f.get("locations") or []
    return max(1, len(locs)) if isinstance(locs, list) else 1


def _clean_cell(val: str | None) -> str:
    if val is None:
        return "n/a"
    s = C.redact(str(val).strip())
    s = s.replace("\r", "").replace("\n", " ").replace("|", "\\|").replace("`", "'")
    return s or "n/a"


# One-line prose (``- **Evidence:** ...``) built from app-controlled text.
# CR/LF are rendered as visible escapes so a newline in a compiled source
# literal, a tool log line, or a runtime event cannot mint a bespoke
# heading/list/table line or escape the finding block; every other C0 control
# (terminal escapes, C1) is dropped outright.  ``_clean_cell`` escapes pipes
# for *table cells*; prose lines are not in a delimiter list, so a pipe here
# is inert, and backticks only open an inline-code span that closes on the
# same line.
_PROSE_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x9b\x9c\x9d\u2028\u2029]")
_PROSE_ESCAPES = {"\n": "\\n", "\r": "\\r"}


def _clean_prose(val: str | None) -> str:
    """Sanitise untrusted prose destined for a one-line report bullet.

    Every CR/LF in the value is escaped, not just a value that *is* a bare
    newline: an embedded one would otherwise let app- or tool-derived text
    (evidence, notes, method names) mint its own heading/list/table line out
    of the middle of a finding block.
    """
    if val is None:
        return ""
    out = _PROSE_CTRL_RE.sub("", C.redact(str(val)))
    return out.replace("\r", "\\r").replace("\n", "\\n")


def _format_weight(val: float) -> str:
    """Format confidence weight, preserving one decimal place for whole numbers (e.g. 1.0)."""
    return f"{val:.1f}" if val.is_integer() else f"{val:g}"


#: Dedicated manual-verification sidecar filename (kept outside baseline.json
#: and outside clean.py's reclaimable lists).
VERIFICATION_SIDECAR_NAME = "verification.json"

#: Schema identifier written inside ``verification.json``.
VERIFICATION_SCHEMA_VERSION = "verification-v1"
