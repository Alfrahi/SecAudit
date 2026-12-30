"""Cross-engine finding correlation, join-key matching, and conflict detection.

Links static and dynamic (and auxiliary) findings on normalized
``(rule, file/class/smali_class, method)`` keys while preserving per-engine
provenance records and never promoting confidence from merging alone.

Correlation is deterministic and idempotent: cross-engine copies are
attributed in a single deferred post-pass that sees the complete rule
population (anchor tiers first, then a content-derived tiebreak), so the
outcome never depends on the order findings were processed in, and
re-correlating an already-correlated list is a no-op because merged findings
carry local provenance and are never re-treated as foldable copies.
"""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import common as C
from . import sbom as SB
from . import schema as SC

CANONICAL_ALIASES = SC.CANONICAL_ALIASES
CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1, "info": 0}

_CONFLICT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "family": "pinning",
        "negative": frozenset({"MANIFEST-NO-PINNING", "DYN-SSL-UNPIN", "NET-TRUST-ALL"}),
        "positive": frozenset({
            "MANIFEST-PINNING",
            "NET-CERT-PINNING",
            "DYN-SSL-PINNING-ACTIVE",
            "MITM-TLS-HANDSHAKE-ERROR",
        }),
        "scope": "cross_engine",
        "reason": "TLS pinning absence/bypass observation conflicts with active pinning or TLS handshake rejection evidence",
    },
    {
        "family": "screen_capture",
        "negative": frozenset({"MANIFEST-FLAG-SECURE"}),
        "positive": frozenset({"DYN-PLAT-SCREEN-CAPTURE"}),
        "scope": "screen_capture",
        "reason": "Static FLAG_SECURE absence conflicts with runtime FLAG_SECURE enablement",
    },
    {
        "family": "biometric",
        "negative": frozenset({"AUTH-BIOMETRIC-NO-CRYPTO", "DYN-AUTH-BIOMETRIC"}),
        "positive": frozenset({"DYN-AUTH-BIOMETRIC-BOUND"}),
        "scope": "same_entity_or_cross_engine",
        "reason": "Unbound biometric authentication finding conflicts with CryptoObject-bound observation",
    },
    {
        "family": "database_encryption",
        "negative": frozenset({"STORE-PLAINTEXT-DB", "STORE-UNENCRYPTED-ROOM", "STORE-UNENCRYPTED-REALM"}),
        "positive": frozenset({"STORE-ENCRYPTED-DB"}),
        "scope": "same_entity",
        "reason": "Unencrypted database finding conflicts with encrypted database control on same entity",
    },
    {
        "family": "storage_encryption",
        "negative": frozenset({"STORE-PLAINTEXT"}),
        "positive": frozenset({"STORE-ENCRYPTED-DATASTORE", "PLAT-ENCRYPTED-SP"}),
        "scope": "same_entity",
        "reason": "Plaintext storage finding conflicts with encrypted DataStore or deprecated EncryptedSharedPreferences control on same entity",
    },
)


def canonical_rule_id(rule_id: str | None) -> str:
    """Resolve engine-local rule aliases onto SecAudit's canonical rule namespace."""
    return SC._canonical_rule_id(rule_id)


def _norm(text: Any) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def sources_of(finding: dict) -> set[str]:
    """Return explicit engine source identifiers recorded on ``finding``."""
    src = finding.get("sources")
    if isinstance(src, (list, tuple, set)):
        return {str(s) for s in src if s}
    source = str(finding.get("source") or "").strip()
    if "+" in source:
        return {part.strip() for part in source.split("+") if part.strip()}
    return {source} if source else set()


def engine_sources(finding: dict) -> set[str]:
    """Return sources for correlation, falling back to engine or rule-id inference if omitted."""
    sources = sources_of(finding)
    if sources:
        return sources
    eng = str(finding.get("engine") or "").strip().lower()
    if eng:
        return {eng}
    rid = str(finding.get("rule_id") or "").lower()
    if rid.startswith("dyn-"):
        return {"dynamic"}
    if rid.startswith("mitm-"):
        return {"mitmproxy"}
    return {"static"}


def _is_dynamic_only(finding: dict) -> bool:
    srcs = engine_sources(finding)
    return "dynamic" in srcs and not (srcs & {"static", "mobsf", "sca", "zap"})


def _is_static_side(finding: dict) -> bool:
    srcs = engine_sources(finding)
    return bool(srcs & {"static", "mobsf"})


def _clean_file_stem(path_str: str) -> str:
    s = C.redact(str(path_str or "")).strip()
    if not s or s in ("runtime", "unknown", "APK signature", "apktool/"):
        return ""
    s = re.sub(r":\d+(?::\d+)?$", "", s)
    s = re.sub(r"^(?:jadx/)?sources/", "", s.lstrip("/"))
    s = re.sub(r"^smali(?:_classes\d+)?/", "", s)
    return s


def _build_anchor(
    *,
    raw_cls: str = "",
    raw_smali: str = "",
    raw_file: str = "",
    raw_method: str = "",
    is_dynamic: bool = False,
) -> dict[str, Any] | None:
    cls_norm = SC.normalize_class_name(raw_cls)
    if not cls_norm and raw_smali:
        cls_norm = SC.normalize_class_name(raw_smali)
    if not cls_norm and raw_file:
        cls_norm = SC.normalize_class_name(raw_file)
    if cls_norm and SC.is_framework_class(cls_norm):
        cls_norm = ""

    smali_norm = ""
    if raw_smali and raw_smali.startswith("L") and raw_smali.endswith(";"):
        if not SC.is_framework_class(SC.normalize_class_name(raw_smali)):
            smali_norm = raw_smali
    elif cls_norm:
        smali_norm = SC.to_smali_class(cls_norm)

    file_clean = _clean_file_stem(raw_file)
    method_clean = C.redact(str(raw_method or "")).strip()
    if is_dynamic and method_clean.upper() in SC.HTTP_VERBS and not cls_norm:
        method_clean = ""

    outer = SC.outer_class_name(cls_norm) if cls_norm else ""
    from_smali = bool(
        (raw_file and raw_file.lower().endswith(".smali"))
        or (raw_smali and raw_smali.startswith("L") and raw_smali.endswith(";") and not raw_file.endswith((".java", ".kt")))
    )
    if not any((cls_norm, smali_norm, file_clean, method_clean)):
        return None
    return {
        "class_name": cls_norm,
        "outer_class": outer,
        "smali_class": smali_norm,
        "file": file_clean,
        "method": method_clean,
        "from_smali": from_smali,
    }


def extract_anchors(finding: dict) -> list[dict[str, Any]]:
    """Extract normalized ``(class, outer_class, smali_class, file, method)`` anchors."""
    anchors: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    is_dyn = _is_dynamic_only(finding)

    def _add(cand: dict[str, Any] | None) -> None:
        if not cand:
            return
        k = (cand["class_name"], cand["smali_class"], cand["file"], cand["method"])
        if k not in seen:
            seen.add(k)
            anchors.append(cand)

    rjk = finding.get("runtime_join_key")
    if isinstance(rjk, dict):
        _add(_build_anchor(
            raw_cls=str(rjk.get("class_name") or ""),
            raw_smali=str(rjk.get("smali_class") or ""),
            raw_file=str(finding.get("location") or ""),
            raw_method=str(rjk.get("method") or ""),
            is_dynamic=is_dyn,
        ))

    extra = finding.get("extra")
    if not isinstance(extra, dict):
        extra = {}
    raw_locs = finding.get("locations") or extra.get("locations") or []
    if isinstance(raw_locs, list):
        for item in raw_locs:
            if not isinstance(item, dict):
                continue
            _add(_build_anchor(
                raw_cls=str(item.get("cls") or ""),
                raw_smali=str(item.get("smali_class") or ""),
                raw_file=str(item.get("file") or ""),
                raw_method=str(item.get("method") or ""),
                is_dynamic=is_dyn,
            ))

    caller_cls = str(finding.get("caller_cls") or "").strip()
    caller_method = str(finding.get("caller_method") or "").strip()
    top_cls = str(finding.get("cls") or extra.get("cls") or "").strip()
    top_smali = str(finding.get("smali_class") or extra.get("smali_class") or "").strip()
    top_method = str(finding.get("method") or extra.get("method") or "").strip()
    loc_str = str(finding.get("location") or "").strip()

    if caller_cls:
        _add(_build_anchor(
            raw_cls=caller_cls,
            raw_smali=top_smali,
            raw_file=loc_str,
            raw_method=caller_method,
            is_dynamic=is_dyn,
        ))
    if top_cls or top_smali or (loc_str and loc_str != "runtime"):
        _add(_build_anchor(
            raw_cls=top_cls,
            raw_smali=top_smali,
            raw_file=loc_str,
            raw_method=top_method if not (is_dyn and caller_cls and top_cls != caller_cls) else "",
            is_dynamic=is_dyn,
        ))

    ent = finding.get("entity")
    if isinstance(ent, dict) and ent.get("id"):
        eid = str(ent.get("id") or "")
        etype = str(ent.get("type") or "")
        if etype in ("class", "method") or "#" in eid:
            cls_part, _, m_part = eid.partition("#")
            _add(_build_anchor(raw_cls=cls_part, raw_method=m_part, is_dynamic=is_dyn))
        elif etype == "file":
            _add(_build_anchor(raw_file=eid, is_dynamic=is_dyn))

    return anchors


def has_entity_context(anchors: list[dict[str, Any]]) -> bool:
    """True when at least one anchor names an application class, file, or method."""
    for a in anchors:
        if a["class_name"] or a["smali_class"] or a["file"]:
            return True
    return False


def _classes_compatible(a1: dict[str, Any], a2: dict[str, Any]) -> bool:
    c1, o1, s1, f1 = a1["class_name"], a1["outer_class"], a1["smali_class"], a1["file"]
    c2, o2, s2, f2 = a2["class_name"], a2["outer_class"], a2["smali_class"], a2["file"]
    if c1 and c2:
        if c1 == c2 or o1 == o2:
            return True
    if s1 and s2:
        if s1 == s2 or (o1 and o2 and o1 == o2):
            return True
    if f1 and f2 and _norm(f1) == _norm(f2):
        return True
    if f1 and f2 and Path(f1).name and Path(f1).name == Path(f2).name and Path(f1).suffix in (".java", ".kt", ".smali"):
        return True
    return False


def _is_flexible_method(name: str) -> bool:
    return (
        not name
        or name in ("<init>", "<clinit>")
        or name.startswith(("lambda$", "access$"))
    )


def match_pair(anchor_list_a: list[dict[str, Any]], anchor_list_b: list[dict[str, Any]]) -> tuple[str, dict[str, Any] | None]:
    """Compare two finding anchor lists and return ``(match_tier, best_anchor)``.

    Tiers (from strongest to weakest):
    - ``exact_method``: matching class/file AND matching non-empty method name
    - ``smali_fallback`` / ``class_fallback``: matching class/outer/smali class
    - ``mismatch``: both identify non-empty concrete entities that disagree
    - ``no_context``: insufficient context on at least one side
    """
    best_class_match: tuple[str, dict[str, Any]] | None = None
    saw_disagreement = False

    for aa in anchor_list_a:
        for ab in anchor_list_b:
            if not _classes_compatible(aa, ab):
                continue
            ma, mb = aa["method"], ab["method"]
            if ma and mb and ma == mb:
                return "exact_method", ab
            # Distinct concrete non-synthetic methods in the same class are distinct call sites,
            # unless both are single occurrences where one came from wrapper vs anonymous inner.
            if ma and mb and ma != mb and not (_is_flexible_method(ma) or _is_flexible_method(mb)):
                saw_disagreement = True
                continue
            tier = "smali_fallback" if (aa["from_smali"] or ab["from_smali"]) else "class_fallback"
            if best_class_match is None or tier == "smali_fallback":
                best_class_match = (tier, aa if aa["class_name"] else ab)

    if best_class_match is not None:
        return best_class_match
    if saw_disagreement or (has_entity_context(anchor_list_a) and has_entity_context(anchor_list_b)):
        return "mismatch", None
    return "no_context", None


def _occurrence_count(f: dict) -> int:
    extra = f.get("extra")
    extra_occ = extra.get("occurrences") if isinstance(extra, dict) else None
    for raw in (f.get("occurrences"), extra_occ):
        if isinstance(raw, int) and not isinstance(raw, bool) and raw > 0:
            return raw
    locs = f.get("locations") or []
    return max(1, len(locs)) if isinstance(locs, list) else 1


def _evidence_locations_cap(cfg: C.Config | dict | None = None) -> int:
    return C.evidence_locations_cap(cfg=cfg)


def _is_finding_id_suppressed(finding: dict) -> bool:
    """Return True when *finding* carries an active ``scope_type="finding_id"`` suppression."""
    if not finding.get("suppressed"):
        return False
    sup = finding.get("suppression")
    return isinstance(sup, dict) and sup.get("scope_type") == "finding_id"


def _same_finding_id(a: dict, b: dict) -> bool:
    """Return True only when both findings carry matching non-empty ``finding_id`` values."""
    fa = str(a.get("finding_id") or "").strip()
    fb = str(b.get("finding_id") or "").strip()
    return bool(fa and fb and fa == fb)


def _merge_code_flows(dst: dict[str, Any], src: dict[str, Any]) -> None:
    """Union redacted ``code_flows`` steps from ``dst`` and ``src`` into ``dst``."""
    dst_extra_raw = dst.get("extra")
    src_extra_raw = src.get("extra")
    dst_extra: dict[str, Any] = dst_extra_raw if isinstance(dst_extra_raw, dict) else {}
    src_extra: dict[str, Any] = src_extra_raw if isinstance(src_extra_raw, dict) else {}
    raw_lists = [
        dst.get("code_flows"),
        dst_extra.get("code_flows"),
        src.get("code_flows"),
        src_extra.get("code_flows"),
    ]
    combined: list[dict[str, Any]] = []
    seen: set[str] = set()
    for candidate in raw_lists:
        if not isinstance(candidate, list):
            continue
        for step in candidate:
            if not isinstance(step, dict):
                continue
            cleaned = C.redact_data(copy.deepcopy(step))
            try:
                sig = json.dumps(cleaned, sort_keys=True, default=str)
            except TypeError:
                sig = str(cleaned)
            if sig in seen:
                continue
            seen.add(sig)
            combined.append(cleaned)
            if len(combined) >= 50:
                break
        if len(combined) >= 50:
            break
    if combined:
        dst["code_flows"] = combined
        if isinstance(dst.get("extra"), dict) and "code_flows" in dst["extra"]:
            dst["extra"]["code_flows"] = copy.deepcopy(combined)


def _preserve_richer_evidence(
    dst: dict[str, Any],
    src: dict[str, Any],
    *,
    src_engine: str,
    mobsf_cross_file: bool = False,
) -> None:
    """Preserve non-primary code_flows, evidence/snippet summaries, and extra fields across merges."""
    _merge_code_flows(dst, src)

    if not mobsf_cross_file:
        dst_ev = str(dst.get("evidence") or "")
        src_ev = str(src.get("evidence") or "")
        dst_snip = str(dst.get("snippet") or "")
        src_snip = str(src.get("snippet") or "")
        diff_ev = bool(dst_ev and src_ev and _norm(src_ev) != _norm(dst_ev))
        diff_snip = bool(dst_snip and src_snip and _norm(src_snip) != _norm(dst_snip))
        if diff_ev or diff_snip:
            merged_ev: list[dict[str, Any]] = [
                copy.deepcopy(e) for e in (dst.get("merged_evidence") or []) if isinstance(e, dict)
            ]
            entry: dict[str, Any] = {
                "engine": src_engine,
                "rule_id": str((src.get("also_reported_as") or [src.get("rule_id")])[0] or ""),
            }
            if src.get("location"):
                entry["location"] = C.redact(str(src["location"]))
            if src_ev:
                entry["evidence"] = C.redact(src_ev)
            if src_snip and _norm(src_snip) != _norm(dst_snip):
                entry["snippet"] = C.redact(src_snip)
            seen_ev = {
                (
                    str(e.get("engine") or ""),
                    str(e.get("rule_id") or ""),
                    _norm(e.get("evidence", "")),
                    _norm(e.get("snippet", "")),
                )
                for e in merged_ev
            }
            sig = (
                entry["engine"],
                entry["rule_id"],
                _norm(entry.get("evidence", "")),
                _norm(entry.get("snippet", "")),
            )
            if sig not in seen_ev and len(merged_ev) < 8:
                merged_ev.append(entry)
            if merged_ev:
                dst["merged_evidence"] = merged_ev

    src_extra = src.get("extra")
    if isinstance(src_extra, dict) and src_extra:
        skip_keys = {"locations", "occurrences", "locations_truncated", "code_flows"}
        dst_extra_raw = dst.get("extra")
        dst_extra: dict[str, Any] = dict(dst_extra_raw) if isinstance(dst_extra_raw, dict) else {}
        safe_eng = re.sub(r"[^a-z0-9_]+", "_", src_engine.lower()).strip("_") or "other"
        changed = False
        for k, v in src_extra.items():
            if k in skip_keys or v in (None, "", [], {}):
                continue
            rv = copy.deepcopy(C.redact_data(v))
            if k not in dst_extra or dst_extra[k] in (None, "", [], {}):
                dst_extra[k] = rv
                changed = True
            elif dst_extra[k] != rv:
                alt_key = f"{k}__{safe_eng}"
                if alt_key not in dst_extra:
                    dst_extra[alt_key] = rv
                    changed = True
        if changed and dst_extra:
            dst["extra"] = dst_extra

    src_rjk = src.get("runtime_join_key")
    if isinstance(src_rjk, dict) and src_rjk:
        dst_rjk = dst.get("runtime_join_key")
        if not isinstance(dst_rjk, dict) or not dst_rjk:
            dst["runtime_join_key"] = copy.deepcopy(C.redact_data(src_rjk))
        else:
            for rk, rv in src_rjk.items():
                if rv and not dst_rjk.get(rk):
                    dst_rjk[rk] = C.redact_data(rv)


def merge_into(
    dst: dict,
    src: dict,
    cfg: C.Config | dict | None = None,
    *,
    promote_confidence: bool = False,
) -> None:
    """Merge ``src`` finding attributes and provenance into ``dst``.

    Per-engine provenance records are preserved across merges. When
    ``promote_confidence`` is False (default under correlation), ``dst``'s
    confidence is never elevated from merging alone; arbitration handles
    confirmed confidence upgrades from corroborated runtime observations.
    """
    dst_extra = dst.get("extra")
    src_extra = src.get("extra")
    had_occ = (
        "occurrences" in dst
        or "occurrences" in src
        or (isinstance(dst_extra, dict) and "occurrences" in dst_extra)
        or (isinstance(src_extra, dict) and "occurrences" in src_extra)
    )
    dst_occ = _occurrence_count(dst)
    src_occ = _occurrence_count(src)

    dst_srcs = sources_of(dst)
    src_srcs = sources_of(src)
    # Cross-engine locationless MobSF must not launder severity over local evidence when locations differ.
    mobsf_cross_file = (
        "mobsf" in src_srcs
        and "mobsf" not in dst_srcs
        and bool(dst.get("location"))
        and bool(src.get("location"))
        and _norm(dst.get("location")) != _norm(src.get("location"))
    )
    if not mobsf_cross_file:
        if C.SEV_ORDER.get(src.get("severity", "info"), 0) > C.SEV_ORDER.get(dst.get("severity", "info"), 0):
            dst["severity"] = src["severity"]
    if promote_confidence:
        if CONF_RANK.get(src.get("confidence", ""), 0) > CONF_RANK.get(dst.get("confidence", ""), 0):
            dst["confidence"] = src["confidence"]

    for key in ("cwe", "description", "impact", "remediation", "verify", "version", "osv_id"):
        if not dst.get(key) and src.get(key):
            dst[key] = src[key]
    if src.get("note"):
        if dst.get("note"):
            if src["note"] not in dst["note"]:
                dst["note"] = f"{dst['note']}; {src['note']}"
        else:
            dst["note"] = src["note"]
    if not mobsf_cross_file:
        dst_cvss, dst_cvss_vec = SC.resolve_cvss_pair(
            dst.get("cvss"), dst.get("cvss_vector"),
        )
        if dst_cvss is not None:
            dst["cvss"] = dst_cvss
        if dst_cvss_vec is None:
            dst.pop("cvss_vector", None)
        else:
            dst["cvss_vector"] = dst_cvss_vec
        src_cvss, src_cvss_vec = SC.resolve_cvss_pair(
            src.get("cvss"), src.get("cvss_vector"),
        )
        if src_cvss is not None:
            if dst_cvss is None or src_cvss > dst_cvss:
                dst["cvss"] = src_cvss
                if src_cvss_vec is not None:
                    dst["cvss_vector"] = src_cvss_vec
                else:
                    dst.pop("cvss_vector", None)
            elif (
                src_cvss == dst_cvss
                and src_cvss_vec is not None
                and dst_cvss_vec is None
            ):
                dst["cvss_vector"] = src_cvss_vec

    aliases_set = set(dst.get("aliases") or [])
    aliases_set.update(src.get("aliases") or [])
    if aliases_set:
        dst["aliases"] = sorted(aliases_set)

    cwes_list = list(dst.get("cwes") or [])
    for c in (src.get("cwes") or []):
        if c not in cwes_list:
            cwes_list.append(c)
    if cwes_list:
        dst["cwes"] = cwes_list

    refs_list = list(dst.get("references") or [])
    for r in (src.get("references") or []):
        if r not in refs_list:
            refs_list.append(r)
    if refs_list:
        dst["references"] = refs_list[:10]

    src_primary_engine = sorted(engine_sources(src))[0] if engine_sources(src) else "external"
    _preserve_richer_evidence(
        dst,
        src,
        src_engine=src_primary_engine,
        mobsf_cross_file=mobsf_cross_file,
    )

    if not mobsf_cross_file:
        if not dst.get("evidence") and src.get("evidence"):
            dst["evidence"] = src["evidence"]
        for key in ("location", "snippet", "cve", "dependency"):
            if not dst.get(key) and src.get(key):
                dst[key] = src[key]

    locs = list(dst.get("locations") or [])
    if not mobsf_cross_file:
        for loc in src.get("locations") or []:
            if loc not in locs:
                locs.append(loc)
    location_sources = (dst.get("location"),) if mobsf_cross_file else (dst.get("location"), src.get("location"))
    for primary in location_sources:
        if primary:
            known = {str(ln.get("file")) for ln in locs if isinstance(ln, dict)}
            covered = str(primary) in known or any(
                known_file and str(primary).startswith(f"{known_file}:")
                for known_file in known
            )
            if not covered:
                locs.append({"file": primary})
    cap = _evidence_locations_cap(cfg=cfg)
    if len(locs) > cap:
        dst["locations"] = locs[:cap]
        dst["locations_truncated"] = True
        dst.setdefault("extra", {})["locations_truncated"] = True
    elif locs:
        dst["locations"] = locs
        is_trunc = bool(
            dst.get("locations_truncated")
            or (isinstance(dst.get("extra"), dict) and dst["extra"].get("locations_truncated"))
            or src.get("locations_truncated")
            or (isinstance(src.get("extra"), dict) and src["extra"].get("locations_truncated"))
        )
        dst["locations_truncated"] = is_trunc
        if is_trunc:
            dst.setdefault("extra", {})["locations_truncated"] = True

    if sources_of(dst) == {"zap"} and sources_of(src) == {"zap"}:
        occ_total = dst_occ + src_occ
        dst["occurrences"] = occ_total
        if isinstance(dst.get("extra"), dict) and "occurrences" in dst["extra"]:
            dst["extra"]["occurrences"] = occ_total
    elif had_occ or len(locs) > 1:
        occ_total = max(dst_occ, src_occ) if had_occ else len(locs)
        dst["occurrences"] = occ_total
        if isinstance(dst.get("extra"), dict) and "occurrences" in dst["extra"]:
            dst["extra"]["occurrences"] = occ_total

    # Preserve per-engine source records for auditability
    dst_records = list(dst.get("source_records") or [])
    src_records = list(src.get("source_records") or [])
    if not dst_records:
        for eng in sorted(engine_sources(dst)):
            dst_records.append({
                "engine": eng,
                "rule_id": str(dst.get("rule_id") or ""),
                "severity": str(dst.get("severity") or "info"),
                "confidence": str(dst.get("confidence") or "potential"),
                "analyzer": f"{eng}/1.0",
                "tool_version": "",
                "raw_finding_id": str(dst.get("finding_id") or ""),
                "artefact": "",
            })
    if not src_records:
        for eng in sorted(engine_sources(src)):
            src_records.append({
                "engine": eng,
                "rule_id": str((src.get("also_reported_as") or [src.get("rule_id")])[0] or ""),
                "severity": str(src.get("severity") or "info"),
                "confidence": str(src.get("confidence") or "potential"),
                "analyzer": f"{eng}/1.0",
                "tool_version": "",
                "raw_finding_id": str(src.get("finding_id") or ""),
                "artefact": "",
            })
    seen_rec = {
        (str(r.get("engine") or ""), str(r.get("rule_id") or ""), str(r.get("artefact") or ""))
        for r in dst_records if isinstance(r, dict)
    }
    for sr in src_records:
        if isinstance(sr, dict):
            k = (str(sr.get("engine") or ""), str(sr.get("rule_id") or ""), str(sr.get("artefact") or ""))
            if k not in seen_rec:
                seen_rec.add(k)
                dst_records.append(copy.deepcopy(sr))
    if dst_records:
        dst["source_records"] = dst_records

    sources = sorted(sources_of(dst) | sources_of(src))
    if sources:
        dst["sources"] = sources
        dst["source"] = "+".join(sources)

    aliases = set(dst.get("also_reported_as") or [])
    if src.get("rule_id") and src.get("rule_id") != dst.get("rule_id"):
        aliases.add(str(src["rule_id"]))
    aliases.update(src.get("also_reported_as") or [])
    if aliases:
        dst["also_reported_as"] = sorted(aliases)

    for field in ("reachability", "reachability_annotation", "reachability_evidence"):
        if not dst.get(field) and src.get(field):
            dst[field] = src[field]
    if src.get("origin") == "app" and dst.get("origin") == "sdk":
        dst["origin"] = "app"
        dst["sdk_package"] = ""
    elif not dst.get("origin") and src.get("origin"):
        dst["origin"] = src["origin"]
    if not dst.get("sdk_package") and src.get("sdk_package"):
        dst["sdk_package"] = src["sdk_package"]

    for disc_key in ("cls", "method", "smali_class", "caller_cls", "caller_method", "discriminator"):
        if not dst.get(disc_key) and src.get(disc_key):
            dst[disc_key] = src[disc_key]

    if src.get("suppressed"):
        # A finding_id-scoped suppression targets only one finding instance and must
        # never suppress a distinct-finding_id peer during cross-engine merging.
        if _is_finding_id_suppressed(src) and not _same_finding_id(dst, src):
            pass
        elif not dst.get("suppressed"):
            dst["suppressed"] = True
            if isinstance(src.get("suppression"), dict):
                dst["suppression"] = dict(src["suppression"])
        elif isinstance(src.get("suppression"), dict):
            dst_sup = dst.get("suppression")
            src_sup = src["suppression"]
            if not isinstance(dst_sup, dict) or (
                dst_sup.get("legacy_scope") and not src_sup.get("legacy_scope")
            ):
                dst["suppression"] = dict(src_sup)


def _cve_aliases(f: dict) -> set[str]:
    aliases = set()
    for key in ("cve", "osv_id"):
        val = str(f.get(key) or "").strip().upper()
        if val:
            aliases.add(val)
    for a in (f.get("aliases") or []):
        if isinstance(a, str) and a.strip():
            aliases.add(a.strip().upper())
    for text_field in ("title", "evidence", "snippet"):
        text = str(f.get(text_field) or "")
        for m in re.finditer(r"CVE-\d{4}-\d+", text, re.IGNORECASE):
            aliases.add(m.group(0).upper())
    return aliases


def _ambiguous_cross_engine_reason(canonical: str, count: int) -> str:
    """Reviewer-facing text for a cross-engine report no local finding can absorb."""
    return (
        f"Ambiguous cross-engine join for {canonical}: "
        f"{count} local findings report the same rule "
        "and this report carries no entity anchor"
    )


def _mark_ambiguous(
    dyn_f: dict,
    candidates: list[dict],
    tier: str,
    reason: str,
) -> None:
    cand_ids = [
        str(c.get("finding_id") or c.get("location") or c.get("rule_id") or "")
        for c in candidates
    ]
    dyn_corr = {
        "state": "ambiguous",
        "needs_review": True,
        "match_tier": tier,
        "reason": C.redact(reason),
        "candidate_ids": [cid for cid in cand_ids if cid][:10],
    }
    dyn_f["correlation"] = dyn_corr
    dyn_f["needs_review"] = True
    dyn_id = str(dyn_f.get("finding_id") or dyn_f.get("discriminator") or dyn_f.get("rule_id") or "")
    for cand in candidates:
        existing = cand.get("correlation")
        if not isinstance(existing, dict):
            existing = {}
        cand_list = list(existing.get("candidate_ids") or [])
        if dyn_id and dyn_id not in cand_list:
            cand_list.append(dyn_id)
        cand["correlation"] = {
            **existing,
            "state": existing.get("state") or "ambiguous",
            "needs_review": True,
            "match_tier": existing.get("match_tier") or tier,
            "reason": existing.get("reason") or C.redact(reason),
            "candidate_ids": cand_list[:10],
        }
        cand["needs_review"] = True


def _apply_link_metadata(
    dst: dict,
    static_side: dict,
    dyn_side: dict,
    tier: str,
    matched_anchor: dict[str, Any] | None,
) -> None:
    join_str = ""
    if matched_anchor:
        cls_p = matched_anchor.get("class_name") or matched_anchor.get("file") or ""
        m_p = matched_anchor.get("method") or ""
        join_str = f"{cls_p}#{m_p}" if (cls_p and m_p) else cls_p
    if not join_str:
        rjk = dyn_side.get("runtime_join_key")
        if not isinstance(rjk, dict):
            rjk = {}
        join_str = str(rjk.get("join_id") or dst.get("canonical_rule_id") or dst.get("rule_id") or "")

    rjk_static = static_side.get("runtime_join_key")
    if not isinstance(rjk_static, dict):
        rjk_static = {}
    rjk_dyn = dyn_side.get("runtime_join_key")
    if not isinstance(rjk_dyn, dict):
        rjk_dyn = {}

    existing = dst.get("correlation")
    if not isinstance(existing, dict):
        existing = {}
    linked_evidence = list(existing.get("linked_findings") or [])
    dyn_fid = str(dyn_side.get("finding_id") or "")
    if dyn_fid and dyn_fid not in linked_evidence:
        linked_evidence.append(dyn_fid)

    dst["correlation"] = {
        **existing,
        "state": "linked",
        "needs_review": bool(existing.get("needs_review", False)),
        "match_tier": tier,
        "join_key": C.redact(join_str),
        "static_join_id": C.redact(str(rjk_static.get("join_id") or "")),
        "dynamic_join_id": C.redact(str(rjk_dyn.get("join_id") or "")),
        "linked_findings": linked_evidence,
    }
    if matched_anchor and not dst.get("runtime_join_key"):
        dst["runtime_join_key"] = copy.deepcopy(static_side.get("runtime_join_key") or dyn_side.get("runtime_join_key") or {})


def _annotate_conflicts(
    findings: list[dict],
    observations: list[dict] | None = None,
) -> None:
    """Flag contradictory cross-engine or observation evidence as ``needs_review``."""
    anchors_by_idx = [extract_anchors(f) for f in findings]

    def _mark_conflict(idx_a: int, idx_b: int, family: str, reason: str) -> None:
        fa, fb = findings[idx_a], findings[idx_b]
        for target, peer in ((fa, fb), (fb, fa)):
            existing = target.get("correlation")
            if not isinstance(existing, dict):
                existing = {}
            peers = list(existing.get("conflicting_with") or [])
            peer_id = str(peer.get("finding_id") or peer.get("rule_id") or "")
            if peer_id and peer_id not in peers:
                peers.append(peer_id)
            target["correlation"] = {
                **existing,
                "state": "conflicting",
                "needs_review": True,
                "rule_family": family,
                "reason": C.redact(reason),
                "conflicting_with": peers,
            }
            target["needs_review"] = True

    for spec in _CONFLICT_SPECS:
        neg_set = spec["negative"]
        pos_set = spec["positive"]
        scope = spec["scope"]
        neg_idxs = [i for i, f in enumerate(findings) if str(f.get("rule_id") or "") in neg_set or canonical_rule_id(f.get("rule_id")) in neg_set]
        pos_idxs = [i for i, f in enumerate(findings) if str(f.get("rule_id") or "") in pos_set or canonical_rule_id(f.get("rule_id")) in pos_set]
        if not neg_idxs or not pos_idxs:
            continue
        for ni in neg_idxs:
            for pi in pos_idxs:
                if ni == pi:
                    continue
                nf, pf = findings[ni], findings[pi]
                if scope == "screen_capture":
                    ev_txt = _norm(pf.get("evidence"))
                    if "flag_secure=true" not in ev_txt and "flag_secure enabled" not in ev_txt:
                        continue
                srcs_n = engine_sources(nf)
                srcs_p = engine_sources(pf)
                if scope in ("cross_engine", "screen_capture"):
                    # Require cross-engine disagreement unless matching exact entity.
                    if srcs_n == srcs_p and not (srcs_n & {"dynamic"}):
                        tier, _ = match_pair(anchors_by_idx[ni], anchors_by_idx[pi])
                        if tier not in ("exact_method", "class_fallback", "smali_fallback"):
                            continue
                elif scope == "same_entity":
                    tier, _ = match_pair(anchors_by_idx[ni], anchors_by_idx[pi])
                    if tier not in ("exact_method", "class_fallback", "smali_fallback"):
                        continue
                elif scope == "same_entity_or_cross_engine":
                    if srcs_n == srcs_p:
                        tier, _ = match_pair(anchors_by_idx[ni], anchors_by_idx[pi])
                        if tier not in ("exact_method", "class_fallback", "smali_fallback"):
                            continue
                    else:
                        tier, _ = match_pair(anchors_by_idx[ni], anchors_by_idx[pi])
                        if tier == "mismatch":
                            continue
                _mark_conflict(ni, pi, spec["family"], spec["reason"])

    if isinstance(observations, list):
        # Runtime-observation conflicts are scoped by entity, not rolled up
        # globally by rule: only a class whose execution paths produced both
        # corroborating and refuting evidence is in conflict, so one entity's
        # contradictory paths never become another entity's conflict (or
        # clearance).  Entityless observations carry no site identity, so their
        # contradictory evidence stays rule-wide ambiguity for review; a
        # finding without entity context conflicts only on that entityless
        # bucket, never on another class's attributed disagreement.
        obs_states: dict[tuple[str, str], set[str]] = {}
        for obs in observations:
            if not isinstance(obs, dict):
                continue
            cid = canonical_rule_id(obs.get("rule_id"))
            state = str(obs.get("observation") or "")
            if not cid or not state:
                continue
            norm_st = "refuted_by_observation" if state == "refuted" else state
            classes: set[str] = set()
            raw_entities = [obs] + [
                e for e in (obs.get("entities") or []) if isinstance(e, dict)
            ]
            for raw in raw_entities:
                a = _build_anchor(
                    raw_cls=str(raw.get("cls") or ""),
                    raw_smali=str(raw.get("smali_class") or ""),
                    raw_method=str(raw.get("method") or ""),
                    is_dynamic=True,
                )
                if a and a["class_name"]:
                    classes.add(a["class_name"])
            for cls_key in (classes or {""}):
                obs_states.setdefault((cid, cls_key), set()).add(norm_st)
        conflicting_entities = {
            key for key, states in obs_states.items()
            if "corroborated" in states and "refuted_by_observation" in states
        }
        if conflicting_entities:
            for idx, f in enumerate(findings):
                cid = canonical_rule_id(f.get("rule_id"))
                f_classes = {
                    a["class_name"] for a in anchors_by_idx[idx] if a["class_name"]
                }
                own_keys = (
                    {(cid, c) for c in f_classes} | {(cid, "")}
                    if f_classes else {(cid, "")}
                )
                if own_keys & conflicting_entities:
                    existing = f.get("correlation")
                    if not isinstance(existing, dict):
                        existing = {}
                    f["correlation"] = {
                        **existing,
                        "state": "conflicting",
                        "needs_review": True,
                        "rule_family": cid,
                        "reason": "Runtime observations both corroborated and refuted this rule across execution paths",
                    }
                    f["needs_review"] = True


_URL_RE = re.compile(r"https?://[^\s'\"<>]+", re.IGNORECASE)
_MITM_CLEARTEXT_RULES = frozenset({"MITM-CLEARTEXT-TRAFFIC", "MITM-CLEARTEXT-CREDENTIALS"})
_CLEARTEXT_PEER_RULES = frozenset({
    "NET-CLEARTEXT",
    "DYN-NET-CLEARTEXT",
    "NATIVE-CLEARTEXT",
    "XPLAT-RN-CLEARTEXT",
    "XPLAT-FLUTTER-CLEARTEXT",
    "XPLAT-UNITY-CLEARTEXT",
    "XPLAT-XAMARIN-CLEARTEXT",
    "XPLAT-CORDOVA-CLEARTEXT",
    "XPLAT-CAPACITOR-CLEARTEXT",
})
_TLS_PEER_RULES = frozenset({"NET-TLS-VERSION"})


def _extract_endpoint_hosts(finding: dict) -> set[str]:
    """Extract normalized hostnames from endpoint entity, location, evidence, snippet, or extra."""
    hosts: set[str] = set()
    candidates: list[str] = []
    ent = finding.get("entity")
    if isinstance(ent, dict) and ent.get("type") == "endpoint" and ent.get("id"):
        candidates.append(str(ent["id"]))
    for key in ("endpoint", "location", "evidence", "snippet"):
        val = finding.get(key)
        if val:
            candidates.append(str(val))
    extra = finding.get("extra")
    if isinstance(extra, dict):
        for ek in ("host", "hostname", "endpoint", "url"):
            ev = extra.get(ek)
            if isinstance(ev, str) and ev.strip():
                val_s = ev.strip()
                if "://" not in val_s and ek in ("host", "hostname") and "." in val_s:
                    hosts.add(val_s.split(":", 1)[0].rstrip("),.;:").lower())
                else:
                    candidates.append(val_s)
        raw_urls = extra.get("urls")
        url_items = [raw_urls] if isinstance(raw_urls, str) else list(raw_urls or [])
        for eu in url_items:
            if isinstance(eu, str) and eu.strip():
                candidates.append(eu.strip())
    for loc in (finding.get("locations") or []):
        if isinstance(loc, dict):
            if loc.get("file"):
                candidates.append(str(loc["file"]))
            if loc.get("snippet"):
                candidates.append(str(loc["snippet"]))
            facts = loc.get("facts")
            if isinstance(facts, dict) and facts.get("endpoint"):
                candidates.append(str(facts["endpoint"]))
    for text in candidates:
        for m in re.finditer(r"(?:https?|wss?|tls|ssl)://[^\s'\"<>]+", text, re.IGNORECASE):
            cleaned_url = m.group(0).rstrip("),.;:]}>")
            try:
                parsed = urlsplit(cleaned_url)
                if parsed.hostname:
                    hosts.add(parsed.hostname.lower())
            except ValueError:
                continue
    return hosts


def _link_endpoint_corroboration(findings: list[dict]) -> None:
    """Link ``MITM-*`` findings to matching static/dynamic/ZAP endpoint findings without merging away provenance."""
    mitm_cleartext = []
    mitm_tls = []
    peer_cleartext = []
    peer_tls = []
    for f in findings:
        rid = str(f.get("rule_id") or "")
        canon = canonical_rule_id(rid)
        srcs = engine_sources(f)
        if rid in _MITM_CLEARTEXT_RULES or ("mitmproxy" in srcs and rid in _MITM_CLEARTEXT_RULES):
            mitm_cleartext.append(f)
        elif rid == "MITM-DEPRECATED-TLS":
            mitm_tls.append(f)
        elif "mitmproxy" not in srcs and (canon in _CLEARTEXT_PEER_RULES or rid in _CLEARTEXT_PEER_RULES):
            peer_cleartext.append(f)
        elif "mitmproxy" not in srcs and (canon in _TLS_PEER_RULES or rid in _TLS_PEER_RULES):
            peer_tls.append(f)

    def _pair_groups(mitm_list: list[dict], peer_list: list[dict]) -> None:
        if not mitm_list or not peer_list:
            return
        peer_hosts = [(pf, _extract_endpoint_hosts(pf)) for pf in peer_list]
        for mf in mitm_list:
            m_hosts = _extract_endpoint_hosts(mf)
            if not m_hosts:
                continue
            for pf, p_hosts in peer_hosts:
                shared = sorted(m_hosts & p_hosts)
                if not shared:
                    continue
                host_key = shared[0]
                for target, other in ((mf, pf), (pf, mf)):
                    existing = target.get("correlation")
                    if not isinstance(existing, dict):
                        existing = {}
                    if existing.get("state") == "conflicting":
                        continue
                    linked = list(existing.get("linked_findings") or [])
                    other_id = str(other.get("finding_id") or other.get("rule_id") or "")
                    if other_id and other_id not in linked:
                        linked.append(other_id)
                    target["correlation"] = {
                        **existing,
                        "state": existing.get("state") or "linked",
                        "needs_review": bool(existing.get("needs_review", False)),
                        "match_tier": existing.get("match_tier") or "endpoint_host",
                        "join_key": existing.get("join_key") or C.redact(host_key),
                        "linked_findings": linked,
                    }

    _pair_groups(mitm_cleartext, peer_cleartext)
    _pair_groups(mitm_tls, peer_tls)


_ANCHOR_TIER_RANK: dict[str, int] = {"exact_method": 0, "smali_fallback": 1, "class_fallback": 1}
_ANCHOR_MATCH_TIERS = frozenset(_ANCHOR_TIER_RANK)


def _content_order_key(finding: dict) -> tuple[str, str, str]:
    """Content-derived ordering key that is stable across input orders."""
    return (
        _norm(finding.get("location")),
        str(finding.get("finding_id") or ""),
        _norm(finding.get("evidence")),
    )


def _copy_order_key(finding: dict) -> tuple[str, str, str, str]:
    """Deterministic processing order for deferred cross-engine copies."""
    return (
        canonical_rule_id(str(finding.get("rule_id") or "")),
        *_content_order_key(finding),
    )


def _local_anchor_target(
    copy: dict,
    locals_of_rule: list[dict],
) -> dict | None:
    """Pick the local finding a cross-engine copy should fold into, or None.

    Anchor agreement decides first: the strongest match tier wins, and
    equally-strong candidates are broken by a content-derived key so the
    chosen site never depends on the order findings were processed in.
    """
    copy_anchors = extract_anchors(copy)
    best_rank: int | None = None
    best: list[dict] = []
    for lc in locals_of_rule:
        tier, _ = match_pair(extract_anchors(lc), copy_anchors)
        rank = _ANCHOR_TIER_RANK.get(tier)
        if rank is None:
            continue
        if best_rank is None or rank < best_rank:
            best_rank = rank
            best = [lc]
        elif rank == best_rank:
            best.append(lc)
    if not best:
        return None
    if len(best) == 1:
        return best[0]
    return min(best, key=_content_order_key)


def _allows_unanchored_rule_fold(copy: dict) -> bool:
    """Whether a copy may fold into a lone local site without anchor agreement.

    A MobSF report naming another entity still describes the rule's only local
    site when just one exists; ``merge_into`` keeps the cross-file severity
    guard so a differing location cannot launder severity onto the local
    evidence.  A locationless FlowDroid report is attributed the same way.
    Semgrep reports fold only onto matching anchors.
    """
    srcs = engine_sources(copy)
    if "mobsf" in srcs:
        return True
    if srcs == {"flowdroid"}:
        return not has_entity_context(extract_anchors(copy))
    return False


def _mobsf_sourced_without_static(f: dict) -> bool:
    """MobSF provenance with no static corroboration.

    This is the ambiguity scan's copy scope: a MobSF-only report (``{"mobsf"}``,
    ``{"mobsf","semgrep"}``, ``{"mobsf","sca"}``) is itself a cross-engine copy
    — the population the fold machinery judges — so it never counts as a
    candidate local site, and a local that already absorbed an anchored MobSF
    copy carries ``{"static","mobsf"}`` provenance and stays a real local site
    (the one widening beyond "the original rule"); excluding that local let a
    locationless copy escape the ambiguity scan when only two locals existed.
    """
    srcs = sources_of(f)
    return "mobsf" in srcs and "static" not in srcs


def correlate_findings(
    findings: list[dict],
    *,
    observations: list[dict] | None = None,
    cfg: C.Config | dict | None = None,
    promote_confidence: bool = False,
    log_summary: bool = True,
) -> list[dict]:
    """Canonicalise, deduplicate, and correlate static/dynamic/auxiliary findings.

    When ``report.correlation`` is enabled (default):
    - Exact duplicates and SCA CVEs fold cleanly.
    - Cross-engine copies (MobSF/Semgrep/FlowDroid provenance only) are folded
      in one deferred post-pass: anchor agreement picks the local site, a
      stable tiebreak breaks ties, and a copy that cannot be attributed stays
      visible (flagged ``needs_review`` when locationless among several local
      sites) instead of folding into an arbitrary site.  Merged findings carry
      local provenance, so correlating an already-correlated list folds
      nothing again.
    - Static <-> Dynamic findings join on ``(rule, file/class/smali_class, method)``,
      recording provenance and join metadata without promoting confidence by itself.
    - Ambiguous joins (multiple candidates without disambiguator) and incompatible
      control claims are preserved unmerged and flagged ``needs_review``.
    """
    corr_enabled = bool(C.as_config(cfg).get("report.correlation", True))
    merged: list[dict] = []
    exact: dict[tuple, dict] = {}
    by_rule: dict[str, list[dict]] = {}
    merge_stats: dict[str, dict] = {}

    def _fold(dst: dict, src: dict, reason: str, canon_rule: str) -> None:
        merge_into(dst, src, cfg=cfg, promote_confidence=promote_confidence)
        entry = merge_stats.setdefault(canon_rule or "UNKNOWN", {"count": 0, "reasons": set()})
        entry["count"] += 1
        entry["reasons"].add(reason)

    def _is_aux_only(item: dict) -> bool:
        srcs = sources_of(item)
        return bool(srcs) and srcs <= {"mobsf", "semgrep", "flowdroid"}

    def _is_local_static_side(item: dict) -> bool:
        return not _is_dynamic_only(item) and not _is_aux_only(item)

    # First pass: canonicalise rules, fold exact duplicates, SCA CVEs, and MobSF/Semgrep duplicates.
    deferred_dynamic: list[dict] = []
    # Isolated v2 finding_id-suppressed instances keyed by finding_id so a
    # finding_id suppression applies only to that exact engine instance.
    isolated_by_fid: dict[str, dict] = {}
    # Cross-engine copies (auxiliary-only provenance) whose fold decision is
    # deferred until every local finding of the rule has been placed, so
    # processing order cannot decide whether — or where — a copy is attributed.
    deferred_cross_engine: list[dict] = []

    def _replace_aux_anchor(
        anchored: dict,
        aux_cand: dict,
        aux_reason: str,
        canon_rule: str,
        rule_hits_list: list[dict],
    ) -> None:
        _fold(anchored, aux_cand, aux_reason, canon_rule)
        idx_m = next((idx for idx, item in enumerate(merged) if item is aux_cand), -1)
        if idx_m != -1:
            merged[idx_m] = anchored
        idx_r = next((idx for idx, item in enumerate(rule_hits_list) if item is aux_cand), -1)
        if idx_r != -1:
            rule_hits_list[idx_r] = anchored
        for k_ex, v_ex in list(exact.items()):
            if v_ex is aux_cand:
                exact[k_ex] = anchored

    def _absorb_aux_list(
        anchored: dict,
        cands: list[dict],
        aux_reason: str,
        canon_rule: str,
        rule_hits_list: list[dict],
    ) -> None:
        for cand in cands:
            _fold(anchored, cand, aux_reason, canon_rule)
            merged[:] = [item for item in merged if item is not cand]
            rule_hits_list[:] = [item for item in rule_hits_list if item is not cand]
            for k_ex, v_ex in list(exact.items()):
                if v_ex is cand:
                    exact[k_ex] = anchored

    for original in findings:
        f = dict(original)
        raw_id = str(f.get("rule_id") or "")
        explicit_canon = str(f.get("canonical_rule_id") or "").strip()
        canonical = canonical_rule_id(raw_id)
        if explicit_canon and raw_id.lower() not in CANONICAL_ALIASES and explicit_canon != raw_id:
            canonical = explicit_canon
        f["rule_id"] = canonical
        if raw_id and raw_id != canonical:
            existing_aliases = list(f.get("also_reported_as") or [])
            if raw_id not in existing_aliases:
                existing_aliases.append(raw_id)
            f["also_reported_as"] = existing_aliases
        if not sources_of(f):
            f["source"] = next(iter(engine_sources(original)))

        if _is_finding_id_suppressed(f):
            fid = str(f.get("finding_id") or "").strip()
            if fid and fid in isolated_by_fid:
                _fold(isolated_by_fid[fid], f, "exact", canonical)
                continue
            merged.append(f)
            if fid:
                isolated_by_fid[fid] = f
            continue

        dyn_disc = ""
        if _is_dynamic_only(f):
            rjk = f.get("runtime_join_key")
            if not isinstance(rjk, dict):
                rjk = {}
            dyn_disc = _norm(
                f.get("discriminator")
                or (f.get("caller_cls") and f"{f.get('caller_cls')}#{f.get('caller_method', '')}")
                or rjk.get("discriminator")
                or f.get("cls")
                or f.get("method")
                or ""
            )
        rule_hits = by_rule.setdefault(canonical, [])
        if sources_of(f) == {"zap"} and f.get("location"):
            key = (canonical, "", _norm(f.get("location", "")), "")
        else:
            key = (canonical, _norm(f.get("evidence", ""))[:120], _norm(f.get("location", "")), dyn_disc)
        if key in exact:
            prev = exact[key]
            if _is_aux_only(prev) and _is_local_static_side(f):
                # Local static finding takes anchor precedence even when an
                # auxiliary finding (MobSF/Semgrep) shares the exact key and
                # was processed earlier.
                anchored = dict(f)
                prev_srcs = sources_of(prev)
                prev_reason = (
                    "semgrep"
                    if prev_srcs == {"semgrep"}
                    else ("flowdroid" if prev_srcs == {"flowdroid"} else "mobsf")
                )
                _replace_aux_anchor(anchored, prev, prev_reason, canonical, rule_hits)
                if not corr_enabled:
                    # Anchor-matching copies beyond the exact-key one are left
                    # to the deferred post-pass in correlation mode, which owns
                    # every copy attribution; the non-correlation fallback
                    # keeps first-match absorption here.
                    f_anchors = extract_anchors(anchored)
                    extra_sg = [
                        m for m in list(rule_hits)
                        if sources_of(m) == {"semgrep"}
                        and match_pair(f_anchors, extract_anchors(m))[0]
                        in _ANCHOR_MATCH_TIERS
                    ]
                    _absorb_aux_list(anchored, extra_sg, "semgrep", canonical, rule_hits)
                    extra_fd = [
                        m for m in list(rule_hits)
                        if sources_of(m) == {"flowdroid"}
                        and match_pair(f_anchors, extract_anchors(m))[0]
                        in _ANCHOR_MATCH_TIERS
                    ]
                    _absorb_aux_list(anchored, extra_fd, "flowdroid", canonical, rule_hits)
                exact[key] = anchored
            else:
                _fold(prev, f, "exact", canonical)
            continue

        if canonical == "SCA-CVE":
            match = None
            f_aliases = _cve_aliases(f)
            f_dep = _norm(f.get("dependency") or f.get("location") or "")
            f_ver = _norm(f.get("version") or "")
            f_coord, f_bare = SB.cve_component_tokens(f)
            if f_aliases:
                for candidate in rule_hits:
                    c_aliases = _cve_aliases(candidate)
                    if f_aliases & c_aliases:
                        c_dep = _norm(candidate.get("dependency") or candidate.get("location") or "")
                        c_ver = _norm(candidate.get("version") or "")
                        f_base = Path(f_dep).name if f_dep else ""
                        c_base = Path(c_dep).name if c_dep else ""
                        c_coord, c_bare = SB.cve_component_tokens(candidate)
                        if not f_dep or not c_dep:
                            dep_matches = True
                        elif f_coord and c_coord:
                            dep_matches = (f_coord == c_coord)
                        else:
                            dep_matches = bool(
                                f_dep == c_dep
                                or (f_base and c_base and f_base == c_base)
                                or (f_bare and c_bare and f_bare == c_bare)
                            )
                        ver_matches = not f_ver or not c_ver or f_ver == c_ver
                        if dep_matches and ver_matches:
                            match = candidate
                            break
            if match is not None:
                _fold(match, f, "cve", canonical)
                exact[key] = match
                continue
        elif _is_aux_only(f) and "mobsf" in sources_of(f):
            # A MobSF-provenance finding is a foldable copy only while its
            # provenance is auxiliary-only; a finding that already absorbed
            # such a copy ({"static", "mobsf"}) is a local site and must never
            # re-enter this branch as a source copy.
            if corr_enabled:
                deferred_cross_engine.append(f)
                merged.append(f)
                exact[key] = f
                rule_hits.append(f)
                continue
            local_cands = [m for m in rule_hits if _is_local_static_side(m)]
            if local_cands and len(local_cands) == 1:
                match = local_cands[0]
                _fold(match, f, "mobsf", canonical)
                exact[key] = match
                continue
        elif sources_of(f) == {"semgrep"}:
            if corr_enabled:
                deferred_cross_engine.append(f)
                merged.append(f)
                exact[key] = f
                rule_hits.append(f)
                continue
            local_cands = [m for m in rule_hits if _is_local_static_side(m)]
            match = None
            if local_cands:
                f_anchors = extract_anchors(f)
                for lc in local_cands:
                    tier, _ = match_pair(extract_anchors(lc), f_anchors)
                    if tier in _ANCHOR_MATCH_TIERS:
                        match = lc
                        break
            if match is not None:
                _fold(match, f, "semgrep", canonical)
                exact[key] = match
                continue
        elif sources_of(f) == {"flowdroid"}:
            if corr_enabled:
                deferred_cross_engine.append(f)
                merged.append(f)
                exact[key] = f
                rule_hits.append(f)
                continue
            local_cands = [m for m in rule_hits if _is_local_static_side(m)]
            match = None
            if local_cands:
                f_anchors = extract_anchors(f)
                for lc in local_cands:
                    tier, _ = match_pair(extract_anchors(lc), f_anchors)
                    if tier in _ANCHOR_MATCH_TIERS:
                        match = lc
                        break
                if match is None and len(local_cands) == 1 and not has_entity_context(f_anchors):
                    match = local_cands[0]
            if match is not None:
                _fold(match, f, "flowdroid", canonical)
                exact[key] = match
                continue
        elif not _is_dynamic_only(f) and sources_of(f) != {"flowdroid"}:
            if not corr_enabled:
                # Non-correlation fallback: auxiliary reports fold into the
                # first local finding of the rule (first-match semantics,
                # without anchor or ambiguity checks).  Correlation-enabled
                # runs attribute every copy in the deferred post-pass instead.
                f_anchors = extract_anchors(f)
                mobsf_cands = [
                    m for m in rule_hits
                    if _is_aux_only(m) and "mobsf" in sources_of(m)
                ]
                sg_cands = [
                    m for m in rule_hits
                    if _is_aux_only(m)
                    and "semgrep" in sources_of(m)
                    and not ("mobsf" in sources_of(m) and not has_entity_context(extract_anchors(m)))
                    and match_pair(f_anchors, extract_anchors(m))[0]
                    in _ANCHOR_MATCH_TIERS
                ]
                fd_cands = (
                    [
                        m for m in rule_hits
                        if _is_aux_only(m)
                        and "flowdroid" in sources_of(m)
                        and not (set(sources_of(m)) & {"mobsf", "semgrep"})
                        and match_pair(f_anchors, extract_anchors(m))[0]
                        in _ANCHOR_MATCH_TIERS
                    ]
                    if _is_local_static_side(f)
                    else []
                )

                anchored_out: dict | None = None
                absorbed_ids: set[int] = set()
                for mc in mobsf_cands:
                    if anchored_out is None:
                        anchored_out = dict(f)
                        _replace_aux_anchor(anchored_out, mc, "mobsf", canonical, rule_hits)
                    else:
                        _absorb_aux_list(anchored_out, [mc], "mobsf", canonical, rule_hits)
                    absorbed_ids.add(id(mc))

                remaining_sg = [m for m in sg_cands if id(m) not in absorbed_ids]
                if remaining_sg:
                    if anchored_out is None:
                        anchored_out = dict(f)
                        _replace_aux_anchor(anchored_out, remaining_sg[0], "semgrep", canonical, rule_hits)
                        _absorb_aux_list(anchored_out, remaining_sg[1:], "semgrep", canonical, rule_hits)
                    else:
                        _absorb_aux_list(anchored_out, remaining_sg, "semgrep", canonical, rule_hits)
                    absorbed_ids.update(id(m) for m in remaining_sg)

                remaining_fd = [m for m in fd_cands if id(m) not in absorbed_ids]
                if remaining_fd:
                    if anchored_out is None:
                        anchored_out = dict(f)
                        _replace_aux_anchor(anchored_out, remaining_fd[0], "flowdroid", canonical, rule_hits)
                        _absorb_aux_list(anchored_out, remaining_fd[1:], "flowdroid", canonical, rule_hits)
                    else:
                        _absorb_aux_list(anchored_out, remaining_fd, "flowdroid", canonical, rule_hits)

                if anchored_out is not None:
                    exact[key] = anchored_out
                    continue

        if _is_dynamic_only(f) and corr_enabled:
            deferred_dynamic.append(f)
            merged.append(f)
            exact[key] = f
            rule_hits.append(f)
            continue

        # Fallback non-correlation static/dynamic matching when correlation disabled
        if not corr_enabled:
            srcs = engine_sources(f)
            match = None
            for candidate in rule_hits:
                other = engine_sources(candidate)
                if other & {"static", "dynamic"} and not (srcs & other):
                    match = candidate
                    break
            if match is not None:
                _fold(match, f, "cross-engine", canonical)
                exact[key] = match
                continue

        merged.append(f)
        exact[key] = f
        rule_hits.append(f)

    # Second pass: settle cross-engine copies now that every local finding of
    # each rule has been placed.  Every copy fold routes through this post-pass
    # so the decision always sees the complete rule population: anchor
    # agreement picks the site (strongest tier first, then a content-derived
    # tiebreak), and a copy that cannot be attributed is kept — flagged when
    # locationless among several local sites — instead of folding into an
    # arbitrary one.
    if corr_enabled and deferred_cross_engine:
        for copy_finding in sorted(deferred_cross_engine, key=_copy_order_key):
            if not any(item is copy_finding for item in merged):
                # Absorbed while the first pass was still placing findings
                # (exact-duplicate anchor swap); nothing left to fold.
                continue
            # The first pass already resolved rule_id onto the key that indexes
            # by_rule, honouring an explicit canonical_rule_id override stored
            # on the finding; re-resolving through the alias table here could
            # map that stored override away from its own bucket and orphan the
            # copy with an empty candidate list.
            canon = str(copy_finding.get("rule_id") or "")
            locals_of_rule = [
                m for m in by_rule.get(canon, [])
                if _is_local_static_side(m)
            ]
            target: dict | None = None
            if locals_of_rule:
                target = _local_anchor_target(copy_finding, locals_of_rule)
                if target is None and len(locals_of_rule) == 1 and _allows_unanchored_rule_fold(copy_finding):
                    # A single possible site describes the copy even without
                    # shared anchors; merge_into keeps the cross-file severity
                    # guard for a MobSF report naming a different location.
                    target = locals_of_rule[0]
            if target is None:
                # No defensible attribution: with several local sites the copy
                # must not fold into an arbitrary one.  The ambiguity scan
                # below flags locationless copies for review; a copy naming
                # its own entity stays standalone.
                continue
            copy_srcs = engine_sources(copy_finding)
            fold_reason = sorted(copy_srcs)[0] if copy_srcs else "external"
            _fold(target, copy_finding, fold_reason, canon)
            merged[:] = [item for item in merged if item is not copy_finding]
            hits = by_rule.get(canon, [])
            if hits:
                hits[:] = [item for item in hits if item is not copy_finding]
            for k_ex, v_ex in list(exact.items()):
                if v_ex is copy_finding:
                    exact[k_ex] = target

        # A locationless copy that no single local finding can absorb: flag it
        # (and the candidates it may duplicate) for review instead of letting
        # it stand in as an independent finding, whatever order the engines were
        # processed in.  Copies the first pass already flagged are left as-is.
        for canon, hits in by_rule.items():
            locals_of_rule = [
                m for m in hits
                # Candidate sites a locationless MobSF copy may duplicate: the
                # copy scope is _mobsf_sourced_without_static (see its
                # docstring for the {"static","mobsf"} widening).  Unattributed
                # Semgrep findings keep counting toward the two-candidate
                # threshold as before.
                if not _is_dynamic_only(m)
                and not _mobsf_sourced_without_static(m)
            ]
            if len(locals_of_rule) < 2:
                continue
            for m in hits:
                # The judged copy is exactly the population the fold machinery
                # treats as a cross-engine copy: auxiliary-only provenance that
                # a lone local site would have absorbed.  Combined auxiliary
                # provenance (e.g. {"mobsf", "semgrep"} from an exact-duplicate
                # fold between copies) qualifies the same way.
                if not _is_aux_only(m) or not _mobsf_sourced_without_static(m):
                    continue
                if has_entity_context(extract_anchors(m)):
                    continue
                existing = m.get("correlation")
                if not isinstance(existing, dict):
                    existing = {}
                if existing.get("state") == "ambiguous":
                    continue
                _mark_ambiguous(
                    m,
                    locals_of_rule,
                    "rule_fallback",
                    _ambiguous_cross_engine_reason(canon, len(locals_of_rule)),
                )

    # Third pass (correlation enabled): join dynamic findings to static counterparts.
    if corr_enabled and deferred_dynamic:
        removed_idxs: set[int] = set()
        removed_objs: list[dict] = []
        for dyn_f in deferred_dynamic:
            canon = str(dyn_f.get("rule_id") or "")
            static_cands = [
                cand for cand in by_rule.get(canon, [])
                if cand is not dyn_f
                and not any(cand is r for r in removed_objs)
                and _is_static_side(cand)
            ]
            if not static_cands:
                continue

            dyn_anchors = extract_anchors(dyn_f)
            dyn_has_ctx = has_entity_context(dyn_anchors)

            exact_hits: list[tuple[dict, dict | None]] = []
            fallback_hits: list[tuple[dict, str, dict | None]] = []
            for st_c in static_cands:
                st_anchors = extract_anchors(st_c)
                tier, matched_anchor = match_pair(st_anchors, dyn_anchors)
                if tier == "exact_method":
                    exact_hits.append((st_c, matched_anchor))
                elif tier in ("class_fallback", "smali_fallback"):
                    fallback_hits.append((st_c, tier, matched_anchor))

            chosen_static: dict | None = None
            chosen_tier = ""
            chosen_anchor: dict[str, Any] | None = None

            if len(exact_hits) == 1:
                chosen_static, chosen_anchor = exact_hits[0]
                chosen_tier = "exact_method"
            elif len(exact_hits) > 1:
                _mark_ambiguous(
                    dyn_f,
                    [c for c, _ in exact_hits],
                    "exact_method",
                    f"Ambiguous runtime join for {canon}: {len(exact_hits)} static findings match the same class and method",
                )
                continue
            elif len(fallback_hits) == 1 and not exact_hits:
                chosen_static, chosen_tier, chosen_anchor = fallback_hits[0]
            elif len(fallback_hits) > 1:
                _mark_ambiguous(
                    dyn_f,
                    [c for c, _, _ in fallback_hits],
                    fallback_hits[0][1],
                    f"Ambiguous runtime join for {canon}: {len(fallback_hits)} static classes match without unique method",
                )
                continue
            elif not dyn_has_ctx:
                if len(static_cands) == 1:
                    chosen_static = static_cands[0]
                    chosen_tier = "rule_fallback"
                else:
                    _mark_ambiguous(
                        dyn_f,
                        static_cands,
                        "rule_fallback",
                        f"Ambiguous runtime join for {canon}: {len(static_cands)} static entities exist and runtime event has no caller entity",
                    )
                    continue
            else:
                # Dynamic carries explicit class/caller context that does not match any static candidate.
                continue

            if chosen_static is not None:
                # Preserve the earlier position in merged so ordering matches input priority,
                # while keeping static rule_id, location, snippet, and anchor confidence intact.
                dyn_idx = next((idx for idx, item in enumerate(merged) if item is dyn_f), -1)
                st_idx = next((idx for idx, item in enumerate(merged) if item is chosen_static), -1)
                if dyn_idx != -1 and dyn_idx < st_idx:
                    static_snapshot = dict(chosen_static)
                    static_copy = dict(chosen_static)
                    _fold(static_copy, dyn_f, "cross-engine", canon)
                    _apply_link_metadata(static_copy, static_snapshot, dyn_f, chosen_tier, chosen_anchor)
                    merged[dyn_idx] = static_copy
                    # Keep rule_hits pointing to the surviving merged object so a second
                    # dynamic hit on the same static entity merges into static_copy too.
                    idx_r = next((idx for idx, item in enumerate(by_rule[canon]) if item is chosen_static), -1)
                    if idx_r != -1:
                        by_rule[canon][idx_r] = static_copy
                    if st_idx != -1:
                        removed_idxs.add(st_idx)
                    removed_objs.append(chosen_static)
                else:
                    static_snapshot = dict(chosen_static)
                    _fold(chosen_static, dyn_f, "cross-engine", canon)
                    _apply_link_metadata(chosen_static, static_snapshot, dyn_f, chosen_tier, chosen_anchor)
                    if dyn_idx != -1:
                        removed_idxs.add(dyn_idx)
                    removed_objs.append(dyn_f)

        if removed_idxs:
            merged = [item for idx, item in enumerate(merged) if idx not in removed_idxs]

    if corr_enabled:
        _link_endpoint_corroboration(merged)
        _annotate_conflicts(merged, observations=observations)

    if log_summary and merge_stats:
        total_folded = sum(v["count"] for v in merge_stats.values())
        ordered = sorted(merge_stats.items(), key=lambda kv: (-kv[1]["count"], kv[0]))
        parts = [
            f"{C.redact(rule_id)} x{info['count']} ({'+'.join(sorted(info['reasons']))})"
            for rule_id, info in ordered[:8]
        ]
        if len(ordered) > 8:
            parts.append(f"+{len(ordered) - 8} more rule(s)")
        C.info(
            f"deduplicated {total_folded} finding(s) ({len(findings)} -> {len(merged)}): {', '.join(parts)}",
            module="report",
        )
    return merged
