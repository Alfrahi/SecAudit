"""Accepted-risk baseline loading, matching, and migration.

Parses ``audit/baseline.json`` (v2 instance-scoped entries plus legacy v1
rule-wide entries), matches entries against schema-adapted findings, and applies
suppressions before cross-engine correlation merges findings so raw engine rule
IDs (via ``rule_id`` / ``also_reported_as``) and pre-merge ``finding_id``
values resolve directly.
"""
from __future__ import annotations

import datetime
import functools
import json
import re
from pathlib import Path
from typing import Any

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM
from . import schema as SC
from .report_common import _canonical_rule_id


# Plugin-local rule-id families with an enumerable id space: (family prefix,
# lib module whose source holds the id literals).  Plugin modules must emit
# their rule ids as literal strings for the harvest to see them — a
# dynamically constructed id cannot be harvested and must stay covered by a
# prefix family instead (FLOW-*/MOBSF-* are generated at runtime from
# external data and are accepted by family prefix; IOS-* ids are covered by
# the MASVS taxonomy).
_PLUGIN_RULE_SOURCES: tuple[tuple[str, str], ...] = (
    ("CAPA-", "deep_native.py"),
    ("GHIDRA-", "deep_native.py"),
    ("RIZIN-", "rizin_plugin.py"),
    ("MITM-", "mitmproxy_plugin.py"),
    ("ANDROGUARD-", "androguard_plugin.py"),
    ("SYFT-", "syft_plugin.py"),
    ("OBJECTION-", "objection_plugin.py"),
    ("EXODUS-", "exodus_plugin.py"),
    ("R2FRIDA-", "r2frida_plugin.py"),
)


@functools.lru_cache(maxsize=1)
def _plugin_local_rule_ids() -> frozenset[str]:
    """Literal rule ids emitted by the optional plugin mapping layers.

    Plugin-local ids have no taxonomy or ``RULE_META`` entry, so the owning
    module's source is scanned for its id literals.  This keeps the baseline
    typo check from warning on valid plugin findings without importing the
    plugin modules into this process.  Cached: the sources cannot change
    during a process lifetime.
    """
    ids: set[str] = set()
    lib_dir = Path(__file__).resolve().parent
    for prefix, filename in _PLUGIN_RULE_SOURCES:
        try:
            text = (lib_dir / filename).read_text(encoding="utf-8")
        except OSError:
            C.warn(
                f"plugin rule-id harvest could not read {filename}; "
                f"{prefix}* ids may warn as unknown in baseline checks",
                module="report",
            )
            continue
        pattern = re.compile(rf"\b({re.escape(prefix)}[A-Z0-9]+(?:-[A-Z0-9]+)*)")
        ids.update(pattern.findall(text))
    return frozenset(ids)


def _known_rule_ids() -> set[str]:
    """Return the set of known SecAudit rule IDs and canonical aliases."""
    ids: set[str] = {"SCA-CVE", "SCA-OSV"}
    try:
        from . import masvs_taxonomy as MT
        ids.update(MT.rule_taxonomy(platform="all").keys())
    except (ImportError, FileNotFoundError, OSError, AttributeError):
        pass
    for r in list(RC.RULES) + list(RC.NATIVE_RULES) + list(RC.SMALI_RULES):
        if r.get("id"):
            ids.add(str(r["id"]))
    ids.update(RM.MANIFEST_RULES.keys())
    ids.update(_plugin_local_rule_ids())
    for alias, canon in SC.CANONICAL_ALIASES.items():
        ids.add(alias)
        ids.add(canon)
    return ids


def _finding_id_of(f: dict) -> str:
    """Return a finding's stable finding_id, computing it lazily for raw dicts."""
    fid = str(f.get("finding_id") or "").strip()
    if fid:
        return fid
    try:
        return SC.adapt_finding(f).finding_id
    except SC.SchemaValidationError:
        return ""


def _entity_id_and_type(f: dict) -> tuple[str, str]:
    """Return ``(entity_id, entity_type)`` for a finding dict."""
    ent = f.get("entity")
    if isinstance(ent, dict) and ent.get("id"):
        return str(ent.get("id") or "").strip(), str(ent.get("type") or "").strip()
    try:
        adapted = SC.adapt_finding(f)
        return adapted.entity.id, adapted.entity.type
    except SC.SchemaValidationError:
        loc = str(f.get("location") or f.get("cls") or "").strip()
        if loc and not loc.startswith(("http://", "https://")):
            loc = re.sub(r":\d+(?::\d+)?$", "", loc)
        return loc, ""


def _rule_matches_entry(entry_rule: str, f: dict) -> bool:
    """True if ``entry_rule`` matches raw, canonical, or alias rule IDs of ``f``."""
    target = entry_rule.strip()
    if not target:
        return False
    candidates = {
        str(f.get("rule_id") or "").strip(),
        str(f.get("canonical_rule_id") or "").strip(),
        _canonical_rule_id(str(f.get("rule_id") or "").strip()),
    }
    for alias in (f.get("also_reported_as") or []):
        if alias:
            candidates.add(str(alias).strip())
    if target in candidates:
        return True
    t_low = target.lower()
    return any(c.lower() == t_low for c in candidates if c)


def _entity_matches_entry(entry_entity: Any, f: dict) -> bool:
    """True if ``entry_entity`` (string ID or ``{id, type?}`` dict) matches ``f``."""
    f_eid, f_etype = _entity_id_and_type(f)
    if not f_eid:
        return False
    if isinstance(entry_entity, dict):
        eid = str(entry_entity.get("id") or "").strip()
        etype = str(entry_entity.get("type") or "").strip()
        if not eid or eid != f_eid:
            return False
        if etype and etype != f_etype:
            return False
        return True
    if isinstance(entry_entity, str):
        return entry_entity.strip() == f_eid
    return False


def _entry_label(entry: dict) -> str:
    fid = str(entry.get("finding_id") or "").strip()
    rid = str(entry.get("rule_id") or "").strip()
    ent = entry.get("entity")
    if fid and rid:
        return f"finding_id={fid} ({rid})"
    if fid:
        return f"finding_id={fid}"
    if ent and rid:
        ent_id = ent.get("id") if isinstance(ent, dict) else str(ent)
        return f"entity={ent_id} ({rid})"
    return rid or "unknown"


def _resolve_ref_date(today: datetime.date | str | None) -> datetime.date:
    """Parse ``today`` or fall back to current date with a warning if invalid."""
    if today is None:
        return datetime.date.today()
    parsed = C.parse_iso_date(today)
    if parsed is None:
        C.warn(f"invalid 'today' date {today!r}; falling back to current date", module="report")
        return datetime.date.today()
    return parsed


def load_baseline(
    *,
    validate: bool = True,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Accepted-risk suppressions from audit/baseline.json.

    Supports v2 (``finding_id`` and ``entity``+``rule_id`` scoped entries with
    ``expires``) and legacy v1 (rule-wide ``rule_id``) entries. Unparsable
    structures are ignored so a syntax error cannot silently disable reporting.
    """
    data = C.read_json(C.baseline_path(), {}) or {}
    if not isinstance(data, dict):
        if validate:
            C.warn("baseline root must be a JSON object", module="report")
        return []
    entries = data.get("suppressions")
    if not isinstance(entries, list):
        if validate and entries is not None:
            C.warn("baseline 'suppressions' must be a JSON array", module="report")
        return []
    if validate:
        for w in C.validate_baseline_data(data, known_rules=_known_rule_ids(), today=today):
            C.warn(w, module="report")
    return [
        e for e in entries
        if isinstance(e, dict) and (str(e.get("finding_id") or "").strip() or str(e.get("rule_id") or "").strip())
    ]


def _expired_baseline_entries(
    package: str | None = None,
    *,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Return expired baseline entries applicable to ``package`` (or unscoped)."""
    entries = load_baseline(validate=False)
    ref_date = _resolve_ref_date(today)
    expired: list[dict] = []
    for e in entries:
        pkg_scope = str(e.get("package") or "").strip()
        if pkg_scope and pkg_scope != (package or ""):
            continue
        exp_raw = e.get("expires")
        if exp_raw is None or str(exp_raw).strip() == "":
            continue
        exp_date = C.parse_iso_date(exp_raw)
        if exp_date is not None and ref_date > exp_date:
            expired.append(dict(e))
    return expired


def apply_baseline(
    findings: list[dict],
    package: str | None = None,
    *,
    cfg: C.Config | dict | None = None,
    today: datetime.date | str | None = None,
) -> list[dict]:
    """Mark suppressed findings; they no longer affect score or summary tables.

    Under baseline v2 (default, ``report.baseline_v2: true``):
    - ``finding_id``-scoped entries suppress only the matching finding instance.
    - ``entity`` + ``rule_id`` entries suppress matching entity/rule instances.
    - Legacy rule-wide entries (``rule_id`` without ``finding_id`` or ``entity``)
      still suppress matching rules, emit a ``legacy_scope=true`` warning, and
      carry ``legacy_scope=True`` metadata.
    - Entries with ``expires`` past ``today`` are skipped with a warning.
    - Unknown ``rule_id`` values and unmatched scoped entries emit warnings.
    """
    entries = load_baseline(validate=False)
    if not entries:
        return findings

    v2_enabled = bool(C.as_config(cfg).get("report.baseline_v2", True))
    ref_date = _resolve_ref_date(today)
    if not v2_enabled:
        for e in entries:
            scope = str(e.get("package") or "").strip()
            if scope and scope != (package or ""):
                continue
            exp_raw = e.get("expires")
            exp_str = str(exp_raw).strip() if exp_raw is not None else ""
            if exp_str:
                exp_date = C.parse_iso_date(exp_str)
                if exp_date is None:
                    C.warn(
                        f"baseline entry {_entry_label(e)} has invalid expires '{exp_str}' (not applied)",
                        module="report",
                    )
                    continue
                if ref_date > exp_date:
                    C.warn(
                        f"baseline entry {_entry_label(e)} expired on {exp_date.isoformat()} (not applied)",
                        module="report",
                    )
                    continue
            e_rid = str(e.get("rule_id") or "").strip()
            if not e_rid:
                continue
            for f in findings:
                if f.get("suppressed"):
                    continue
                if not _rule_matches_entry(e_rid, f):
                    continue
                f["suppressed"] = True
                f["suppression"] = {
                    "reason": str(e.get("reason") or "accepted risk"),
                    "by": str(e.get("by") or ""),
                    "date": str(e.get("date") or ""),
                    "scope": scope or "all packages",
                }
        return findings

    known_ids = _known_rule_ids()
    known_lower_ids = {k.lower() for k in known_ids}

    for w in C.check_rule_id_typos(entries, known_ids):
        C.warn(w, module="report")

    raw_data = C.read_json(C.baseline_path(), {}) or {}
    if isinstance(raw_data, dict) and isinstance(raw_data.get("suppressions"), list):
        for idx, raw_e in enumerate(raw_data["suppressions"]):
            if isinstance(raw_e, dict):
                r_fid = str(raw_e.get("finding_id") or "").strip()
                r_rid = str(raw_e.get("rule_id") or "").strip()
                r_ent = raw_e.get("entity")
                if not r_fid and not r_rid and r_ent is not None and str(r_ent).strip():
                    C.warn(
                        f"baseline entry [{idx}] has 'entity' without 'finding_id' or 'rule_id' (ignored)",
                        module="report",
                    )

    for e in entries:
        pkg_scope = str(e.get("package") or "").strip()
        if pkg_scope and pkg_scope != (package or ""):
            continue

        exp_raw = e.get("expires")
        exp_str = str(exp_raw).strip() if exp_raw is not None else ""
        if exp_str:
            exp_date = C.parse_iso_date(exp_str)
            if exp_date is None:
                C.warn(
                    f"baseline entry {_entry_label(e)} has invalid expires '{exp_str}' (not applied)",
                    module="report",
                )
                continue
            if ref_date is not None and ref_date > exp_date:
                C.warn(
                    f"baseline entry {_entry_label(e)} expired on {exp_date.isoformat()} (not applied)",
                    module="report",
                )
                continue

        e_fid = str(e.get("finding_id") or "").strip()
        e_ent = e.get("entity")
        e_rid = str(e.get("rule_id") or "").strip()

        if e_fid:
            scope_type = "finding_id"
            legacy_scope = False
            scope_label = f"finding_id:{e_fid}" + (f" ({pkg_scope})" if pkg_scope else "")
        elif e_ent is not None and str(e_ent).strip():
            if isinstance(e_ent, dict) and not str(e_ent.get("id") or "").strip():
                C.warn(f"baseline entry {_entry_label(e)} has empty entity id (not applied)", module="report")
                continue
            scope_type = "entity"
            legacy_scope = False
            ent_id = e_ent.get("id") if isinstance(e_ent, dict) else str(e_ent).strip()
            scope_label = f"entity:{ent_id}" + (f" ({pkg_scope})" if pkg_scope else "")
        else:
            scope_type = "rule_wide"
            legacy_scope = True
            scope_label = f"rule-wide ({pkg_scope or 'all packages'})"
            C.warn(
                f"baseline entry for '{e_rid}' uses legacy rule-wide scope "
                "(legacy_scope=true); migrate to finding_id or entity scope",
                module="report",
            )

        matched_any = False
        for f in findings:
            if f.get("suppressed"):
                continue
            if scope_type == "finding_id":
                f_fid = _finding_id_of(f)
                if not f_fid or f_fid != e_fid:
                    continue
                if e_rid and not _rule_matches_entry(e_rid, f):
                    continue
                if e_ent is not None and str(e_ent).strip() and not _entity_matches_entry(e_ent, f):
                    continue
            elif scope_type == "entity":
                if e_rid and not _rule_matches_entry(e_rid, f):
                    continue
                if not _entity_matches_entry(e_ent, f):
                    continue
            else:
                if not e_rid or not _rule_matches_entry(e_rid, f):
                    continue

            matched_any = True
            f["suppressed"] = True
            sup_meta: dict[str, Any] = {
                "reason": str(e.get("reason") or "accepted risk"),
                "by": str(e.get("by") or ""),
                "date": str(e.get("date") or ""),
                "scope": scope_label,
                "scope_type": scope_type,
                "legacy_scope": legacy_scope,
            }
            if exp_str:
                sup_meta["expires"] = exp_str
            if pkg_scope:
                sup_meta["package"] = pkg_scope
            f_fid_val = _finding_id_of(f)
            if f_fid_val:
                sup_meta["finding_id"] = f_fid_val
            if scope_type == "entity":
                sup_meta["entity"] = e_ent.get("id") if isinstance(e_ent, dict) else str(e_ent).strip()
            f["suppression"] = sup_meta

        if not matched_any and findings:
            # A finding_id- or entity-scoped id that matches nothing is stale
            # or mistyped, and a package-scoped entry points at the wrong
            # app.  A rule-wide entry whose id the typo check cannot validate
            # (runtime-generated id spaces are accepted by prefix, so its
            # typo check is blind there) may be a typo — silence would read
            # as an accepted risk that suppresses nothing.  A known rule-wide
            # id that simply did not fire in this app stays quiet: the
            # identifier is fine, the rule just did not occur here.  The
            # trade-off is inherent: a *valid* id in a runtime-generated
            # space (MOBSF-PERM, FLOW-CRYPTO-EXEC — unaliased and
            # unenumerable) is indistinguishable from a typo, so it warns
            # too when it does not fire here.  That is deliberate and
            # fail-safe: the warning is advisory, and silencing it would
            # reintroduce the silent no-op this check exists to prevent.
            rid_unknown = bool(e_rid) and e_rid not in known_ids and e_rid.lower() not in known_lower_ids
            if scope_type in ("finding_id", "entity") or pkg_scope or rid_unknown:
                C.warn(
                    f"baseline entry {_entry_label(e)} matched no finding "
                    "(verify identifier for typos or stale entries)",
                    module="report",
                )
    return findings


def migrate_baseline(
    data: dict[str, Any],
    findings: list[dict[str, Any]] | dict[str, list[dict[str, Any]]] | None = None,
    *,
    default_expires: str = "",
    expires_days: int = 90,
    today: datetime.date | str | None = None,
) -> dict[str, Any]:
    """Convert a v1 baseline dict into an instance-scoped v2 baseline dict.

    When ``findings`` (a list of finding dicts, or a ``{package: findings}``
    mapping) are provided, legacy rule-wide entries are expanded into
    ``finding_id``-scoped v2 entries for every matching finding. Unmatched
    legacy entries are retained with ``legacy_scope=True`` and an expiry date.

    A flat list is treated as unscoped: each finding's package is taken from
    ``_apk_package``/``package`` when present. Callers that need per-package
    scope preserved should pass a ``{package: findings}`` mapping instead.
    """
    ref_date = C.parse_iso_date(today) if today is not None else datetime.date.today()
    if default_expires:
        exp_default = default_expires
    elif ref_date is not None:
        exp_default = (ref_date + datetime.timedelta(days=max(1, int(expires_days)))).isoformat()
    else:
        exp_default = ""

    by_pkg: dict[str, list[dict[str, Any]]] = {}
    flat_mode = isinstance(findings, list)
    if isinstance(findings, dict):
        for pkg_name, flist in findings.items():
            if isinstance(flist, list):
                by_pkg[str(pkg_name or "")] = flist
    elif flat_mode:
        for f in findings:
            if not isinstance(f, dict):
                continue
            pkg_name = str(f.get("_apk_package") or f.get("package") or "").strip()
            by_pkg.setdefault(pkg_name, []).append(f)

    raw_entries = (data.get("suppressions") if isinstance(data, dict) else None) or []
    out_entries: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()

    def _entity_scope_key(ent: Any) -> str:
        """Canonical key for an entry's entity scope, mirroring the matching
        semantics of ``_entity_matches_entry``: a ``(type, id)`` pair where
        an absent or empty type means no type constraint.

        Semantically identical scopes (a string entity, the equivalent
        ``{"id": ...}`` dict, a dict with an empty ``type``) dedupe to one
        key, while scopes that would match different findings never collide
        — a string entity's *value* is its id, whatever it looks like.
        """
        if isinstance(ent, dict):
            eid = str(ent.get("id") or "").strip()
            etype = str(ent.get("type") or "").strip()
            return json.dumps([etype, eid])
        stripped = str(ent or "").strip()
        return json.dumps(["", stripped]) if stripped else ""

    def _append_unique(item: dict[str, Any]) -> None:
        key = (
            str(item.get("finding_id") or ""),
            str(item.get("rule_id") or ""),
            str(item.get("package") or ""),
            _entity_scope_key(item.get("entity")),
        )
        if key not in seen_keys:
            seen_keys.add(key)
            out_entries.append(item)

    for entry in raw_entries:
        if not isinstance(entry, dict):
            continue
        fid = str(entry.get("finding_id") or "").strip()
        rid = str(entry.get("rule_id") or "").strip()
        ent = entry.get("entity")
        pkg_scope = str(entry.get("package") or "").strip()
        exp_val = str(entry.get("expires") or "").strip() or exp_default

        if fid or ent:
            migrated = dict(entry)
            if exp_val:
                migrated["expires"] = exp_val
            _append_unique(migrated)
            continue

        if not rid:
            continue

        candidate_pairs: list[tuple[str, dict[str, Any]]] = []
        for pkg_name, flist in by_pkg.items():
            if pkg_scope and pkg_name and pkg_scope != pkg_name:
                continue
            if pkg_scope and not pkg_name and not flat_mode:
                continue
            for f in flist:
                if _rule_matches_entry(rid, f):
                    candidate_pairs.append((pkg_scope or pkg_name, f))

        if candidate_pairs:
            for matched_pkg, f in candidate_pairs:
                f_fid = _finding_id_of(f)
                f_eid, _ = _entity_id_and_type(f)
                canon_rid = str(
                    f.get("canonical_rule_id")
                    or _canonical_rule_id(str(f.get("rule_id") or rid))
                )
                v2_entry: dict[str, Any] = {}
                if f_fid:
                    v2_entry["finding_id"] = f_fid
                v2_entry["rule_id"] = canon_rid
                if f_eid:
                    v2_entry["entity"] = f_eid
                if matched_pkg:
                    v2_entry["package"] = matched_pkg
                if exp_val:
                    v2_entry["expires"] = exp_val
                v2_entry["reason"] = str(entry.get("reason") or "accepted risk")
                if entry.get("by"):
                    v2_entry["by"] = str(entry["by"])
                if entry.get("date"):
                    v2_entry["date"] = str(entry["date"])
                _append_unique(v2_entry)
        else:
            fallback = dict(entry)
            if exp_val:
                fallback["expires"] = exp_val
            fallback["legacy_scope"] = True
            _append_unique(fallback)

    result: dict[str, Any] = {
        "version": 2,
    }
    if isinstance(data, dict) and "_doc" in data:
        result["_doc"] = data["_doc"]
    if isinstance(data, dict) and "_example" in data:
        result["_example"] = data["_example"]
    result["suppressions"] = out_entries
    return result


def _load_baseline_document(path: Path) -> dict[str, Any]:
    """Load an existing baseline JSON document strictly, refusing symlinks or corrupt JSON."""
    p = Path(path)
    if p.is_symlink():
        raise ValueError(f"refusing to read symlinked baseline file: {p}")
    if not p.exists():
        return {"version": 2, "suppressions": []}
    if not p.is_file():
        raise ValueError(f"baseline path is not a regular file: {p}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read baseline file {p}: {type(exc).__name__}") from exc
    if not isinstance(doc, dict):
        raise ValueError(f"baseline root must be a JSON object: {p}")
    entries = doc.get("suppressions")
    if entries is None:
        doc["suppressions"] = []
    elif not isinstance(entries, list):
        raise ValueError(f"baseline 'suppressions' must be a JSON array: {p}")
    return doc


def list_suppressions(path: Path | None = None) -> list[dict[str, Any]]:
    """Return all suppression entries from *path* (default: ``audit/baseline.json``)."""
    target = Path(path) if path is not None else C.baseline_path()
    doc = _load_baseline_document(target)
    return [dict(e) for e in doc["suppressions"] if isinstance(e, dict)]


def add_suppression(
    path: Path | None = None,
    *,
    rule_id: str = "",
    reason: str = "",
    package: str = "",
    finding_id: str = "",
    entity: str = "",
    by: str = "",
    expires: str = "",
    date: str = "",
) -> dict[str, Any]:
    """Validate and append one suppression entry to *path* atomically."""
    target = Path(path) if path is not None else C.baseline_path()
    doc = _load_baseline_document(target)
    entry: dict[str, Any] = {}
    fid = str(finding_id or "").strip()
    rid = str(rule_id or "").strip()
    pkg = str(package or "").strip()
    ent = str(entity or "").strip()
    rsn = str(reason or "").strip()
    who = str(by or "").strip()
    exp = str(expires or "").strip()
    dt = str(date or "").strip() or datetime.date.today().isoformat()
    if fid:
        entry["finding_id"] = fid
    if rid:
        entry["rule_id"] = rid
    if ent:
        entry["entity"] = ent
    if pkg:
        entry["package"] = pkg
    if exp:
        entry["expires"] = exp
    entry["reason"] = rsn
    if who:
        entry["by"] = who
    entry["date"] = dt
    errors = C.validate_suppression_entry(entry, known_rules=_known_rule_ids())
    if errors:
        raise ValueError("; ".join(errors))
    suppressions = doc.setdefault("suppressions", [])
    for existing in suppressions:
        if not isinstance(existing, dict):
            continue
        raw_ex_ent = existing.get("entity")
        ex_ent = (
            str(raw_ex_ent.get("id") or "").strip()
            if isinstance(raw_ex_ent, dict)
            else str(raw_ex_ent or "").strip()
        )
        if (
            str(existing.get("finding_id") or "").strip() == fid
            and str(existing.get("rule_id") or "").strip().lower() == rid.lower()
            and str(existing.get("package") or "").strip() == pkg
            and ex_ent == ent
        ):
            raise ValueError("matching suppression entry already exists")
    suppressions.append(entry)
    doc.setdefault("version", 2)
    C.write_json(target, doc)
    return entry


def remove_suppression(
    path: Path | None = None,
    *,
    rule_id: str = "",
    package: str | None = None,
    finding_id: str = "",
) -> int:
    """Remove matching suppression entries from *path* and return the removed count."""
    target = Path(path) if path is not None else C.baseline_path()
    fid = str(finding_id or "").strip()
    rid = str(rule_id or "").strip().lower()
    if not fid and not rid:
        raise ValueError("remove requires --rule-id or --finding-id")
    doc = _load_baseline_document(target)
    kept: list[Any] = []
    removed = 0
    for existing in doc["suppressions"]:
        if not isinstance(existing, dict):
            kept.append(existing)
            continue
        match = True
        if fid:
            match = str(existing.get("finding_id") or "").strip() == fid
        if match and rid:
            match = str(existing.get("rule_id") or "").strip().lower() == rid
        if match and package is not None:
            match = str(existing.get("package") or "").strip() == str(package).strip()
        if match:
            removed += 1
        else:
            kept.append(existing)
    if removed:
        doc["suppressions"] = kept
        C.write_json(target, doc)
    return removed


def validate_baseline_file(path: Path | None = None, *, must_exist: bool = False) -> list[str]:
    """Validate a baseline JSON file strictly and return all warnings/errors."""
    target = Path(path) if path is not None else C.baseline_path()
    if must_exist and not target.exists() and not target.is_symlink():
        raise ValueError(f"baseline file not found: {target}")
    doc = _load_baseline_document(target)
    warnings = C.validate_baseline_data(doc, known_rules=_known_rule_ids())
    for idx, entry in enumerate(doc["suppressions"]):
        if not isinstance(entry, dict):
            continue
        if not str(entry.get("reason") or "").strip():
            warnings.append(f"baseline entry [{idx}] missing required non-empty 'reason'")
        raw_date = entry.get("date")
        if raw_date is not None and str(raw_date).strip() != "" and C.parse_iso_date(raw_date) is None:
            warnings.append(f"baseline entry [{idx}] invalid date '{raw_date}'; expected YYYY-MM-DD")
    return warnings
