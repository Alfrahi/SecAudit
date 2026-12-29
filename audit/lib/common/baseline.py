"""Baseline accepted-risk suppression data validation."""
from __future__ import annotations

import datetime
import difflib
import re
from pathlib import Path


def baseline_path() -> Path:
    """Accepted-risk suppressions (tracked config, no secrets by policy)."""
    from .. import common as C
    return C.AUDIT / "baseline.json"


def parse_iso_date(value) -> datetime.date | None:
    """Parse a ``YYYY-MM-DD`` (or ISO-8601 datetime prefix) string into a date."""
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    if not isinstance(value, str):
        return None
    raw = value.strip()
    if not raw:
        return None
    head = raw[:10]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", head):
        return None
    try:
        return datetime.date.fromisoformat(head)
    except ValueError:
        return None


# Rule-id families owned by optional plugin stages or the iOS scanner.  They
# carry no taxonomy/RULE_META entry, so unknown members are validated against
# their own family only: a typo of a plugin id must never be "suggested" a
# cross-family lookalike.
PLUGIN_RULE_ID_PREFIXES: tuple[str, ...] = (
    "ANDROGUARD-",
    "CAPA-",
    "EXODUS-",
    "FLOW-",
    "GHIDRA-",
    "IOS-",
    "MITM-",
    "MOBSF-",
    "OBJECTION-",
    "R2FRIDA-",
    "RIZIN-",
    "SYFT-",
)

# Families whose ids are generated at runtime from external data (taint
# source/sink pairs, MobSF API rule keys): any member starting with the
# prefix is accepted without a warning because the id space cannot be
# enumerated up front — typos inside these families cannot be detected.
# Where the emitting plugin defines an authoritative id shape, it is
# mirrored here so degenerate entries (e.g. a truncated "FLOW-") still warn.
DYNAMIC_PLUGIN_RULE_ID_PREFIXES: tuple[str, ...] = (
    "FLOW-",
    "MOBSF-",
)

# MobSF ids are free-form external data (lowercase API rule keys such as
# ``MOBSF-android_aes_ecb``, upper-cased Mach-O keys) with no authoritative
# shape, so only FLOW- carries one — the flowdroid plugin's own rule regex,
# copied verbatim (anchors included) and pinned by a test against it.
# The gate deliberately matches against the upper-cased entry: baseline rule
# matching is case-insensitive, so a case variant of a valid id ("FLOW-a-b")
# suppresses correctly and must not warn; only degenerate shapes do.
DYNAMIC_PLUGIN_ID_SHAPES: dict[str, str] = {
    "FLOW-": r"^FLOW-[A-Z0-9]+(?:-[A-Z0-9]+)+$",
}


def _plugin_rule_id_prefix(rule_id: str) -> str | None:
    """Return the plugin family prefix ``rule_id`` starts with, if any."""
    upper = rule_id.upper()
    for prefix in PLUGIN_RULE_ID_PREFIXES:
        if upper.startswith(prefix):
            return prefix
    return None


def check_rule_id_typos(
    entries: list[dict],
    known_rules: set[str] | frozenset[str] | None,
) -> list[str]:
    """Return warning messages for baseline entries with unknown ``rule_id`` values."""
    if not known_rules:
        return []
    known_lower = {str(kr).lower(): str(kr) for kr in known_rules}
    known_upper = [str(kr).upper() for kr in known_rules]
    warnings: list[str] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        rid = str(entry.get("rule_id") or "").strip()
        if not rid or rid in known_rules or rid.lower() in known_lower:
            continue
        if rid.upper().startswith("ZAP-"):
            continue
        prefix = _plugin_rule_id_prefix(rid)
        if prefix and rid.upper().startswith(DYNAMIC_PLUGIN_RULE_ID_PREFIXES):
            shape = DYNAMIC_PLUGIN_ID_SHAPES.get(prefix)
            if shape is None or re.fullmatch(shape, rid.upper()):
                # Runtime-generated id space: accepted members are valid.
                continue
            # A degenerate shape falls through to the unknown-id warning
            # below; the family pool is empty, so no suggestion is made.
        if prefix:
            # Suggest only near-exact matches from the same plugin family.
            family_upper = [
                str(kr).upper() for kr in known_rules
                if str(kr).upper().startswith(prefix)
            ]
            suggestion = difflib.get_close_matches(rid.upper(), family_upper, n=1, cutoff=0.6)
        else:
            suggestion = difflib.get_close_matches(rid.upper(), known_upper, n=1, cutoff=0.6)
        hint = f"; did you mean '{known_lower.get(suggestion[0].lower(), suggestion[0])}'?" if suggestion else ""
        warnings.append(f"baseline entry unknown rule_id '{rid}'{hint}")
    return warnings


def validate_baseline_data(
    data,
    *,
    known_rules: set[str] | frozenset[str] | None = None,
    today: datetime.date | str | None = None,
) -> list[str]:
    """Validate parsed baseline JSON data and return advisory warning messages.

    Checks root structure, schema version, per-entry scope keys, ``expires``
    dates, and optional ``rule_id`` membership against ``known_rules`` (with
    close-match typo suggestions).
    """
    warnings: list[str] = []
    if not isinstance(data, dict):
        return ["baseline root must be a JSON object"]

    ver = data.get("version", 1)
    if isinstance(ver, bool) or not isinstance(ver, int) or ver not in (1, 2):
        warnings.append(f"unsupported baseline version {ver!r}; expected 1 or 2")

    entries = data.get("suppressions")
    if entries is None:
        return warnings
    if not isinstance(entries, list):
        warnings.append("baseline 'suppressions' must be a JSON array")
        return warnings

    if today is not None:
        ref_date = parse_iso_date(today)
        if ref_date is None:
            warnings.append(f"invalid 'today' date {today!r}; falling back to current date for expiry checks")
            ref_date = datetime.date.today()
    else:
        ref_date = datetime.date.today()

    valid_entries: list[dict] = []
    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            warnings.append(f"baseline entry [{idx}] must be an object, got {type(entry).__name__}")
            continue
        fid = str(entry.get("finding_id") or "").strip()
        rid = str(entry.get("rule_id") or "").strip()
        ent = entry.get("entity")
        if not fid and not rid:
            if ent is not None and str(ent).strip():
                warnings.append(
                    f"baseline entry [{idx}] has 'entity' without 'finding_id' or 'rule_id' (ignored)"
                )
            else:
                warnings.append(f"baseline entry [{idx}] missing 'finding_id' and 'rule_id'")
            continue

        if ent is not None and isinstance(ent, dict) and not str(ent.get("id") or "").strip():
            warnings.append(f"baseline entry [{idx}] has 'entity' object without 'id'")

        valid_entries.append(entry)

        if not fid and not ent and rid:
            warnings.append(
                f"baseline entry [{idx}] for '{rid}' uses legacy rule-wide scope "
                "(legacy_scope=true); migrate to finding_id or entity scope"
            )

        exp_raw = entry.get("expires")
        if exp_raw is not None and str(exp_raw).strip() != "":
            exp_date = parse_iso_date(exp_raw)
            if exp_date is None:
                warnings.append(f"baseline entry [{idx}] invalid expires date '{exp_raw}'; expected YYYY-MM-DD")
            elif ref_date > exp_date:
                label = fid or rid or f"[{idx}]"
                warnings.append(f"baseline entry '{label}' expired on {exp_date.isoformat()} (not applied)")

    warnings.extend(check_rule_id_typos(valid_entries, known_rules))
    return warnings


def validate_suppression_entry(
    entry: object,
    *,
    known_rules: set[str] | frozenset[str] | None = None,
) -> list[str]:
    """Validate a single baseline suppression entry and return error strings.

    Requires a JSON object with ``finding_id`` or ``rule_id``, a non-empty
    ``reason``, valid ISO dates for ``date`` and ``expires`` when provided,
    and checks ``rule_id`` against ``known_rules`` when supplied.
    """
    errors: list[str] = []
    if not isinstance(entry, dict):
        return [f"baseline entry must be an object, got {type(entry).__name__}"]
    fid = str(entry.get("finding_id") or "").strip()
    rid = str(entry.get("rule_id") or "").strip()
    if not fid and not rid:
        errors.append("baseline entry must specify 'finding_id' or 'rule_id'")
    reason = str(entry.get("reason") or "").strip()
    if not reason:
        errors.append("baseline entry requires a non-empty 'reason'")
    for date_key in ("date", "expires"):
        raw_d = entry.get(date_key)
        if raw_d is not None and str(raw_d).strip() != "":
            if parse_iso_date(raw_d) is None:
                errors.append(f"baseline entry invalid {date_key} date '{raw_d}'; expected YYYY-MM-DD")
    if rid and known_rules:
        errors.extend(check_rule_id_typos([entry], known_rules))
    return errors
