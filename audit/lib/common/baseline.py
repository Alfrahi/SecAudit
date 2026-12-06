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
        if rid and rid not in known_rules and rid.lower() not in known_lower and not rid.upper().startswith("ZAP-"):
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
