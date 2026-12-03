"""Vendored OWASP MASVS v2.1.0, MASWE v1.0.0, and MASTG v2.0.0 taxonomy loader and validator."""
from __future__ import annotations

import copy
import json
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_DIR = Path(__file__).resolve().parent / "catalog"


@lru_cache(maxsize=8)
def _load_catalog_raw(filename: str) -> dict[str, Any]:
    """Read and cache a vendored JSON catalogue from ``audit/lib/catalog/``."""
    path = CATALOG_DIR / filename
    return json.loads(path.read_text(encoding="utf-8"))


def load_catalog(filename: str) -> dict[str, Any]:
    """Load a vendored JSON catalogue from ``audit/lib/catalog/`` (safe copy)."""
    return copy.deepcopy(_load_catalog_raw(filename))


@lru_cache(maxsize=1)
def valid_masvs_controls() -> frozenset[str]:
    """Return the exact set of 24 OWASP MASVS v2.1.0 control IDs."""
    doc = _load_catalog_raw("masvs_v2.json")
    return frozenset(c["id"] for c in doc["controls"])


@lru_cache(maxsize=1)
def valid_maswe_ids() -> frozenset[str]:
    """Return the exact set of 78 OWASP MASWE v1.0.0 weakness IDs."""
    doc = _load_catalog_raw("maswe_v1.json")
    return frozenset(w["id"] for w in doc["weaknesses"])


@lru_cache(maxsize=1)
def valid_mastg_tests() -> frozenset[str]:
    """Return the exact set of 114 OWASP MASTG v2.0.0 Android test IDs."""
    doc = _load_catalog_raw("mastg_v2_android.json")
    return frozenset(t["id"] for t in doc["tests"])


@lru_cache(maxsize=1)
def valid_ios_mastg_tests() -> frozenset[str]:
    """Return the curated set of OWASP MASTG v2.0.0 iOS test IDs."""
    doc = _load_catalog_raw("mastg_v2_ios.json")
    return frozenset(t["id"] for t in doc["tests"])


def rule_taxonomy(platform: str | None = None) -> dict[str, dict[str, Any]]:
    """Return a fresh copy of the per-rule taxonomy map keyed by canonical rule ID.

    ``platform`` defaults to ``None`` (Android/shared rules for backward
    compatibility with existing callers); ``"ios"`` returns the iOS rule map,
    and ``"all"`` returns both merged.
    """
    doc = load_catalog("rule_taxonomy.json")
    plat = str(platform or "").strip().lower()
    if plat == "ios":
        return dict(doc.get("ios_rules", {}))
    if plat == "all":
        merged = dict(doc.get("rules", {}))
        merged.update(doc.get("ios_rules", {}))
        return merged
    return dict(doc.get("rules", {}))


def ios_rule_taxonomy() -> dict[str, dict[str, Any]]:
    """Return a fresh copy of the iOS per-rule taxonomy map."""
    return rule_taxonomy(platform="ios")


def is_valid_masvs(control_id: str, *, allow_empty: bool = False) -> bool:
    """Return True if ``control_id`` is a valid MASVS v2.1.0 control ID."""
    if not control_id:
        return allow_empty
    return control_id in valid_masvs_controls()


def lookup_rule(rule_id: str) -> dict[str, Any] | None:
    """Return taxonomy metadata (masvs, maswe, mastg_tests, cwe) for ``rule_id``."""
    return rule_taxonomy(platform="all").get(rule_id)
