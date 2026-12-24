"""Remediation-example catalog: before/after secure-coding snippets per rule.

The catalog (``audit/lib/catalog/remediation_examples.json``) is keyed by
canonical rule ID and holds one concise insecure/secure snippet pair per
covered rule, in the language that best illustrates the fix (Java and Kotlin
for Android rules, Swift for iOS rules, XML for manifest / Info.plist /
entitlements rules).  Keeping the snippets out of the rule tables keeps every
rule definition small while the report renderers attach the guidance only
where an entry exists.

The loader mirrors ``masvs_taxonomy``: cached raw read from the vendored
catalog directory, defensive copies out, and structural validation that fails
loudly (``RemediationCatalogError``) so a malformed catalog is caught by the
unit tests instead of silently rendering nothing.  Rule-ID membership is
deliberately *not* checked here - the registries live in ``lib.rules``,
``lib.rules_manifest`` and ``lib.ios.rules_ios``, and the dedicated unit test
asserts every catalog key exists in one of them so a renamed or misspelled ID
breaks the suite rather than the report.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

CATALOG_FILENAME = "remediation_examples.json"
CATALOG_PATH = Path(__file__).resolve().parent / "catalog" / CATALOG_FILENAME

# Snippet languages the catalog may declare.  Renderers key their code-fence
# info strings and human labels on these values.
LANGUAGES: frozenset[str] = frozenset({"java", "kotlin", "swift", "xml"})

# Human-readable language labels for report prose ("Remediation example (Java)").
LANGUAGE_LABELS: dict[str, str] = {
    "java": "Java",
    "kotlin": "Kotlin",
    "swift": "Swift",
    "xml": "XML",
}

# Upper bound per snippet: the examples are minimal illustrative patterns, not
# tutorials; anything longer belongs in documentation, not the report.
_MAX_SNIPPET_CHARS = 900

_ENTRY_KEYS = frozenset({"language", "insecure", "secure", "note"})
_REQUIRED_KEYS = frozenset({"language", "insecure", "secure"})


class RemediationCatalogError(ValueError):
    """The remediation-example catalog is malformed and cannot be trusted."""


def _validate_entry(rule_id: str, entry: Any) -> dict[str, str]:
    """Validate one rule entry; returns the normalized {language, insecure, secure, note} dict."""
    where = f"remediation_examples[{rule_id!r}]"
    if not isinstance(entry, dict):
        raise RemediationCatalogError(f"{where}: entry must be an object")
    unknown = sorted(set(entry) - _ENTRY_KEYS)
    if unknown:
        raise RemediationCatalogError(f"{where}: unknown keys {unknown}")
    missing = sorted(_REQUIRED_KEYS - set(entry))
    if missing:
        raise RemediationCatalogError(f"{where}: missing keys {missing}")
    language = str(entry.get("language") or "").strip().lower()
    if language not in LANGUAGES:
        raise RemediationCatalogError(
            f"{where}: language {language!r} not in {sorted(LANGUAGES)}"
        )
    normalized: dict[str, str] = {"language": language}
    for key in ("insecure", "secure", "note"):
        if key not in entry:
            continue
        value = entry[key]
        if not isinstance(value, str) or not value.strip():
            raise RemediationCatalogError(f"{where}: {key!r} must be a non-empty string")
        if len(value) > _MAX_SNIPPET_CHARS:
            raise RemediationCatalogError(
                f"{where}: {key!r} exceeds the {_MAX_SNIPPET_CHARS}-char snippet bound"
            )
        # A line consisting only of backticks would close the adaptive code
        # fence the renderers open around the snippet; keep such payloads out
        # of the catalog instead of relying on the renderer guard.
        for line in value.splitlines():
            if line.strip() and set(line.strip()) == {"`"}:
                raise RemediationCatalogError(
                    f"{where}: {key!r} contains a backtick-only fence line"
                )
        normalized[key] = value.strip("\n")
    if normalized["insecure"] == normalized["secure"]:
        raise RemediationCatalogError(f"{where}: insecure and secure snippets are identical")
    return normalized


@lru_cache(maxsize=1)
def _load_raw() -> dict[str, dict[str, str]]:
    """Read, validate, and cache the vendored remediation-example catalog."""
    try:
        doc = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RemediationCatalogError(f"remediation catalog unreadable: {exc}") from exc
    if not isinstance(doc, dict):
        raise RemediationCatalogError("remediation catalog root must be an object")
    examples = doc.get("examples")
    if not isinstance(examples, dict):
        raise RemediationCatalogError("remediation catalog must carry an 'examples' object")
    unknown = sorted(set(doc) - {"schema_version", "examples"})
    if unknown:
        raise RemediationCatalogError(f"remediation catalog: unknown top-level keys {unknown}")
    return {rid: _validate_entry(rid, entry) for rid, entry in examples.items()}


def load() -> dict[str, dict[str, str]]:
    """Return a validated fresh copy of the whole catalog (raises on malformed input)."""
    return {rid: dict(entry) for rid, entry in _load_raw().items()}


def known_example_ids() -> frozenset[str]:
    """The canonical rule IDs covered by the catalog."""
    return frozenset(_load_raw())


def examples_for(rule_id: str | None) -> dict[str, str] | None:
    """Return a copy of the catalog entry for *rule_id*, or None when uncovered.

    Lookup canonicalises engine-aliased IDs the same way the report layer does,
    so a MobSF-aliased finding renders the same guidance as its canonical rule.
    Catalog corruption degrades to "no examples" (warned once per process)
    rather than failing a report render; the unit tests call :func:`load`
    directly, which raises, so structural drift still fails the suite.
    """
    from .schema import _canonical_rule_id

    rid = _canonical_rule_id(str(rule_id or "").strip())
    if not rid:
        return None
    try:
        entry = _load_raw().get(rid)
    except (RemediationCatalogError, OSError, ValueError) as exc:
        _warn_once(exc)
        return None
    return dict(entry) if entry else None


_warned = False


def _warn_once(exc: Exception) -> None:
    """Emit a single degraded-catalog warning per process."""
    global _warned
    if not _warned:
        _warned = True
        from . import common as C

        C.warn(f"remediation examples unavailable ({exc}); continuing without them")


def language_label(language: str) -> str:
    """Human-readable label for a catalog language value ('java' -> 'Java')."""
    return LANGUAGE_LABELS.get(str(language or "").strip().lower(), str(language or ""))


__all__ = [
    "CATALOG_FILENAME",
    "CATALOG_PATH",
    "LANGUAGE_LABELS",
    "LANGUAGES",
    "RemediationCatalogError",
    "examples_for",
    "known_example_ids",
    "language_label",
    "load",
]
