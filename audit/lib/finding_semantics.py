"""Finding-kind, verification-state, and evidence-quality semantics.

Classifies canonical findings along axes that severity and confidence do not
capture, so a reviewer can tell a defect from an indicator, a positive
control, or a measurement gap without reading the rule prose:

- ``finding_kind`` — what the finding *is*: ``vulnerability``,
  ``weakness``, ``configuration_issue``, ``indicator``, ``observation``,
  ``dependency_advisory``, ``positive_control``, ``coverage_gap``.
- ``verification_state`` — how the evidence has been checked:
  ``unverified``, ``static_observed``, ``runtime_corroborated``,
  ``runtime_refuted``, ``manually_validated``, ``needs_review``.
- ``exploitability`` — an explicit exploit assessment (``proven``,
  ``likely``, ``unknown``, ``not_applicable``).  The toolkit NEVER derives
  it: not from confidence, not from occurrence or merge counts, not from a
  runtime "API present" observation.  A producer-supplied value is honored
  when it is in the vocabulary; otherwise the field is omitted, except for
  the kinds where the question cannot apply (positive controls, coverage
  gaps, observations), which default to ``not_applicable``.
- ``evidence_quality`` — a derived, tool-controlled summary of the engine
  provenance behind a finding (which engines reported it, and at what
  strength).  It is always recomputed from the finding's own source
  records, so producers convey their provenance through ``sources`` rather
  than through this field.

Mapping policy (conservative by design — an unrecognised rule stays a
``weakness`` rather than being reclassified, and kind never feeds scoring,
gating, or ``finding_id``):

1. Producer-supplied ``finding_kind``/``verification_state`` values that are
   in the vocabulary win; unknown spellings fall back to the derived value
   instead of rejecting the finding.
2. Positive controls (the ``positive`` flag or the positive-control rule id
   sets) are ``positive_control`` — unless the producer declared a kind
   explicitly, which wins; the ``positive`` flag remains the sole authority
   for scoring and partitioning either way.
3. Measurement markers (coverage gaps, hook errors, truncated/corrupt scan
   results) are ``coverage_gap``.
4. Dependency advisories (the SCA engine and ``SCA-*`` ids) are
   ``dependency_advisory``.
5. A small set of explicit inventory/observation rules (framework
   fingerprints, exported-component inventories, runtime OBS events, SBOM
   component records, cross-platform runtime metadata) are ``observation``.
6. Whole-family defaults where the family is uniform: ``MANIFEST-`` and
   static iOS ``IOS-`` rules declare configuration states;
   ``ZAP-``/``MITM-`` proxy alerts and the artifact-fingerprint scanners
   (``APKID-``, ``EXODUS-``, ``CAPA-``) are ``indicator``.
7. Everything else — code rules, dynamic runtime-behavior rules, native
   analysis, taint leads, unknown plugin families — stays ``weakness``.

Verification state precedence, at adaptation time: arbitration refutation >
review flags > arbitration corroboration > a producer-supplied state > kind
constraints (advisories and coverage gaps are ``unverified``) > a runtime
source > the static-engine default.  After cross-engine merge and
arbitration (``refresh_verification_state``) the structural facts re-lead:
refutation > review > corroboration > kind constraints > a runtime source >
the previously recorded value > the static-engine default — so a runtime
source joined by correlation moves a static finding to
``runtime_corroborated``, while a stored ``manually_validated`` survives
only where no runtime evidence supersedes it.  ``static_observed`` is
claimed only for engines that inspect the artifact or its code; unknown
engines default to ``unverified``.

This module is a leaf: it may import ``lib.common`` only, and reaches the
rule tables through lazy imports so the schema layer (which classifies every
finding during adaptation) never pulls the report package in at import time.
"""
from __future__ import annotations

from typing import Any

from . import common as C

FINDING_KINDS: frozenset[str] = frozenset({
    "vulnerability",
    "weakness",
    "configuration_issue",
    "indicator",
    "observation",
    "dependency_advisory",
    "positive_control",
    "coverage_gap",
})

VERIFICATION_STATES: frozenset[str] = frozenset({
    "unverified",
    "static_observed",
    "runtime_corroborated",
    "runtime_refuted",
    "manually_validated",
    "manually_refuted",
    "needs_review",
})

# CLI shorthand -> canonical manual verification state (never mapped onto
# runtime-observation states runtime_corroborated/runtime_refuted).
CLI_VERIFICATION_STATE_MAP: dict[str, str] = {
    "verified": "manually_validated",
    "refuted": "manually_refuted",
    "needs-review": "needs_review",
}

MANUAL_VERIFICATION_STATES: frozenset[str] = frozenset(CLI_VERIFICATION_STATE_MAP.values())

CLI_EXPLOITABILITY_MAP: dict[str, str] = {
    "proven": "proven",
    "likely": "likely",
    "unknown": "unknown",
    "not-applicable": "not_applicable",
    "not_applicable": "not_applicable",
}

EXPLOITABILITY_VALUES: frozenset[str] = frozenset({
    "proven",
    "likely",
    "unknown",
    "not_applicable",
})

EVIDENCE_QUALITY_LEVELS: frozenset[str] = frozenset({
    "runtime_observed",
    "database_match",
    "multi_engine_static",
    "single_engine_static",
    "unknown",
})

# Kinds for which "how exploitable is it?" has no meaning: the finding does
# not allege an exploitable condition (a control that held, a measurement
# that could not be made, a factual statement about the app).
KIND_EXPLOITABILITY_NOT_APPLICABLE: frozenset[str] = frozenset({
    "positive_control",
    "coverage_gap",
    "observation",
})

# Kinds whose evidence is by definition unverified for exploit purposes: an
# advisory documents a vulnerable version range, a coverage gap records that
# a surface was *not* measured.  Neither is runtime-observed evidence about
# the app, so the runtime-source rule below must not claim corroboration.
KIND_FORCE_UNVERIFIED: frozenset[str] = frozenset({
    "dependency_advisory",
    "coverage_gap",
})

# Engines whose evidence is a runtime observation (instrumentation, proxy
# traffic) rather than artifact inspection.
RUNTIME_ENGINES: frozenset[str] = frozenset({
    "dynamic",
    "zap",
    "mitmproxy",
    "r2frida",
    "objection",
})

# Engines that inspect the artifact or its decoded code statically.
STATIC_OBSERVATION_ENGINES: frozenset[str] = frozenset({
    "static",
    "mobsf",
    "semgrep",
    "flowdroid",
    "androguard",
    "rizin",
    "syft",
    "apkid",
    "exodus",
    "ghidra",
    "capa",
    "osv_scanner",
})

# Rule-id families whose members uniformly flag a response/artifact signal
# for triage rather than identifying a code-level defect.
INDICATOR_RULE_PREFIXES: tuple[str, ...] = (
    "ZAP-",
    "MITM-",
    "APKID-",
    "EXODUS-",
    "CAPA-",
)

# Rule ids that are factual statements about the app (framework/runtime
# fingerprints, component inventories, plain runtime observations) rather
# than defect allegations.
OBSERVATION_RULE_IDS: frozenset[str] = frozenset({
    "MANIFEST-FRAMEWORK",
    "MANIFEST-EXPORTED-COMPONENTS",
    "DYN-SSL-OBS",
    "DYN-NET-OBS",
    "DYN-WEB-OBS",
    "DYN-IOS-NET-OBS",
    "DYN-IOS-SSL-OBS",
    "SYFT-COMPONENT",
    "XPLAT-RN-HERMES",
    "XPLAT-FLUTTER-METADATA",
    "XPLAT-UNITY-IL2CPP",
    "XPLAT-XAMARIN-ASSEMBLIES",
    "XPLAT-CORDOVA-CONFIG",
    "XPLAT-CAPACITOR-CONFIG",
})

# Coverage/measurement markers: the surface could not be measured (hook
# failure, uninstrumented process, corrupt input) or the scan result was
# bounded by a cap.  Suffix-based so every plugin's truncation marker maps
# without enumerating families.
COVERAGE_GAP_RULE_IDS: frozenset[str] = frozenset({
    "DYN-COVERAGE-GAP",
    "DYN-HOOK-ERROR",
    "RIZIN-CORRUPT-ELF",
    "RIZIN-SCAN-INCOMPLETE",
    "ANDROGUARD-CORRUPT-DEX",
})
COVERAGE_GAP_RULE_SUFFIX = "-TRUNCATED"

# Prefix families that declare configuration states rather than code
# patterns.  Static iOS rules inspect Info.plist keys, entitlements, and
# Mach-O hardening flags — build/provisioning configuration.
CONFIGURATION_RULE_PREFIXES: tuple[str, ...] = (
    "MANIFEST-",
    "IOS-",
)

_ADVISORY_RULE_PREFIX = "SCA-"

_EVIDENCE_QUALITY_SUMMARY: dict[str, str] = {
    "runtime_observed": "observed at runtime",
    "database_match": "advisory database match",
    "multi_engine_static": "corroborated by multiple static engines",
    "single_engine_static": "single static engine",
    "unknown": "provenance unavailable",
}


def normalize_kind(value: Any) -> str:
    """Return ``value`` when it is a known finding kind, else ``""``."""
    v = str(value or "").strip().lower()
    return v if v in FINDING_KINDS else ""


def normalize_verification_state(value: Any) -> str:
    """Return ``value`` when it is a known verification state, else ``""``."""
    v = str(value or "").strip().lower()
    return v if v in VERIFICATION_STATES else ""


def normalize_exploitability(value: Any) -> str:
    """Return ``value`` when it is a known exploitability value, else ``""``."""
    v = str(value or "").strip().lower()
    return v if v in EXPLOITABILITY_VALUES else ""


def resolve_cli_verification_state(value: Any) -> str:
    """Map CLI ``--state`` shorthand onto the manual verification vocabulary.

    Accepts ``verified``, ``refuted``, ``needs-review`` and their canonical
    manual equivalents (``manually_validated``, ``manually_refuted``,
    ``needs_review``).  Raises ``ValueError`` for runtime/derived, empty, or
    unrecognized inputs.
    """
    raw = str(value or "").strip().lower()
    if raw in CLI_VERIFICATION_STATE_MAP:
        return CLI_VERIFICATION_STATE_MAP[raw]
    if raw in MANUAL_VERIFICATION_STATES:
        return raw
    raise ValueError(
        f"invalid verification state {raw!r}; expected one of "
        f"{', '.join(sorted(CLI_VERIFICATION_STATE_MAP))}"
    )


def resolve_cli_exploitability(value: Any) -> str:
    """Validate and normalize a producer-supplied CLI exploitability value.

    Raises ``ValueError`` for empty or out-of-vocabulary inputs.
    """
    raw = str(value or "").strip().lower()
    if raw in CLI_EXPLOITABILITY_MAP:
        return CLI_EXPLOITABILITY_MAP[raw]
    raise ValueError(
        f"invalid exploitability value {raw!r}; expected one of "
        "proven, likely, unknown, not-applicable"
    )


def set_verification_state(
    finding: dict[str, Any],
    state: Any,
    exploitability: Any = None,
) -> dict[str, Any]:
    """Set producer-supplied verification state and optional exploitability on *finding*.

    Never infers exploitability from confidence, severity, or occurrence counts.
    Raises ``ValueError`` if *state* or a provided *exploitability* is invalid,
    leaving *finding* untouched.
    """
    canonical_state = resolve_cli_verification_state(state)
    canonical_expl = ""
    if exploitability is not None and str(exploitability).strip() != "":
        canonical_expl = resolve_cli_exploitability(exploitability)
    finding["verification_state"] = canonical_state
    if canonical_expl:
        finding["exploitability"] = canonical_expl
    return finding


def _rule_id(finding: dict[str, Any]) -> str:
    return str(finding.get("rule_id") or "").strip()


def _is_positive_finding(finding: dict[str, Any]) -> bool:
    """Mirror the report partition's positive-control test.

    Lazy imports keep this module importable from the schema layer without
    pulling the report package (or the iOS rule tables) at import time.
    """
    if bool(finding.get("positive")):
        return True
    rid = _rule_id(finding)
    if not rid:
        return False
    from .report_common import POSITIVE_IDS

    if rid in POSITIVE_IDS:
        return True
    if rid.startswith(("IOS-", "DYN-IOS-")):
        from .ios.rules_ios import IOS_POSITIVE_IDS

        return rid in IOS_POSITIVE_IDS
    return False


def _is_coverage_gap(rid: str) -> bool:
    return rid.upper() in COVERAGE_GAP_RULE_IDS or rid.upper().endswith(
        COVERAGE_GAP_RULE_SUFFIX
    )


def derive_kind(finding: dict[str, Any], engine: str = "") -> str:
    """Resolve ``finding_kind`` for one finding, honoring a producer value.

    A producer-supplied value in the vocabulary is kept verbatim; anything
    else falls through the family mapping.  The default for an unrecognised
    rule is ``weakness`` — never escalated to ``vulnerability`` and never
    demoted, so an unknown plugin rule cannot be silently reclassified.
    """
    producer = normalize_kind(finding.get("finding_kind"))
    if producer:
        return producer
    rid = _rule_id(finding)
    rid_upper = rid.upper()
    if _is_positive_finding(finding):
        return "positive_control"
    if _is_coverage_gap(rid):
        return "coverage_gap"
    if engine.strip().lower() == "sca" or rid_upper.startswith(_ADVISORY_RULE_PREFIX):
        return "dependency_advisory"
    if rid_upper in OBSERVATION_RULE_IDS:
        return "observation"
    for prefix in INDICATOR_RULE_PREFIXES:
        if rid_upper.startswith(prefix):
            return "indicator"
    for prefix in CONFIGURATION_RULE_PREFIXES:
        if rid_upper.startswith(prefix):
            return "configuration_issue"
    return "weakness"


def _engines_of(finding: dict[str, Any], engine: str = "") -> list[str]:
    """Collect the distinct engine names behind a finding.

    Mirrors the loader's source resolution order: an explicit ``sources``
    list first, then the ``source`` field (which may join several engines
    with ``+``), then the single ``engine`` argument.
    """
    engs: list[str] = []
    src = finding.get("sources")
    if isinstance(src, (list, tuple, set)):
        for s in src:
            name = str(s or "").strip()
            if name:
                engs.append(name)
    if not engs:
        source = str(finding.get("source") or "").strip()
        if "+" in source:
            engs = [p.strip() for p in source.split("+") if p.strip()]
        elif source:
            engs = [source]
    if not engs and str(engine or "").strip():
        engs = [str(engine).strip()]
    out: list[str] = []
    for e in engs:
        e_low = e.lower()
        if e_low not in out:
            out.append(e_low)
    return out


def derive_verification_state(
    finding: dict[str, Any],
    engine: str = "",
    *,
    kind: str = "",
) -> str:
    """Resolve the initial ``verification_state`` for one finding.

    Arbitration outcomes recorded on the raw finding win over everything
    (they are runtime evidence about this exact finding), then review
    flags, then arbitration corroboration, then a producer-supplied value,
    then the kind constraints, then the resolved engine sources, then the
    ``engine`` argument as a last fallback.
    """
    arb = finding.get("arbitration") if isinstance(finding.get("arbitration"), dict) else {}
    arb_state = str(arb.get("state") or "").strip()
    if arb_state == "refuted_by_observation":
        return "runtime_refuted"
    corr = finding.get("correlation") if isinstance(finding.get("correlation"), dict) else {}
    if (
        bool(finding.get("needs_review"))
        or normalize_verification_state((finding.get("verification") or {}).get("state")
                                        if isinstance(finding.get("verification"), dict) else "")
        == "needs_review"
        or bool(corr.get("needs_review"))
        or str(corr.get("state") or "") in ("conflicting", "ambiguous")
    ):
        return "needs_review"
    if arb_state == "corroborated":
        return "runtime_corroborated"
    producer = normalize_verification_state(finding.get("verification_state"))
    if producer:
        return producer
    kind = kind or derive_kind(finding, engine)
    if kind in KIND_FORCE_UNVERIFIED:
        return "unverified"
    engs = _engines_of(finding, engine)
    if any(e in RUNTIME_ENGINES for e in engs):
        return "runtime_corroborated"
    for e in engs:
        if e in STATIC_OBSERVATION_ENGINES:
            return "static_observed"
    if str(engine or "").strip().lower() in RUNTIME_ENGINES:
        return "runtime_corroborated"
    if str(engine or "").strip().lower() in STATIC_OBSERVATION_ENGINES:
        return "static_observed"
    return "unverified"


def derive_exploitability(finding: dict[str, Any], *, kind: str = "") -> str:
    """Resolve ``exploitability`` without ever inventing a claim.

    Only a producer-supplied value in the vocabulary is honored.  For kinds
    where exploitability cannot apply, ``not_applicable`` is recorded; for
    every other kind the field stays empty (omitted in serialization),
    because the toolkit has no evidence to assess exploitability from.
    """
    producer = normalize_exploitability(finding.get("exploitability"))
    if producer:
        return producer
    kind = kind or derive_kind(finding)
    if kind in KIND_EXPLOITABILITY_NOT_APPLICABLE:
        return "not_applicable"
    return ""


def derive_evidence_quality(engines: list[str], *, kind: str = "") -> dict[str, Any]:
    """Summarize the engine provenance behind a finding.

    ``level`` orders the strongest available signal first: a runtime source
    dominates, then an advisory database match, then the number of distinct
    static engines that reported the same condition.
    """
    engs = sorted({str(e or "").strip().lower() for e in engines if str(e or "").strip()})
    n = len(engs)
    if any(e in RUNTIME_ENGINES for e in engs):
        level = "runtime_observed"
    elif kind == "dependency_advisory":
        level = "database_match"
    elif n > 1:
        level = "multi_engine_static"
    elif n == 1:
        level = "single_engine_static"
    else:
        level = "unknown"
    label = _EVIDENCE_QUALITY_SUMMARY.get(level, level)
    summary = f"{label} ({', '.join(engs)})" if engs else label
    return {
        "engines": engs,
        "engine_count": n,
        "level": level,
        "summary": C.redact(summary),
    }


def derive_semantics(
    raw: dict[str, Any],
    *,
    engine: str = "",
    positive: bool = False,
    engines: list[str] | None = None,
) -> dict[str, Any]:
    """Derive every semantics field for one raw engine finding.

    ``positive`` is the already-resolved positive-control flag from the
    adapter; ``engines`` are the adapter's resolved source-engine names.
    Returns a dict with ``finding_kind``, ``verification_state``,
    ``exploitability`` (possibly empty) and ``evidence_quality``.
    """
    probe: dict[str, Any] = dict(raw)
    if positive:
        probe["positive"] = True
    kind = derive_kind(probe, engine)
    state = derive_verification_state(probe, engine, kind=kind)
    exploit = derive_exploitability(probe, kind=kind)
    quality = derive_evidence_quality(engines if engines is not None else _engines_of(raw, engine), kind=kind)
    return {
        "finding_kind": kind,
        "verification_state": state,
        "exploitability": exploit,
        "evidence_quality": quality,
    }


def refresh_verification_state(finding: dict[str, Any], engines: list[str]) -> None:
    """Update ``verification_state`` after cross-engine merge and arbitration.

    Runs on the loader's flat finding dicts once correlation and arbitration
    have recorded their outcomes: a runtime source joined by correlation, or
    an arbitration verdict, must move the state even though the value was
    derived earlier.  A stored producer value survives only when no runtime
    evidence supersedes it, and kind constraints (advisories, coverage gaps)
    keep those populations ``unverified``.
    """
    if not isinstance(finding, dict):
        return
    arb = finding.get("arbitration") if isinstance(finding.get("arbitration"), dict) else {}
    arb_state = str(arb.get("state") or "").strip()
    if arb_state == "refuted_by_observation":
        finding["verification_state"] = "runtime_refuted"
        return
    corr = finding.get("correlation") if isinstance(finding.get("correlation"), dict) else {}
    if (
        bool(finding.get("needs_review"))
        or bool(corr.get("needs_review"))
        or str(corr.get("state") or "") in ("conflicting", "ambiguous")
    ):
        finding["verification_state"] = "needs_review"
        return
    if arb_state == "corroborated":
        finding["verification_state"] = "runtime_corroborated"
        return
    kind = str(finding.get("finding_kind") or "") or derive_kind(finding)
    stored = normalize_verification_state(finding.get("verification_state"))
    if kind in KIND_FORCE_UNVERIFIED:
        # A coverage gap or advisory is never runtime-observed evidence about
        # the app, however it was stored or merged.
        finding["verification_state"] = "unverified"
        return
    if any(e in RUNTIME_ENGINES for e in engines):
        finding["verification_state"] = "runtime_corroborated"
        return
    if stored:
        return
    for e in engines:
        if e in STATIC_OBSERVATION_ENGINES:
            finding["verification_state"] = "static_observed"
            return
    finding["verification_state"] = "unverified"


def refresh_evidence_quality(finding: dict[str, Any], engines: list[str]) -> None:
    """Recompute ``evidence_quality`` from the merged engine sources."""
    if not isinstance(finding, dict):
        return
    kind = str(finding.get("finding_kind") or "") or derive_kind(finding)
    finding["evidence_quality"] = derive_evidence_quality(engines, kind=kind)
