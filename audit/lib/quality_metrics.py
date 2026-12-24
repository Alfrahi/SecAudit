"""Occurrence-level detection-quality metrics over independently labelled cases.

The fixture/rule harness in ``precision_harness.py`` scores at most one
TP/FP/TN/FN event per labelled rule per fixture.  That is useful regression
fidelity for author-designed fixtures, but it cannot see same-rule extra hits,
missed same-rule occurrences, wrong-entity detections, or metrics computed on
too little data.  This module adds occurrence-level evaluation alongside that
regression score without replacing it:

- every labelled occurrence maps to ``TP``/``FP``/``TN``/``FN``/``unreviewed``
  with per-occurrence provenance;
- matching is semantic (normalized class/method/file entities), never line
  numbers or decompiler spellings;
- every observed hit of a labelled rule is evaluated, including extra hits
  under an already-true-positive rule;
- rates carry support counts; below the support floor a rate is reported as
  ``not estimated`` rather than a spuriously exact value.

The evaluator is engine-agnostic on purpose: it consumes plain finding dicts
and label documents, so later plugin-benchmark work can feed its own inputs
without building a parallel TP/FP/FN implementation.  The bundled corpus is
source-built synthetic material only; occurrence metrics computed here say
nothing about field quality on production apps.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from . import common as C

OCCURRENCE_SCHEMA_VERSION = "occurrence-expectations-v1"
HOLDOUT_MANIFEST_SCHEMA = "occurrence-holdout-manifest-v1"
REPORT_SCHEMA_VERSION = "occurrence-quality-report-v1"

VALID_BUCKETS = ("defect", "indicator", "positive_control", "clean_surface")
VALID_EXPECTS = ("finding", "absence")
VALID_ROLES = ("tuning", "holdout")
VALID_REVIEW_STATUS = ("confirmed", "pending")
VALID_PLATFORMS = ("android", "ios")
VALID_INPUT_KINDS = ("synthetic-android", "synthetic-ios")
VALID_REACHABILITY = ("exported", "internal", "unknown")

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_CONFIDENCES = frozenset({"confirmed", "likely", "potential"})

# Outcome vocabulary for labelled occurrences.  ``TP``/``FN`` apply to
# finding expectations, ``TN``/``FP`` to absence expectations (a held clean
# surface is TN, a violated one FP), and extra observed hits are FP.
# ``UNREVIEWED`` parks matched-but-disagreeing or pending-review occurrences
# out of the confusion matrix until a reviewer resolves them.
OUTCOME_TP = "TP"
OUTCOME_FP = "FP"
OUTCOME_TN = "TN"
OUTCOME_FN = "FN"
OUTCOME_UNREVIEWED = "UNREVIEWED"

# Minimum labelled support (TP + FN for recall, TP + FP for precision) below
# which a rate is reported as "not estimated" instead of a number.
DEFAULT_MIN_SUPPORT = 5


def _repo_root() -> Path:
    return Path(__file__).resolve().parent.parent.parent


OCCURRENCE_CORPUS_DIR = _repo_root() / "tests" / "quality" / "occurrence"
OCCURRENCE_LABELS_DIR = OCCURRENCE_CORPUS_DIR / "labels"
OCCURRENCE_CASES_DIR = OCCURRENCE_CORPUS_DIR / "cases"
HOLDOUT_MANIFEST_PATH = OCCURRENCE_CORPUS_DIR / "holdout_manifest.json"

# Detector identity: the pure rule/data modules that decide what fires.
_DETECTOR_MODULES = (
    Path("rules_code.py"),
    Path("rules"),
    Path("rules_manifest.py"),
    Path("ios") / "rules_ios.py",
)


def _safe_div(num: int, den: int) -> float | None:
    return (num / den) if den > 0 else None


def _fmt_rate(val: float | None) -> str:
    return f"{val * 100:.1f}%" if val is not None else "not estimated"


def _round4(val: float | None) -> float | None:
    return round(val, 4) if val is not None else None


def normalize_class(raw: Any) -> str:
    """Normalize a class reference so smali and Java spellings compare equal.

    ``Lcom/foo/Bar;`` and ``com/foo/Bar`` and ``com.foo.Bar`` all normalize to
    ``com.foo.Bar``.  Inner-class separators are preserved: an inner class is a
    distinct entity from its outer class.
    """
    s = C.redact(str(raw or "")).strip()
    if not s:
        return ""
    if s.startswith("L") and s.endswith(";") and "." not in s:
        s = s[1:-1]
    s = s.replace("/", ".").rstrip(".")
    if s.endswith(".java"):
        s = s[:-5]
    return s


def normalize_method(raw: Any) -> str:
    """Normalize a method reference (whitespace only; names stay case-sensitive)."""
    return C.redact(str(raw or "")).strip()


def detector_hash() -> str:
    """Stable SHA-256 over the active rule-corpus modules (detector identity)."""
    base = Path(__file__).resolve().parent
    h = hashlib.sha256()
    for rel in _DETECTOR_MODULES:
        p = base / rel
        if p.is_dir():
            for child in sorted(c for c in p.rglob("*.py") if "__pycache__" not in c.parts):
                child_rel = child.relative_to(base)
                h.update(child_rel.as_posix().encode("utf-8"))
                h.update(b"\x00")
                try:
                    h.update(child.read_bytes())
                except OSError:
                    h.update(b"<missing>")
                h.update(b"\x00")
            continue
        h.update(rel.as_posix().encode("utf-8"))
        h.update(b"\x00")
        try:
            h.update(p.read_bytes())
        except OSError:
            h.update(b"<missing>")
        h.update(b"\x00")
    return h.hexdigest()


def hash_case_input(path: Path) -> str:
    """Deterministic SHA-256 over a case input tree (sorted relpaths + bytes)."""
    base = Path(path)
    if base.is_file():
        return C.sha256_file(base)
    h = hashlib.sha256()
    for p in sorted(p for p in base.rglob("*") if p.is_file()):
        rel = p.relative_to(base).as_posix()
        data = p.read_bytes()
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(str(len(data)).encode("ascii"))
        h.update(b"\x00")
        h.update(data)
    return h.hexdigest()


def hash_label_document(path: Path) -> str:
    """SHA-256 over a committed label file (label-set identity for provenance)."""
    return C.sha256_file(Path(path))


def finding_class(finding: dict[str, Any]) -> str:
    """Best semantic class reference carried by an observed finding."""
    raw = finding.get("cls")
    if isinstance(raw, str) and raw.strip():
        return normalize_class(raw)
    entity = finding.get("entity") or {}
    if isinstance(entity, dict):
        etype = str(entity.get("type") or "")
        eid = str(entity.get("id") or "")
        if etype in ("class", "method") and eid:
            return normalize_class(eid.split("#", 1)[0])
    smali = finding.get("smali_class")
    if isinstance(smali, str) and smali.strip():
        return normalize_class(smali)
    return ""


def finding_method(finding: dict[str, Any]) -> str:
    """Best semantic method reference carried by an observed finding."""
    raw = finding.get("method")
    if isinstance(raw, str) and raw.strip():
        return normalize_method(raw)
    entity = finding.get("entity") or {}
    if isinstance(entity, dict) and str(entity.get("type") or "") == "method":
        eid = str(entity.get("id") or "")
        if "#" in eid:
            return normalize_method(eid.split("#", 1)[1])
    return ""


def finding_reachability(finding: dict[str, Any]) -> str:
    """Observed reachability hint, or ``unknown`` when the finding carries none."""
    raw = finding.get("reachability")
    if isinstance(raw, str) and raw.strip():
        s = raw.strip().lower()
        if s in ("exported", "any_app", "external"):
            return "exported"
        if s in ("internal", "not_exported", "app_only"):
            return "internal"
        return "unknown"
    comp = finding.get("component_reachability")
    if isinstance(comp, dict) and "exported" in comp:
        return "exported" if comp.get("exported") else "internal"
    return "unknown"


def finding_entity_id(finding: dict[str, Any]) -> str:
    """Observed entity id (file paths, manifest nodes, bundle-relative names)."""
    entity = finding.get("entity") or {}
    if isinstance(entity, dict):
        return C.redact(str(entity.get("id") or "")).strip()
    return ""


def finding_entity_type(finding: dict[str, Any]) -> str:
    entity = finding.get("entity") or {}
    if isinstance(entity, dict):
        return str(entity.get("type") or "").strip()
    return ""


def _finding_rule_ids(finding: dict[str, Any]) -> set[str]:
    """Every rule id an observed finding answers to (raw + canonical)."""
    ids: set[str] = set()
    for key in ("rule_id", "canonical_rule_id"):
        val = finding.get(key)
        if isinstance(val, str) and val.strip():
            ids.add(val.strip())
    return ids


def rule_matches(finding: dict[str, Any], occ: dict[str, Any]) -> bool:
    """True when the finding fires the labelled rule (declared aliases included).

    A finding whose raw rule id is a plugin-specific spelling still matches when
    its canonical rule id equals the labelled rule; undeclared drift matches
    nothing and must surface as a miss, never as a silent rename.
    """
    declared = {str(occ["rule"])} | {str(a) for a in occ.get("rule_aliases") or []}
    return bool(_finding_rule_ids(finding) & declared)


def _norm_attr_text(val: Any) -> str:
    return " ".join(str(val or "").strip().lower().split())


def _finding_attr_values(finding: dict[str, Any], field: str) -> list[str]:
    """Structured values a finding exposes for ``source``, ``sink``, or ``runtime_trigger``.

    Never reads top-level ``finding["source"]``, which stores the engine name
    (e.g. ``"static"``/``"mobsf"``) rather than a data-flow source.
    """
    out: list[str] = []
    raw_extra = finding.get("extra")
    extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}
    if field == "source":
        keys = ("data_source", "taint_source", "input_source")
        for key in keys:
            val = extra.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    elif field == "sink":
        for container in (finding, extra):
            val = container.get("sink")
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
        for key in ("taint_sink", "sink_api"):
            val = extra.get(key)
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    elif field == "runtime_trigger":
        for container in (finding, extra):
            val = container.get("runtime_trigger")
            if isinstance(val, str) and val.strip():
                out.append(val.strip())
    if field in ("source", "sink"):
        flows = finding.get("code_flows")
        if isinstance(flows, list):
            for flow in flows:
                if not isinstance(flow, dict):
                    continue
                steps = flow.get("steps")
                if not isinstance(steps, list) or not steps:
                    continue
                if field == "source":
                    step = steps[0]
                    if isinstance(step, dict):
                        for key in ("kind", "role", "label", "snippet"):
                            val = step.get(key)
                            if isinstance(val, str) and val.strip():
                                out.append(val.strip())
                else:
                    step = steps[-1]
                    if isinstance(step, dict):
                        for key in ("kind", "role", "label", "snippet"):
                            val = step.get(key)
                            if isinstance(val, str) and val.strip():
                                out.append(val.strip())
    # Preserve order while deduplicating.
    seen: set[str] = set()
    uniq: list[str] = []
    for item in out:
        norm = _norm_attr_text(item)
        if norm and norm not in seen:
            seen.add(norm)
            uniq.append(item)
    return uniq


def entity_matches(finding: dict[str, Any], occ: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
    """Semantic entity attribution between an observed finding and a label.

    Comparison is over normalized class/method names (smali and Java spellings
    fold together) plus declared obfuscation aliases - never over line numbers
    or exact decompiler output.  A label that declares ``reachability``,
    ``source``, ``sink``, or ``runtime_trigger`` fails attribution when the
    finding exposes a conflicting structured value; when the finding carries no
    structured value for that field, attribution still matches and records
    ``<field>_unverified`` so prose-only findings are neither silently dropped
    nor claimed verified.
    """
    detail: dict[str, Any] = {}
    ent = occ.get("entity") or {}
    label_class = normalize_class(ent.get("class"))
    label_method = normalize_method(ent.get("method"))
    label_id = C.redact(str(ent.get("id") or "")).strip()
    label_type = str(ent.get("type") or "").strip()

    if label_class:
        obs_class = finding_class(finding)
        aliases = {normalize_class(a) for a in occ.get("aliases") or []}
        if obs_class != label_class and obs_class not in aliases:
            return False, detail
        if label_method:
            if finding_method(finding) != label_method:
                return False, detail
    elif label_id:
        obs_type = finding_entity_type(finding)
        if label_type and obs_type and obs_type != label_type:
            return False, detail
        if normalize_class(finding_entity_id(finding)) != normalize_class(label_id):
            return False, detail
    else:  # schema validation guarantees one of class/method/id
        return False, detail

    label_reach = str(occ.get("reachability") or "").strip()
    if label_reach:
        obs_reach = finding_reachability(finding)
        if obs_reach == "unknown":
            detail["reachability_unverified"] = True
        elif obs_reach != label_reach:
            detail["reachability_conflict"] = {
                "labelled": label_reach,
                "observed": obs_reach,
            }
            return False, detail
    for field in ("source", "sink", "runtime_trigger"):
        label_val = str(occ.get(field) or "").strip()
        if not label_val:
            continue
        obs_vals = _finding_attr_values(finding, field)
        if not obs_vals:
            detail[f"{field}_unverified"] = True
            continue
        label_norm = _norm_attr_text(label_val)
        if not any(_norm_attr_text(v) == label_norm for v in obs_vals):
            detail[f"{field}_conflict"] = {
                "labelled": label_val,
                "observed": obs_vals[0],
            }
            return False, detail
    return True, detail


def _norm_enum_list(raw: Any, field: str, allowed: frozenset[str], occ_id: str, source: str) -> list[str]:
    values = [raw] if isinstance(raw, str) else raw
    if not isinstance(values, list) or not values:
        raise ValueError(f"{source}: occurrence '{occ_id}' field '{field}' must be a non-empty string or list")
    out: list[str] = []
    for item in values:
        if not isinstance(item, str) or item.lower() not in allowed:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' invalid {field} {item!r} (expected one of {sorted(allowed)})"
            )
        if item.lower() not in out:
            out.append(item.lower())
    return out


def _norm_str_list(raw: Any, field: str, occ_id: str, source: str) -> list[str]:
    values = [raw] if isinstance(raw, str) else raw
    if values is None:
        return []
    if not isinstance(values, list) or not all(isinstance(v, str) and v.strip() for v in values):
        raise ValueError(f"{source}: occurrence '{occ_id}' field '{field}' must be a string or list of non-empty strings")
    return [v.strip() for v in values]


def _entity_match_keys(occ: dict[str, Any]) -> set[tuple[str, str]]:
    """Normalized (class-spelling, method) pairs a finding may match this occurrence on.

    A method-less label carries ``*`` for the method dimension: it matches every
    method in the class, so it collides with any pinned-method label on the same
    spelling.  Two labels that pin the same class but different methods stay
    disjoint.
    """
    ent = occ.get("entity") or {}
    method = normalize_method(ent.get("method")) or "*"
    spellings: set[str] = set()
    label_class = normalize_class(ent.get("class"))
    if label_class:
        spellings.add(label_class)
        spellings.update(normalize_class(a) for a in occ.get("aliases") or [])
    else:
        label_id = C.redact(str(ent.get("id") or "")).strip()
        if label_id:
            spellings.add(normalize_class(label_id))
    return {(s, method) for s in spellings if s}


def _entity_keys_collide(a: set[tuple[str, str]], b: set[tuple[str, str]]) -> bool:
    """True when a finding could match both key sets (ambiguous attribution)."""
    for (spell_a, meth_a) in a:
        for (spell_b, meth_b) in b:
            if spell_a == spell_b and (meth_a == meth_b or meth_a == "*" or meth_b == "*"):
                return True
    return False


_OCCURRENCE_TOP_KEYS = frozenset({
    "schema", "package", "app_family", "platform", "role", "input", "occurrences", "notes",
})
_OCCURRENCE_KEYS = frozenset({
    "id", "rule", "bucket", "expect", "entity", "source", "sink", "reachability",
    "runtime_trigger", "severity", "confidence", "aliases", "rule_aliases", "review", "reason",
})
_ENTITY_KEYS = frozenset({"type", "class", "method", "id"})
_REVIEW_KEYS = frozenset({"status", "reviewers", "note"})
_INPUT_KEYS = frozenset({"kind", "path", "sha256"})


def _reject_unknown_keys(raw: dict[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ValueError(f"{where}: unknown field(s) {unknown} (expected subset of {sorted(allowed)})")


def validate_occurrence_labels(data: Any, source: str = "<occurrence-labels>") -> dict[str, Any]:
    """Validate and normalize one occurrence label document (one labelled case).

    Unknown fields are rejected (not ignored) so a misspelled expectation can
    never silently become "unlabelled".
    """
    if not isinstance(data, dict):
        raise ValueError(f"{source}: occurrence label root must be a JSON object")
    _reject_unknown_keys(data, _OCCURRENCE_TOP_KEYS, source)

    schema = data.get("schema")
    if schema != OCCURRENCE_SCHEMA_VERSION:
        raise ValueError(
            f"{source}: unsupported occurrence label schema {schema!r} (expected {OCCURRENCE_SCHEMA_VERSION!r})"
        )

    package = data.get("package")
    if not isinstance(package, str) or not package.strip():
        raise ValueError(f"{source}: missing or invalid non-empty 'package' string")

    role = data.get("role")
    if role not in VALID_ROLES:
        raise ValueError(f"{source}: 'role' must be one of {list(VALID_ROLES)}")

    platform = data.get("platform")
    if platform not in VALID_PLATFORMS:
        raise ValueError(f"{source}: 'platform' must be one of {list(VALID_PLATFORMS)}")

    raw_input = data.get("input")
    if not isinstance(raw_input, dict):
        raise ValueError(f"{source}: 'input' must be a JSON object describing the analysed case")
    _reject_unknown_keys(raw_input, _INPUT_KEYS, f"{source} input")
    input_kind = raw_input.get("kind")
    if input_kind not in VALID_INPUT_KINDS:
        raise ValueError(f"{source}: 'input.kind' must be one of {list(VALID_INPUT_KINDS)}")
    input_path = raw_input.get("path")
    if not isinstance(input_path, str) or not input_path.strip():
        raise ValueError(f"{source}: 'input.path' must be a non-empty corpus-relative path")
    input_sha = raw_input.get("sha256")
    if (
        not isinstance(input_sha, str)
        or len(input_sha) != 64
        or any(ch not in "0123456789abcdef" for ch in input_sha.lower())
    ):
        raise ValueError(f"{source}: 'input.sha256' must be a 64-character lowercase hex digest")
    if input_sha != input_sha.lower():
        raise ValueError(f"{source}: 'input.sha256' must be lowercase hex")

    raw_occs = data.get("occurrences")
    if not isinstance(raw_occs, list) or not raw_occs:
        raise ValueError(f"{source}: 'occurrences' must be a non-empty JSON list")

    app_family = data.get("app_family")
    app_family = app_family.strip() if isinstance(app_family, str) and app_family.strip() else package.strip()

    occurrences: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_keys: dict[str, list[tuple[str, set[tuple[str, str]]]]] = {}  # rule -> [(occ id, match keys)]
    for idx, raw_occ in enumerate(raw_occs):
        where = f"{source} occurrences[{idx}]"
        if not isinstance(raw_occ, dict):
            raise ValueError(f"{where}: occurrence must be a JSON object")
        _reject_unknown_keys(raw_occ, _OCCURRENCE_KEYS, where)
        occ_id = raw_occ.get("id")
        if not isinstance(occ_id, str) or not occ_id.strip():
            raise ValueError(f"{where}: occurrence 'id' must be a non-empty string")
        occ_id = occ_id.strip()
        if occ_id in seen_ids:
            raise ValueError(f"{source}: duplicate occurrence id '{occ_id}'")
        seen_ids.add(occ_id)

        rule = raw_occ.get("rule")
        if not isinstance(rule, str) or not rule.strip():
            raise ValueError(f"{source}: occurrence '{occ_id}' missing non-empty 'rule'")

        bucket = raw_occ.get("bucket")
        if bucket not in VALID_BUCKETS:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' 'bucket' must be one of {list(VALID_BUCKETS)}"
            )

        expect = raw_occ.get("expect")
        if expect not in VALID_EXPECTS:
            raise ValueError(f"{source}: occurrence '{occ_id}' 'expect' must be one of {list(VALID_EXPECTS)}")
        if bucket == "clean_surface" and expect != "absence":
            raise ValueError(
                f"{source}: occurrence '{occ_id}' is bucketed clean_surface but expects {expect!r}; "
                "a clean surface is an absence expectation"
            )
        if expect == "absence" and bucket not in ("clean_surface", "defect"):
            raise ValueError(
                f"{source}: occurrence '{occ_id}' expects absence with bucket '{bucket}'; only "
                "clean_surface or defect buckets can assert that an entity stays silent"
            )
        if expect == "absence" and ("severity" in raw_occ or "confidence" in raw_occ):
            raise ValueError(
                f"{source}: absence occurrence '{occ_id}' must not declare 'severity' or 'confidence'"
            )

        ent = raw_occ.get("entity")
        if not isinstance(ent, dict):
            raise ValueError(f"{source}: occurrence '{occ_id}' 'entity' must be a JSON object")
        _reject_unknown_keys(ent, _ENTITY_KEYS, f"{source}: occurrence '{occ_id}' entity")
        ent_class = normalize_class(ent.get("class"))
        ent_method = normalize_method(ent.get("method"))
        ent_id = C.redact(str(ent.get("id") or "")).strip()
        if not ent_class and not ent_method and not ent_id:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' entity needs a non-empty 'class', 'method', or 'id'"
            )
        if ent_method and not ent_class:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' declares a method without a class; "
                "method-level labels must pin the enclosing class"
            )
        norm_ent: dict[str, Any] = {
            "class": ent_class,
            "method": ent_method,
            "id": ent_id,
            "type": str(ent.get("type") or "").strip(),
        }
        if not norm_ent["type"]:
            norm_ent["type"] = "method" if ent_method else ("class" if ent_class else "unknown")

        match_keys = _entity_match_keys({"entity": norm_ent, "aliases": raw_occ.get("aliases")})
        if not match_keys:
            raise ValueError(f"{source}: occurrence '{occ_id}' entity produced no matchable identifier")
        per_rule = seen_keys.setdefault(rule, [])
        for prev_id, prev_keys in per_rule:
            if _entity_keys_collide(prev_keys, match_keys):
                raise ValueError(
                    f"{source}: occurrences '{prev_id}' and '{occ_id}' have ambiguous entity keys for "
                    f"rule '{rule}' (overlapping class spellings where a method-less label or alias "
                    "could capture the same finding); keep a rule's entity keys disjoint so attribution is unique"
                )
        per_rule.append((occ_id, match_keys))

        reachability = raw_occ.get("reachability")
        if reachability is not None and reachability not in VALID_REACHABILITY:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' 'reachability' must be one of {list(VALID_REACHABILITY)}"
            )

        norm: dict[str, Any] = {
            "id": occ_id,
            "rule": rule.strip(),
            "bucket": bucket,
            "expect": expect,
            "entity": norm_ent,
            "source": str(raw_occ.get("source") or "").strip() or None,
            "sink": str(raw_occ.get("sink") or "").strip() or None,
            "reachability": reachability,
            "runtime_trigger": str(raw_occ.get("runtime_trigger") or "").strip() or None,
            "aliases": _norm_str_list(raw_occ.get("aliases"), "aliases", occ_id, source),
            "rule_aliases": _norm_str_list(raw_occ.get("rule_aliases"), "rule_aliases", occ_id, source),
            "reason": str(raw_occ.get("reason") or "").strip() or None,
        }
        if expect == "finding":
            if "severity" in raw_occ:
                norm["severity"] = _norm_enum_list(
                    raw_occ["severity"], "severity", VALID_SEVERITIES, occ_id, source
                )
            if "confidence" in raw_occ:
                norm["confidence"] = _norm_enum_list(
                    raw_occ["confidence"], "confidence", VALID_CONFIDENCES, occ_id, source
                )

        review_raw = raw_occ.get("review")
        if review_raw is None:
            review_raw = {}
        if not isinstance(review_raw, dict):
            raise ValueError(f"{source}: occurrence '{occ_id}' 'review' must be a JSON object")
        _reject_unknown_keys(review_raw, _REVIEW_KEYS, f"{source}: occurrence '{occ_id}' review")
        status = review_raw.get("status") or "confirmed"
        if status not in VALID_REVIEW_STATUS:
            raise ValueError(
                f"{source}: occurrence '{occ_id}' review status must be one of {list(VALID_REVIEW_STATUS)}"
            )
        norm["review"] = {
            "status": status,
            "reviewers": _norm_str_list(review_raw.get("reviewers"), "reviewers", occ_id, source),
            "note": str(review_raw.get("note") or "").strip() or None,
        }
        occurrences.append(norm)

    doc: dict[str, Any] = {
        "schema": OCCURRENCE_SCHEMA_VERSION,
        "package": package.strip(),
        "app_family": app_family,
        "platform": platform,
        "role": role,
        "input": {
            "kind": input_kind,
            "path": input_path.strip(),
            "sha256": input_sha.lower(),
        },
        "occurrences": occurrences,
    }
    if isinstance(data.get("notes"), str) and data["notes"].strip():
        doc["notes"] = data["notes"].strip()
    return doc


def _finding_summary(finding: dict[str, Any]) -> dict[str, Any]:
    """Redacted, stable summary of an observed finding for provenance output."""
    return {
        "finding_id": str(finding.get("finding_id") or ""),
        "rule_id": str(finding.get("rule_id") or ""),
        "canonical_rule_id": str(finding.get("canonical_rule_id") or ""),
        "class": finding_class(finding),
        "method": finding_method(finding),
        "entity_id": finding_entity_id(finding),
        "severity": str(finding.get("severity") or ""),
        "confidence": str(finding.get("confidence") or ""),
        "positive": bool(finding.get("positive")),
        "reachability": finding_reachability(finding),
    }


def expand_observations(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Expand findings into individually matchable occurrence observations.

    The static engine merges several same-rule hits into one finding whose
    ``locations`` carry the per-site class/method context.  Occurrence metrics
    need those sites as individual units: each location becomes one observation
    with its own entity, while findings without a location list stay a single
    observation (manifest rows, native rows, single-site code hits).  Matching
    never uses the location line numbers; they are kept only as reviewer
    provenance.
    """
    observations: list[dict[str, Any]] = []
    for pos, finding in enumerate(findings or []):
        if not isinstance(finding, dict):
            raise ValueError(
                f"findings[{pos}] must be a finding object, got {type(finding).__name__}; "
                "malformed engine output must fail loudly, never silently shrink the metric"
            )
        base = {
            "finding_id": str(finding.get("finding_id") or ""),
            "rule_id": str(finding.get("rule_id") or ""),
            "canonical_rule_id": str(finding.get("canonical_rule_id") or ""),
            "severity": str(finding.get("severity") or ""),
            "positive": bool(finding.get("positive")),
            "entity": finding.get("entity") or {},
            "reachability": finding_reachability(finding),
        }
        locations = finding.get("locations")
        if isinstance(locations, list) and locations:
            for idx, loc in enumerate(locations):
                if not isinstance(loc, dict):
                    raise ValueError(
                        f"finding '{finding.get('finding_id')}' locations[{idx}] must be a "
                        f"location object, got {type(loc).__name__}; malformed engine output "
                        "must fail loudly, never silently shrink the metric"
                    )
                observations.append({
                    **base,
                    "confidence": str(loc.get("confidence") or finding.get("confidence") or ""),
                    "occurrence_index": idx,
                    "occurrence_count": len(locations),
                    "cls": loc.get("cls"),
                    "method": loc.get("method"),
                    "smali_class": loc.get("smali_class"),
                    "location": {"file": str(loc.get("file") or ""), "line": loc.get("line")},
                })
        else:
            observations.append({
                **base,
                "confidence": str(finding.get("confidence") or ""),
                "occurrence_index": 0,
                "occurrence_count": 1,
                "cls": finding.get("cls"),
                "method": finding.get("method"),
                "smali_class": finding.get("smali_class"),
                "location": None,
            })
    return observations


def _observation_summary(obs: dict[str, Any]) -> dict[str, Any]:
    """Redacted, stable summary of one observed occurrence for provenance."""
    loc = obs.get("location") or {}
    return {
        "finding_id": str(obs.get("finding_id") or ""),
        "rule_id": str(obs.get("rule_id") or ""),
        "canonical_rule_id": str(obs.get("canonical_rule_id") or ""),
        "class": finding_class(obs),
        "method": finding_method(obs),
        "entity_id": finding_entity_id(obs),
        "occurrence_index": obs.get("occurrence_index", 0),
        "occurrence_count": obs.get("occurrence_count", 1),
        "location": f"{loc.get('file', '')}:{loc.get('line', '')}" if loc else "",
        "severity": str(obs.get("severity") or ""),
        "confidence": str(obs.get("confidence") or ""),
        "positive": bool(obs.get("positive")),
        "reachability": str(obs.get("reachability") or "unknown"),
    }


def _assignment_review(occ: dict[str, Any], finding: dict[str, Any]) -> tuple[str | None, bool]:
    """Post-match verification of one assigned (label, finding) pair.

    Returns ``(reason, ok)``: ``ok=False`` parks the occurrence as unreviewed
    with the given reason.  Severity/confidence containment, the
    defect-vs-positive-control polarity, and the label's review status are all
    checked so a match that disagrees with its label never silently reads TP.
    """
    reasons: list[str] = []
    want_sevs = occ.get("severity")
    if want_sevs:
        obs = str(finding.get("severity") or "").lower()
        if obs not in want_sevs:
            reasons.append(f"severity mismatch (labelled {want_sevs}, observed {obs or 'none'})")
    want_confs = occ.get("confidence")
    if want_confs:
        obs = str(finding.get("confidence") or "").lower()
        if obs not in want_confs:
            reasons.append(f"confidence mismatch (labelled {want_confs}, observed {obs or 'none'})")
    positive = bool(finding.get("positive"))
    if occ["bucket"] == "positive_control" and not positive:
        reasons.append("positive-control label matched a defect-polarity finding")
    if occ["bucket"] in ("defect", "indicator") and positive:
        reasons.append("defect label matched a positive-control finding")
    if (occ.get("review") or {}).get("status") == "pending":
        reasons.append("label review pending")
    return ("; ".join(reasons) if reasons else None), not reasons


def evaluate_case(labels_doc: dict[str, Any], findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Evaluate one labelled case: every labelled occurrence and every observed hit.

    Matching is deterministic: present labels are resolved in label-id order,
    each claiming the first (by observation order) eligible unclaimed
    observation; further eligible observations for an already-claimed label stay
    visible as extra hits, so a second hit under an already-true-positive rule
    can never disappear into the first match.  Observations of rules this case
    does not label are counted under ``unlabelled`` so labelled-surface quality
    and unlabelled volume stay separately interpretable.
    """
    package = labels_doc["package"]
    occurrences_out: list[dict[str, Any]] = []
    extra_hits: list[dict[str, Any]] = []

    observations = expand_observations(findings)
    indexed = list(enumerate(observations))
    claimed: set[int] = set()

    labelled_rules: set[str] = set()
    for occ in labels_doc["occurrences"]:
        labelled_rules.add(str(occ["rule"]))
        labelled_rules.update(str(a) for a in occ.get("rule_aliases") or [])

    present = [o for o in labels_doc["occurrences"] if o["expect"] == "finding"]
    absent = [o for o in labels_doc["occurrences"] if o["expect"] == "absence"]

    for occ in sorted(present, key=lambda o: o["id"]):
        cands = [
            (i, obs)
            for i, obs in indexed
            if i not in claimed and rule_matches(obs, occ) and entity_matches(obs, occ)[0]
        ]
        outcome: dict[str, Any] = {
            "id": occ["id"],
            "rule": occ["rule"],
            "bucket": occ["bucket"],
            "expect": occ["expect"],
            "entity": {k: occ["entity"].get(k) for k in ("class", "method", "id")},
            "review_status": (occ.get("review") or {}).get("status") or "confirmed",
            "matched_findings": [],
        }
        if not cands:
            if (occ.get("review") or {}).get("status") == "pending":
                # A pending label is out of the confusion matrix in both
                # directions until a reviewer resolves it.
                outcome["outcome"] = OUTCOME_UNREVIEWED
                outcome["reason"] = "label review pending; no observed finding attributed"
            else:
                outcome["outcome"] = OUTCOME_FN
                outcome["reason"] = "no observed finding attributed to this labelled occurrence"
            occurrences_out.append(outcome)
            continue

        first_i, first_obs = cands[0]
        claimed.add(first_i)
        _matched, mdetail = entity_matches(first_obs, occ)
        outcome["matched_findings"] = [_observation_summary(first_obs)]
        if mdetail.get("reachability_unverified"):
            outcome["reachability_unverified"] = True
        reason, ok = _assignment_review(occ, first_obs)
        if ok:
            outcome["outcome"] = OUTCOME_TP
            outcome["reason"] = "matched by rule and semantic entity"
        else:
            outcome["outcome"] = OUTCOME_UNREVIEWED
            outcome["reason"] = reason
        occurrences_out.append(outcome)

        for dup_i, dup_obs in cands[1:]:
            claimed.add(dup_i)
            extra_hits.append({
                "finding": _observation_summary(dup_obs),
                "reason": f"extra hit for already-matched occurrence '{occ['id']}' of rule '{occ['rule']}'",
            })

    violation_observations: set[int] = set()
    for occ in sorted(absent, key=lambda o: o["id"]):
        cands = [
            (i, obs)
            for i, obs in indexed
            if i not in claimed and i not in violation_observations
            and rule_matches(obs, occ) and entity_matches(obs, occ)[0]
        ]
        outcome = {
            "id": occ["id"],
            "rule": occ["rule"],
            "bucket": occ["bucket"],
            "expect": occ["expect"],
            "entity": {k: occ["entity"].get(k) for k in ("class", "method", "id")},
            "review_status": (occ.get("review") or {}).get("status") or "confirmed",
            "matched_findings": [],
        }
        if cands:
            for i, _obs in cands:
                violation_observations.add(i)
            outcome["outcome"] = OUTCOME_FP
            outcome["reason"] = f"detector fired on a labelled-clean entity ({len(cands)} hit(s))"
            outcome["matched_findings"] = [
                _observation_summary(obs) for _i, obs in sorted(cands, key=lambda p: p[0])
            ]
        else:
            outcome["outcome"] = OUTCOME_TN
            outcome["reason"] = "labelled-clean entity stayed silent"
        occurrences_out.append(outcome)

    unlabelled: dict[str, int] = {}
    accounted = claimed | violation_observations
    for i, obs in indexed:
        if i in accounted:
            continue
        rules = _finding_rule_ids(obs)
        if rules & labelled_rules:
            extra_hits.append({
                "finding": _observation_summary(obs),
                "reason": "extra hit of a labelled rule with no matching labelled occurrence",
            })
        else:
            for rid in sorted(rules) or ["<no-rule-id>"]:
                unlabelled[rid] = unlabelled.get(rid, 0) + 1

    counts = {k: 0 for k in ("tp", "fp", "tn", "fn", "unreviewed")}
    for occ in occurrences_out:
        o = occ["outcome"]
        if o == OUTCOME_TP:
            counts["tp"] += 1
        elif o == OUTCOME_FP:
            counts["fp"] += 1
        elif o == OUTCOME_TN:
            counts["tn"] += 1
        elif o == OUTCOME_FN:
            counts["fn"] += 1
        elif o == OUTCOME_UNREVIEWED:
            counts["unreviewed"] += 1
    counts["fp"] += len(extra_hits)

    return {
        "package": package,
        "app_family": labels_doc["app_family"],
        "platform": labels_doc["platform"],
        "role": labels_doc["role"],
        "counts": counts,
        "occurrences": sorted(occurrences_out, key=lambda o: o["id"]),
        "extra_hits": sorted(
            extra_hits,
            key=lambda e: (
                str(e["finding"].get("finding_id") or ""),
                str(e["finding"].get("rule_id") or ""),
                int(e["finding"].get("occurrence_index") or 0),
            ),
        ),
        "unlabelled": dict(sorted(unlabelled.items())),
        "unlabelled_findings": sum(unlabelled.values()),
    }


def _rate_block(counts: dict[str, int], min_support: int) -> dict[str, Any]:
    """Confusion counts plus precision/recall gated by labelled support.

    A rate is only reported when its support is non-zero **and** meets
    ``min_support``; below the floor the value is ``None`` with
    ``not_estimated`` set, never a spuriously exact (and typically 100%)
    figure computed from one or two occurrences - and never a rate claimed
    from an empty support set at all.
    """
    tp, fp = counts["tp"], counts["fp"]
    fn, tn = counts["fn"], counts["tn"]
    prec_sup, rec_sup = tp + fp, tp + fn
    precision = _safe_div(tp, prec_sup)
    recall = _safe_div(tp, rec_sup)
    prec_estimable = prec_sup > 0 and prec_sup >= min_support
    rec_estimable = rec_sup > 0 and rec_sup >= min_support
    return {
        **counts,
        "precision": _round4(precision) if prec_estimable else None,
        "recall": _round4(recall) if rec_estimable else None,
        "precision_support": prec_sup,
        "recall_support": rec_sup,
        "precision_not_estimated": not prec_estimable,
        "recall_not_estimated": not rec_estimable,
        "min_support": min_support,
        "tn_held": tn,
    }


def _occurrences_from_cases(case_results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [occ for case in case_results for occ in case["occurrences"]]


def _bucket_block(case_results: list[dict[str, Any]]) -> dict[str, Any]:
    """Split labelled-occurrence outcomes by expectation bucket."""
    block: dict[str, Any] = {}
    for bucket in VALID_BUCKETS:
        block[bucket] = {"labelled": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 0}
    for occ in _occurrences_from_cases(case_results):
        entry = block.setdefault(occ["bucket"], {"labelled": 0, "tp": 0, "fp": 0, "tn": 0, "fn": 0, "unreviewed": 0})
        entry["labelled"] += 1
        key = {
            OUTCOME_TP: "tp",
            OUTCOME_FP: "fp",
            OUTCOME_TN: "tn",
            OUTCOME_FN: "fn",
            OUTCOME_UNREVIEWED: "unreviewed",
        }.get(occ["outcome"])
        if key:
            entry[key] += 1
    return {b: v for b, v in block.items() if v["labelled"]}


def aggregate_cases(
    case_results: list[dict[str, Any]],
    *,
    min_support: int = DEFAULT_MIN_SUPPORT,
) -> dict[str, Any]:
    """Aggregate per-case occurrence outcomes into micro/per-rule/per-app metrics.

    The top-level counts are the occurrence-level micro confusion matrix over
    every labelled occurrence and every observed hit of a labelled rule in the
    given cases; ``by_app`` keeps each case separate; ``macro`` is the
    unweighted mean of the per-app rates that cleared the support floor.  Extra
    hits are part of the FP count (they are false finds) and are also reported
    verbatim so an extra hit under an already-true-positive rule stays visible.
    """
    total_counts = {k: 0 for k in ("tp", "fp", "tn", "fn", "unreviewed")}
    by_rule_acc: dict[str, dict[str, int]] = {}
    by_app: dict[str, Any] = {}
    extra_hits_total = 0
    unlabelled_findings_total = 0

    for case in case_results:
        for k in total_counts:
            total_counts[k] += int(case["counts"].get(k, 0))
        extra_hits_total += len(case["extra_hits"])
        unlabelled_findings_total += int(case.get("unlabelled_findings", 0))
        for occ in case["occurrences"]:
            acc = by_rule_acc.setdefault(
                str(occ["rule"]), {k: 0 for k in ("tp", "fp", "tn", "fn", "unreviewed")}
            )
            key = {
                OUTCOME_TP: "tp",
                OUTCOME_FP: "fp",
                OUTCOME_TN: "tn",
                OUTCOME_FN: "fn",
                OUTCOME_UNREVIEWED: "unreviewed",
            }.get(occ["outcome"])
            if key:
                acc[key] += 1
        by_app[case["package"]] = {
            "role": case["role"],
            "platform": case["platform"],
            "app_family": case["app_family"],
            **_rate_block(case["counts"], min_support),
            "extra_hits": len(case["extra_hits"]),
            "unlabelled_findings": int(case.get("unlabelled_findings", 0)),
        }

    by_rule = {
        rid: _rate_block(acc, min_support)
        for rid, acc in sorted(by_rule_acc.items())
    }

    estimated_prec = [v["precision"] for v in by_app.values() if v["precision"] is not None]
    estimated_rec = [v["recall"] for v in by_app.values() if v["recall"] is not None]
    macro = {
        "apps": len(case_results),
        "apps_precision_estimated": len(estimated_prec),
        "apps_recall_estimated": len(estimated_rec),
        "precision_mean": _round4(sum(estimated_prec) / len(estimated_prec)) if estimated_prec else None,
        "recall_mean": _round4(sum(estimated_rec) / len(estimated_rec)) if estimated_rec else None,
        "precision_not_estimated": not estimated_prec,
        "recall_not_estimated": not estimated_rec,
    }

    return {
        "cases": len(case_results),
        "occurrences": len(_occurrences_from_cases(case_results)),
        **_rate_block(total_counts, min_support),
        "extra_hits": extra_hits_total,
        "unlabelled_findings": unlabelled_findings_total,
        "by_bucket": _bucket_block(case_results),
        "by_rule": by_rule,
        "by_app": dict(sorted(by_app.items())),
        "macro": macro,
    }


def load_occurrence_label_docs(
    labels_dir: Path | None = None,
) -> dict[str, dict[str, Any]]:
    """Load and validate every occurrence label document below ``labels_dir``.

    Returns a mapping from labelled package to ``{"doc", "path", "sha256"}``.
    Tuning and holdout documents live side by side in the tree; each document's
    ``role`` field decides which evaluation set it belongs to.
    """
    base = Path(labels_dir) if labels_dir is not None else OCCURRENCE_LABELS_DIR
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Occurrence labels directory not found: {base}")
    files = sorted(p for p in base.rglob("*.json") if p.is_file())
    if not files:
        raise ValueError(f"No occurrence label JSON files found below: {base}")

    docs: dict[str, dict[str, Any]] = {}
    for path in files:
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"{path}: unable to load occurrence labels: {exc}") from exc
        doc = validate_occurrence_labels(raw, source=str(path))
        pkg = doc["package"]
        if pkg in docs:
            raise ValueError(f"{path}: duplicate occurrence label package '{pkg}'")
        docs[pkg] = {"doc": doc, "path": path, "sha256": hash_label_document(path)}
    return docs


def resolve_case_input(doc: dict[str, Any], cases_dir: Path | None = None) -> Path:
    """Resolve a label document's ``input.path`` against the corpus root."""
    base = Path(cases_dir) if cases_dir is not None else OCCURRENCE_CORPUS_DIR
    path = (base / doc["input"]["path"]).resolve()
    if not path.exists():
        raise ValueError(
            f"{doc['package']}: labelled case input not found: {doc['input']['path']} (looked at {path})"
        )
    return path


def load_occurrence_findings(
    docs_by_pkg: dict[str, dict[str, Any]],
    cases_dir: Path | None = None,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Run the static pipeline over the labelled case inputs.

    Android cases are pre-decoded trees evaluated through the synthetic loader;
    iOS cases are packed declarative ``.ipa`` trees.  Every labelled package
    must yield findings, and each recorded input hash is verified so a label
    set can never silently describe a different case than it hashes.
    """
    from . import precision_harness as PH

    base = Path(cases_dir) if cases_dir is not None else OCCURRENCE_CORPUS_DIR
    wanted_platforms = {d["doc"]["platform"] for d in docs_by_pkg.values()}
    findings_by_app: dict[str, list[dict[str, Any]]] = {}
    for platform in sorted(wanted_platforms):
        root = base / "cases" / platform
        if not root.is_dir():
            continue
        if platform == "android":
            findings_by_app.update(PH.load_synthetic_findings(root, cfg=cfg))
        elif platform == "ios":
            findings_by_app.update(PH.load_ios_synthetic_findings(root, cfg=cfg))
    missing = sorted(pkg for pkg in docs_by_pkg if pkg not in findings_by_app)
    if missing:
        raise ValueError(f"No findings produced for labelled occurrence case(s): {', '.join(missing)}")
    return findings_by_app


def verify_case_inputs(
    docs_by_pkg: dict[str, dict[str, Any]],
    cases_dir: Path | None = None,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Compute every labelled case's input hash and compare with the recorded one.

    Returns the per-case provenance records and a list of staleness problems.  A
    stale case must never contribute a trusted metric: its labels describe a
    different input than the one analysed.
    """
    base = Path(cases_dir) if cases_dir is not None else OCCURRENCE_CORPUS_DIR
    provenance: dict[str, dict[str, Any]] = {}
    problems: list[str] = []
    for pkg in sorted(docs_by_pkg):
        entry = docs_by_pkg[pkg]
        doc = entry["doc"]
        path = resolve_case_input(doc, base)
        computed = hash_case_input(path)
        recorded = doc["input"]["sha256"]
        match = computed == recorded
        provenance[pkg] = {
            "labels_path": entry["path"].relative_to(_repo_root()).as_posix()
            if entry["path"].is_relative_to(_repo_root())
            else str(entry["path"]),
            "labels_sha256": entry["sha256"],
            "input_path": doc["input"]["path"],
            "input_kind": doc["input"]["kind"],
            "input_sha256_recorded": recorded,
            "input_sha256_computed": computed,
            "input_match": match,
            "platform": doc["platform"],
            "role": doc["role"],
        }
        if not match:
            problems.append(
                f"{pkg}: labelled case input hash drifted (recorded {recorded[:12]}..., computed {computed[:12]}...)"
            )
    return provenance, problems


def verify_holdout_manifest(
    docs_by_pkg: dict[str, dict[str, Any]],
    provenance: dict[str, dict[str, Any]],
    manifest_path: Path | None = None,
    corpus_root: Path | None = None,
) -> dict[str, Any]:
    """Verify the frozen holdout reservation against the committed manifest.

    The manifest pins the SHA-256 of each holdout label file and case input.
    Manifest entry paths are relative to the occurrence corpus root (the
    manifest lives inside it).  Any drift means the holdout data changed after
    it was reserved: its exclusion from tuning is no longer provable, which is
    reported (and gated) regardless of whether holdout results were requested.
    """
    target = Path(manifest_path) if manifest_path is not None else HOLDOUT_MANIFEST_PATH
    root = Path(corpus_root) if corpus_root is not None else (target.parent)
    drift: list[str] = []
    if not target.is_file():
        return {"schema": HOLDOUT_MANIFEST_SCHEMA, "frozen": False, "drift": [f"holdout manifest missing: {target}"], "entries": {}}
    try:
        manifest = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return {"schema": HOLDOUT_MANIFEST_SCHEMA, "frozen": False, "drift": [f"holdout manifest unreadable: {exc}"], "entries": {}}
    if not isinstance(manifest, dict) or not isinstance(manifest.get("entries"), dict):
        return {"schema": HOLDOUT_MANIFEST_SCHEMA, "frozen": False, "drift": ["holdout manifest has no 'entries' object"], "entries": {}}
    entries: dict[str, str] = {str(k): str(v) for k, v in manifest["entries"].items()}

    holdout_pkgs = sorted(p for p, e in docs_by_pkg.items() if e["doc"]["role"] == "holdout")
    covered_rels: set[str] = set()
    for pkg in holdout_pkgs:
        prov = provenance.get(pkg) or {}
        entry = docs_by_pkg[pkg]
        corpus_labels_rel = (
            entry["path"].relative_to(root).as_posix() if entry["path"].is_relative_to(root) else None
        )
        for key in ("labels_path", "input_path"):
            if key == "labels_path":
                rel = corpus_labels_rel or str(prov.get("labels_path") or "")
            else:
                rel = str(prov.get("input_path") or "")
            covered_rels.add(rel)
            expected = entries.get(rel)
            actual = str(prov.get("labels_sha256" if key == "labels_path" else "input_sha256_computed") or "")
            if expected is None:
                drift.append(f"{pkg}: holdout manifest has no entry for {key} '{rel}'")
            elif expected != actual:
                drift.append(f"{pkg}: holdout {key} '{rel}' drifted from the frozen manifest")
    unused = sorted(rel for rel in entries if rel not in covered_rels)
    for rel in unused:
        drift.append(f"holdout manifest entry '{rel}' matches no labelled holdout case")
    return {
        "schema": HOLDOUT_MANIFEST_SCHEMA,
        "frozen": not drift,
        "drift": drift,
        "entries": entries,
        "holdout_cases": holdout_pkgs,
    }


MUTANTS: dict[str, str] = {
    "detector_disabled": (
        "remove every observed finding; every finding-expectation occurrence must read FN"
    ),
    "wrong_entity": (
        "move one matched finding to a non-labelled class; its occurrence must read FN "
        "and the moved hit must surface as an extra hit, never as a TP"
    ),
    "missed_occurrence": (
        "drop one of several same-rule findings; the dropped occurrence must read FN "
        "while its sibling stays TP"
    ),
    "extra_same_rule_hit": (
        "add a finding under an already-TP rule on an unlabelled entity; FP must increase"
    ),
    "positive_defect_swap": (
        "re-bucket a positive-control occurrence as defect; the match must degrade to "
        "unreviewed instead of counting TP"
    ),
    "label_plugin_id_drift": (
        "rename a label's rule to an undeclared id; the occurrence must read FN and the "
        "detector's hits must stay visible, not silently relabelled"
    ),
    "stale_input_health": (
        "bump a recorded input hash; the case must read stale and strict evaluation must fail"
    ),
}


def _first_assigned(
    docs_by_pkg: dict[str, dict[str, Any]],
    findings_by_pkg: dict[str, list[dict[str, Any]]],
) -> tuple[str, dict[str, Any], int, int] | None:
    """First (package, label, finding-index, occurrence-index) the evaluator assigns.

    Returns the observation the evaluator would claim as its first TP, addressed
    back to the finding (and location slot for merged findings) that produced it.
    """
    for pkg in sorted(docs_by_pkg):
        doc = docs_by_pkg[pkg]["doc"]
        findings = findings_by_pkg.get(pkg) or []
        observations = expand_observations(findings)
        for occ in sorted(doc["occurrences"], key=lambda o: o["id"]):
            if occ["expect"] != "finding":
                continue
            cands = [
                (i, obs) for i, obs in enumerate(observations)
                if rule_matches(obs, occ) and entity_matches(obs, occ)[0]
            ]
            if cands:
                obs = cands[0][1]
                finding_idx = next(
                    (j for j, f in enumerate(findings) if str(f.get("finding_id") or "") == obs["finding_id"]),
                    None,
                )
                if finding_idx is None:
                    continue
                return pkg, occ, finding_idx, int(obs.get("occurrence_index") or 0)
    return None


def build_mutant(
    docs_by_pkg: dict[str, dict[str, Any]],
    findings_by_pkg: dict[str, list[dict[str, Any]]],
    mutant: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Return a mutated copy of the corpus for one named metric-oracle mutant.

    Mutants are oracle tests for the metric itself: each applies a controlled
    fault to labels or findings and the evaluation must react in the documented
    direction.  They mutate deep copies only; callers keep their inputs intact.
    """
    labels = copy.deepcopy(docs_by_pkg)
    findings = copy.deepcopy(findings_by_pkg)
    if mutant not in MUTANTS:
        raise ValueError(f"unknown mutant '{mutant}' (expected one of {sorted(MUTANTS)})")

    if mutant == "detector_disabled":
        for pkg in findings:
            findings[pkg] = []
        return labels, findings

    if mutant == "stale_input_health":
        stale_pkg = sorted(labels)[0]
        labels[stale_pkg]["doc"]["input"]["sha256"] = "f" * 64
        return labels, findings

    if mutant == "positive_defect_swap":
        for pkg in sorted(labels):
            for occ in labels[pkg]["doc"]["occurrences"]:
                if occ["expect"] == "finding" and occ["bucket"] == "positive_control":
                    occ["bucket"] = "defect"
                    return labels, findings
        raise ValueError("mutant 'positive_defect_swap' needs a positive_control occurrence")

    assigned = _first_assigned(labels, findings)
    if assigned is None:
        raise ValueError(f"mutant '{mutant}' needs at least one assignable finding occurrence")
    pkg, occ, fidx, occ_idx = assigned
    target_findings = findings[pkg]

    if mutant == "wrong_entity":
        target = dict(target_findings[fidx])
        locations = target.get("locations")
        if isinstance(locations, list) and len(locations) > occ_idx:
            moved = dict(locations[occ_idx])
            moved["cls"] = "com.mutant.wrongentity.MovedSite"
            moved["method"] = "moved"
            target["locations"] = [dict(loc) if i != occ_idx else moved for i, loc in enumerate(locations)]
        else:
            target["cls"] = "com.mutant.wrongentity.MovedSite"
            target["method"] = "moved"
        target_findings[fidx] = target
        return labels, findings

    if mutant == "missed_occurrence":
        for cand_pkg in sorted(labels):
            doc = labels[cand_pkg]["doc"]
            pkg_findings = findings[cand_pkg]
            observations = expand_observations(pkg_findings)
            rule_by_occ = {o["id"]: str(o["rule"]) for o in doc["occurrences"]}
            claimed: set[int] = set()
            claimed_by_rule: dict[str, list[int]] = {}
            for occ in sorted(
                (o for o in doc["occurrences"] if o["expect"] == "finding"), key=lambda o: o["id"]
            ):
                cands = [
                    (i, obs) for i, obs in enumerate(observations)
                    if i not in claimed and rule_matches(obs, occ) and entity_matches(obs, occ)[0]
                ]
                if cands:
                    first_i = cands[0][0]
                    claimed.add(first_i)
                    claimed_by_rule.setdefault(rule_by_occ[occ["id"]], []).append(first_i)
            for rid in sorted(claimed_by_rule):
                idxs = sorted(claimed_by_rule[rid])
                if len(idxs) < 2:
                    continue
                drop_obs = observations[idxs[1]]
                drop_finding = str(drop_obs.get("finding_id") or "")
                drop_loc = int(drop_obs.get("occurrence_index") or 0)
                kept: list[dict[str, Any]] = []
                for f in pkg_findings:
                    if str(f.get("finding_id") or "") != drop_finding:
                        kept.append(f)
                        continue
                    locations = f.get("locations")
                    if isinstance(locations, list) and len(locations) > 1:
                        g = dict(f)
                        g["locations"] = [
                            loc for k, loc in enumerate(locations) if k != drop_loc
                        ]
                        g["occurrences"] = len(g["locations"])
                        kept.append(g)
                    # else: single-site finding - omitting it is the miss itself
                findings[cand_pkg] = kept
                return labels, findings
        raise ValueError("mutant 'missed_occurrence' needs two same-rule finding occurrences")

    if mutant == "extra_same_rule_hit":
        target_findings.append({
            "rule_id": occ["rule"],
            "canonical_rule_id": occ["rule"],
            "severity": "high",
            "confidence": "likely",
            "cls": "com.mutant.extrasite.UnlabelledSite",
            "method": "unlabelledSite",
            "entity": {"type": "method", "id": "com.mutant.extrasite.UnlabelledSite#unlabelledSite", "package": ""},
            "location": "UnlabelledSite.java:1",
            "evidence": "synthetic extra hit injected by the mutant builder",
            "finding_id": "mutant0extra000000",
            "source": "static",
        })
        return labels, findings

    if mutant == "label_plugin_id_drift":
        drifted = f"{occ['rule']}-DRIFTED"
        for o in labels[pkg]["doc"]["occurrences"]:
            if o["id"] == occ["id"]:
                o["rule"] = drifted
        return labels, findings

    raise ValueError(f"mutant '{mutant}' is registered but not implemented")


def occurrence_gate(report: dict[str, Any]) -> tuple[bool, list[str]]:
    """Corpus-integrity gate for occurrence evaluation.

    The gate asserts that the independently labelled corpus still evaluates
    clean (no false finds, no misses, nothing parked for review), that every
    analysed input still matches its recorded hash, and that the frozen holdout
    reservation is intact.  It deliberately contains no precision/recall
    threshold: occurrence rates carry support counts and are reported, not
    required.  Holdout *results* are advisory by design and are never gated, so
    iterating the tuning corpus cannot tune against them.
    """
    failures: list[str] = []
    tuning = report.get("tuning") or {}
    if not int(tuning.get("cases", 0)):
        failures.append("Tuning corpus is empty; label at least one tuning case")
    for key, label in (("fp", "False-positive occurrences"), ("fn", "False-negative occurrences"),
                       ("unreviewed", "Unreviewed occurrences")):
        if int(tuning.get(key, 0)) > 0:
            failures.append(f"{label} {tuning.get(key)} in the tuning corpus exceed 0")
    stale = list(report.get("provenance", {}).get("stale_inputs") or [])
    for msg in stale:
        failures.append(f"Stale labelled case input: {msg}")
    holdout = report.get("holdout") or {}
    if not holdout.get("frozen", False):
        for msg in holdout.get("drift") or ["holdout reservation is not verifiable"]:
            failures.append(f"Holdout reservation drift: {msg}")
    if not holdout.get("holdout_cases"):
        failures.append("Holdout reservation is empty; reserve at least one frozen holdout case")
    return (not failures, failures)


def _fmt_support(block: dict[str, Any], kind: str) -> str:
    val = block.get(kind)
    if val is not None:
        return _fmt_rate(val)
    sup_key = f"{kind}_support"
    return f"not estimated (support {block.get(sup_key, 0)} < {block.get('min_support', 0)})"


def _fmt_macro(block: dict[str, Any], kind: str) -> str:
    val = block.get(f"{kind}_mean")
    if val is not None:
        return _fmt_rate(val)
    return f"not estimated (0/{block.get('apps', 0)} apps cleared the support floor)"


def format_occurrence_markdown(report: dict[str, Any]) -> str:
    """Render the deterministic occurrence-level quality report."""
    tuning = report["tuning"]
    lines: list[str] = [
        "## Occurrence-Level Quality Metrics",
        "",
        "Independent occurrence labels over source-built synthetic cases; complements",
        "the fixture/rule regression score with per-occurrence TP/FP/TN/FN/unreviewed",
        "accounting. Not a field-quality estimate: labels, cases, and inputs are synthetic.",
        "",
        f"- **Detector hash:** `{report['provenance']['detector_hash'][:16]}`",
        f"- **Support floor:** {report['provenance']['min_support']} (below it a rate is `not estimated`)",
        "",
        "### Tuning Corpus Overview",
        f"- **Cases:** {tuning['cases']} | **Labelled occurrences:** {tuning['occurrences']}",
        (
            f"- **Counts:** TP={tuning['tp']}, FP={tuning['fp']}, TN={tuning['tn']}, "
            f"FN={tuning['fn']}, unreviewed={tuning['unreviewed']}"
        ),
        (
            f"- **Micro precision:** {_fmt_support(tuning, 'precision')} "
            f"(support {tuning['precision_support']}) | "
            f"**Micro recall:** {_fmt_support(tuning, 'recall')} (support {tuning['recall_support']})"
        ),
        (
            f"- **Extra hits:** {tuning['extra_hits']} | **Unlabelled rule hits:** "
            f"{tuning['unlabelled_findings']}"
        ),
        (
            f"- **Per-app macro:** precision {_fmt_macro(tuning['macro'], 'precision')}, "
            f"recall {_fmt_macro(tuning['macro'], 'recall')} "
            f"({tuning['macro']['apps_precision_estimated']}/{tuning['macro']['apps']} apps estimated)"
        ),
    ]

    lines.extend(["", "### Outcome by Expectation Bucket", "",
                  "| Bucket | Labelled | TP | FP | TN | FN | Unreviewed |", "|---|---|---|---|---|---|---|"])
    for bucket, entry in tuning.get("by_bucket", {}).items():
        lines.append(
            f"| {C.redact(bucket)} | {entry['labelled']} | {entry['tp']} | {entry['fp']} "
            f"| {entry['tn']} | {entry['fn']} | {entry['unreviewed']} |"
        )

    lines.extend(["", "### Per-Rule Occurrence Metrics", "",
                  "| Rule ID | TP | FP | TN | FN | Unreviewed | Precision | Recall |", "|---|---|---|---|---|---|---|---|"])
    for rid, rm in tuning.get("by_rule", {}).items():
        lines.append(
            f"| {C.redact(rid)} | {rm['tp']} | {rm['fp']} | {rm['tn']} | {rm['fn']} "
            f"| {rm['unreviewed']} | {_fmt_support(rm, 'precision')} | {_fmt_support(rm, 'recall')} |"
        )

    lines.extend(["", "### Per-App Occurrence Metrics", "",
                  "| Case | Role | TP | FP | TN | FN | Unreviewed | Precision | Recall |", "|---|---|---|---|---|---|---|---|---|"])
    for pkg, am in tuning.get("by_app", {}).items():
        lines.append(
            f"| {C.redact(pkg)} | {am['role']} | {am['tp']} | {am['fp']} | {am['tn']} | {am['fn']} "
            f"| {am['unreviewed']} | {_fmt_support(am, 'precision')} | {_fmt_support(am, 'recall')} |"
        )

    lines.extend(["", "### Extra Observed Hits", ""])
    extra = tuning.get("extra_hit_details") or []
    if not extra:
        lines.append("_No extra hits of labelled rules._")
    else:
        lines.append("| Rule | Class | Method | Reason |")
        lines.append("|---|---|---|---|")
        for hit in extra:
            f = hit["finding"]
            lines.append(
                f"| {C.redact(str(f.get('rule_id') or ''))} "
                f"| {C.redact(str(f.get('class') or f.get('entity_id') or ''))} "
                f"| {C.redact(str(f.get('method') or ''))} | {C.redact(hit['reason'])} |"
            )

    holdout = report.get("holdout") or {}
    lines.extend([
        "",
        "### Reserved Holdout",
        "",
        f"- **Reservation frozen:** {'yes' if holdout.get('frozen') else 'NO'}",
        f"- **Reserved cases:** {len(holdout.get('holdout_cases') or [])}",
    ])
    if holdout.get("drift"):
        for msg in holdout["drift"]:
            lines.append(f"  - drift: {C.redact(msg)}")
    if holdout.get("evaluated"):
        ho = holdout["overall"] or {}
        lines.append(
            f"- **Holdout counts (advisory, never gated):** TP={ho.get('tp', 0)}, FP={ho.get('fp', 0)}, "
            f"TN={ho.get('tn', 0)}, FN={ho.get('fn', 0)}, unreviewed={ho.get('unreviewed', 0)}"
        )
        lines.append(
            f"- **Holdout precision:** {_fmt_support(ho, 'precision')} | "
            f"**Holdout recall:** {_fmt_support(ho, 'recall')}"
        )
    else:
        lines.append("- **Holdout results:** not evaluated in this run (reserved; use --occ-include-holdout)")

    lines.extend(["", "### Case Input Provenance", "",
                  "| Case | Role | Input | Hash Match |", "|---|---|---|---|"])
    for pkg, prov in (report.get("provenance", {}).get("cases") or {}).items():
        lines.append(
            f"| {C.redact(pkg)} | {prov['role']} | {C.redact(prov['input_path'])} "
            f"| {'yes' if prov['input_match'] else 'NO'} |"
        )
    return "\n".join(lines)


def evaluate_labelled_cases(
    docs_by_pkg: dict[str, dict[str, Any]],
    findings_by_pkg: dict[str, list[dict[str, Any]]],
) -> list[dict[str, Any]]:
    """Evaluate every labelled case against its findings (deterministic order)."""
    missing = sorted(pkg for pkg in docs_by_pkg if pkg not in findings_by_pkg)
    if missing:
        raise ValueError(f"No findings supplied for labelled occurrence case(s): {', '.join(missing)}")
    return [
        evaluate_case(docs_by_pkg[pkg]["doc"], findings_by_pkg[pkg])
        for pkg in sorted(docs_by_pkg)
    ]


def build_occurrence_report(
    *,
    labels_dir: Path | None = None,
    cases_dir: Path | None = None,
    min_support: int = DEFAULT_MIN_SUPPORT,
    include_holdout: bool = False,
    holdout_manifest_path: Path | None = None,
    cfg: C.Config | dict[str, Any] | None = None,
) -> tuple[dict[str, Any], tuple[bool, list[str]]]:
    """Load the occurrence corpus, evaluate it, verify health, and gate.

    Returns the report document and the corpus-integrity gate result.  Tuning
    cases always evaluate; reserved holdout cases evaluate only on explicit
    request and are reported separately so their results can stay out of the
    tuning loop.
    """
    min_support = int(min_support)
    if min_support < 0:
        raise ValueError(f"min_support must be non-negative (got {min_support})")
    docs_by_pkg = load_occurrence_label_docs(labels_dir)
    base = Path(cases_dir) if cases_dir is not None else OCCURRENCE_CORPUS_DIR
    provenance, stale = verify_case_inputs(docs_by_pkg, base)
    findings_by_pkg = load_occurrence_findings(docs_by_pkg, base, cfg=cfg)

    tuning_docs = {p: e for p, e in docs_by_pkg.items() if e["doc"]["role"] == "tuning"}
    holdout_docs = {p: e for p, e in docs_by_pkg.items() if e["doc"]["role"] == "holdout"}

    tuning_cases = evaluate_labelled_cases(tuning_docs, findings_by_pkg)
    tuning = aggregate_cases(tuning_cases, min_support=min_support)
    tuning["extra_hit_details"] = [
        {"finding": hit["finding"], "reason": hit["reason"]}
        for case in tuning_cases
        for hit in case["extra_hits"]
    ]

    holdout_summary = verify_holdout_manifest(
        docs_by_pkg, provenance, manifest_path=holdout_manifest_path, corpus_root=base
    )
    holdout_block: dict[str, Any] = {
        "schema": holdout_summary["schema"],
        "frozen": holdout_summary["frozen"],
        "drift": holdout_summary["drift"],
        "holdout_cases": holdout_summary["holdout_cases"],
        "evaluated": False,
        "overall": None,
    }
    if include_holdout and holdout_docs:
        holdout_cases = evaluate_labelled_cases(holdout_docs, findings_by_pkg)
        holdout_block["overall"] = aggregate_cases(holdout_cases, min_support=min_support)
        holdout_block["evaluated"] = True

    corpus_root = (
        base.relative_to(_repo_root()).as_posix() if base.is_relative_to(_repo_root()) else str(base)
    )
    report: dict[str, Any] = {
        "schema": REPORT_SCHEMA_VERSION,
        "provenance": {
            "corpus_root": corpus_root,
            "detector_hash": detector_hash(),
            "min_support": int(min_support),
            "stale_inputs": stale,
            "cases": provenance,
        },
        "tuning": tuning,
        "holdout": holdout_block,
    }
    return report, occurrence_gate(report)


def main(argv: list[str] | None = None) -> int:
    """Direct CLI entry for occurrence evaluation (the harness script wraps this)."""
    parser = argparse.ArgumentParser(
        description="Evaluate occurrence-level detection quality over independently labelled cases."
    )
    parser.add_argument("--labels-dir", help="Directory tree of occurrence label JSON files")
    parser.add_argument("--cases-dir", help="Occurrence corpus root (defaults to tests/quality/occurrence)")
    parser.add_argument("--include-holdout", action="store_true", help="Also evaluate reserved holdout cases (advisory)")
    parser.add_argument("--min-support", type=int, default=DEFAULT_MIN_SUPPORT)
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--strict", action="store_true", help="Exit non-zero when the corpus-integrity gate fails")
    parser.add_argument("--list-mutants", action="store_true", help="List registered metric-oracle mutants and exit")
    args = parser.parse_args(argv)

    if args.list_mutants:
        for name in sorted(MUTANTS):
            print(f"{name}: {MUTANTS[name]}")
        return 0

    C.load_config()
    try:
        report, (passed, failures) = build_occurrence_report(
            labels_dir=Path(args.labels_dir) if args.labels_dir else None,
            cases_dir=Path(args.cases_dir) if args.cases_dir else None,
            min_support=args.min_support,
            include_holdout=bool(args.include_holdout),
        )
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_occurrence_markdown(report))
    if not passed:
        for failure in failures:
            print(f"GATE: {failure}", file=sys.stderr)
    if args.strict and not passed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
