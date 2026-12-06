#!/usr/bin/env python3
"""Check that detection rules have corresponding positive and negative test corpus samples."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if __name__ == "__main__" and venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import rules_code as RC
from lib import rules_manifest as RM
from tests.test_rule_corpus_samples import TestRuleCorpus
from tests.test_rule_corpus import (
    TestManifestRuleCorpus,
    TestNativeRuleCorpus,
    TestSmaliRuleCorpus,
)

BURNDOWN_PATH = ROOT / "tests" / "corpus_burndown.json"


@contextmanager
def _scoped_chdir(target: Path):
    prev = Path.cwd()
    os.chdir(target)
    try:
        yield
    finally:
        os.chdir(prev)


def load_burndown(path: Path = BURNDOWN_PATH) -> tuple[int, float, dict[str, str]]:
    """Load and validate the tracked grandfathered rule burn-down configuration."""
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"{path}: unreadable burn-down config: {exc}") from exc

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{path}: invalid JSON in burn-down config: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")

    for req_key in ("max_grandfathered", "min_coverage_pct", "grandfathered"):
        if req_key not in data:
            raise ValueError(f"{path}: missing required key '{req_key}'")

    raw_max = data["max_grandfathered"]
    if isinstance(raw_max, bool) or not isinstance(raw_max, int) or raw_max < 0:
        raise ValueError(f"{path}: 'max_grandfathered' must be a non-negative integer")

    raw_min_pct = data["min_coverage_pct"]
    if isinstance(raw_min_pct, bool) or not isinstance(raw_min_pct, (int, float)):
        raise ValueError(f"{path}: 'min_coverage_pct' must be a number between 0 and 100")
    min_coverage_pct = float(raw_min_pct)
    if not (0.0 <= min_coverage_pct <= 100.0):
        raise ValueError(f"{path}: 'min_coverage_pct' must be between 0 and 100")

    raw_gf = data["grandfathered"]
    if not isinstance(raw_gf, dict):
        raise ValueError(f"{path}: 'grandfathered' must be a JSON object mapping rule_id -> reason")

    grandfathered: dict[str, str] = {}
    for k, v in raw_gf.items():
        if not isinstance(k, str) or not k.strip():
            raise ValueError(f"{path}: grandfathered rule IDs must be non-empty strings")
        if not isinstance(v, str):
            raise ValueError(
                f"{path}: grandfathered entry '{k}' must be a string, got {type(v).__name__}"
            )
        if not v.strip():
            raise ValueError(f"{path}: grandfathered entry '{k}' must have a non-empty reason string")
        grandfathered[k] = v

    return raw_max, min_coverage_pct, grandfathered


def __getattr__(name: str):
    if name == "LEGACY_UNSAMPLED_RULES":
        if not BURNDOWN_PATH.is_file():
            return frozenset()
        return frozenset(load_burndown()[2].keys())
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _corpus_surfaces() -> list[tuple[str, str, set[str], dict]]:
    """Return (surface, source_label, rule_ids, corpus) for every rule engine."""
    return [
        ("code", "rules_code.RULES", {r["id"] for r in RC.RULES}, TestRuleCorpus.CORPUS),
        (
            "native",
            "rules_code.NATIVE_RULES",
            {r["id"] for r in RC.NATIVE_RULES},
            TestNativeRuleCorpus.CORPUS,
        ),
        (
            "smali",
            "rules_code.SMALI_RULES",
            {r["id"] for r in RC.SMALI_RULES},
            TestSmaliRuleCorpus.CORPUS,
        ),
        (
            "manifest",
            "rules_manifest.MANIFEST_RULES",
            set(RM.MANIFEST_RULES.keys()),
            TestManifestRuleCorpus.CORPUS,
        ),
    ]


def _validate_surface_entries(
    surface: str,
    source_label: str,
    rule_ids: set[str],
    corpus: dict,
    *,
    allow_missing: bool,
) -> list[str]:
    """Validate corpus entries and optional completeness for a single rule surface."""
    errors: list[str] = []
    for rule_id, samples in corpus.items():
        if rule_id not in rule_ids:
            errors.append(
                f"Corpus entry '{rule_id}' ({surface}) does not exist in {source_label}"
            )
        if not isinstance(samples, (tuple, list)) or len(samples) != 2:
            errors.append(
                f"Corpus entry '{rule_id}' ({surface}) must be a (positives, negatives) 2-tuple"
            )
            continue
        positives, negatives = samples
        if not positives:
            errors.append(
                f"Corpus entry '{rule_id}' ({surface}) has 0 positive samples (at least 1 required)"
            )
        if not negatives:
            errors.append(
                f"Corpus entry '{rule_id}' ({surface}) has 0 negative samples (at least 1 required)"
            )

    if not allow_missing:
        missing = sorted(r for r in rule_ids if r not in corpus)
        if missing:
            errors.append(
                f"New {surface} rule(s) without test corpus sample: {', '.join(missing)}. "
                f"Every new rule in {source_label} must include at least 1 positive and 1 negative sample."
            )
    return errors


def _surface_stats(
    surfaces: list[tuple[str, str, set[str], dict]],
) -> list[tuple[str, int, int, float]]:
    """Return (surface, sampled_count, total_count, coverage_pct) per engine."""
    stats: list[tuple[str, int, int, float]] = []
    for surface, _source, rule_ids, corpus in surfaces:
        total = len(rule_ids)
        sampled = len(set(corpus.keys()) & rule_ids)
        pct = (sampled / total * 100.0) if total else 0.0
        stats.append((surface, sampled, total, pct))
    return stats


def check_corpus(
    strict: bool = False,
    *,
    no_burndown: bool = False,
    burndown: tuple[int, float, dict[str, str]] | None = None,
) -> tuple[int, list[str]]:
    """Verify rule corpus coverage, sample quality, and burn-down ratchet invariants.

    Code rules track legacy exemptions in ``tests/corpus_burndown.json``; native,
    smali, and manifest rules must stay at 100% corpus coverage with no exemptions.
    Returns (exit_code, messages).
    """
    surfaces = _corpus_surfaces()
    errors: list[str] = []

    # 1. Validate sample quality across every surface and full coverage on
    # non-burndown surfaces (native, smali, manifest).
    code_rule_ids: set[str] = set()
    code_corpus: dict = {}
    for surface, source_label, rule_ids, corpus in surfaces:
        is_code = surface == "code"
        if is_code:
            code_rule_ids = rule_ids
            code_corpus = corpus
        errors.extend(
            _validate_surface_entries(
                surface,
                source_label,
                rule_ids,
                corpus,
                allow_missing=is_code,
            )
        )

    all_unsampled = sorted(r for r in code_rule_ids if r not in code_corpus)
    sampled_count = len(set(code_corpus.keys()) & code_rule_ids)
    total_count = len(code_rule_ids)
    pct = (sampled_count / total_count * 100.0) if total_count else 0.0

    if no_burndown:
        if all_unsampled:
            errors.append(
                f"No-burndown mode: {len(all_unsampled)} rule(s) lack corpus samples: {', '.join(all_unsampled)}"
            )
        return (1 if errors else 0, errors)

    if burndown is None:
        max_grandfathered, min_coverage_pct, grandfathered = load_burndown()
    else:
        max_grandfathered, min_coverage_pct, grandfathered = burndown

    # 2. Verify code burn-down list contains only existing, unsampled code rules
    unknown_burndown = sorted(r for r in grandfathered if r not in code_rule_ids)
    if unknown_burndown:
        errors.append(
            f"Burn-down list references unknown rule(s): {', '.join(unknown_burndown)}"
        )

    stale_burndown = sorted(r for r in grandfathered if r in code_corpus)
    if stale_burndown:
        errors.append(
            f"Stale burn-down entry/entries already have corpus samples (remove from corpus_burndown.json): "
            f"{', '.join(stale_burndown)}"
        )

    # 3. Check for untracked code rules lacking corpus samples
    new_unsampled = sorted(r for r in code_rule_ids if r not in code_corpus and r not in grandfathered)
    if new_unsampled:
        errors.append(
            f"New rule(s) without test corpus sample: {', '.join(new_unsampled)}. "
            "Every new detection rule must include at least 1 positive and 1 negative sample in TestRuleCorpus."
        )

    # 4. Enforce strict mode ratchet & coverage floor for code rules
    if strict:
        if len(grandfathered) > max_grandfathered:
            errors.append(
                f"Strict mode: burn-down list has {len(grandfathered)} grandfathered rule(s), "
                f"exceeding ratchet ceiling max_grandfathered={max_grandfathered}"
            )
        if pct < min_coverage_pct:
            errors.append(
                f"Strict mode: corpus coverage {pct:.1f}% is below required floor {min_coverage_pct:.1f}%"
            )

    return (1 if errors else 0, errors)


def format_burndown_summary(
    sampled_count: int,
    total_count: int,
    max_grandfathered: int,
    min_coverage_pct: float,
    grandfathered: dict[str, str],
) -> list[str]:
    """Return human-readable lines listing the active burn-down backlog."""
    pct = (sampled_count / total_count * 100.0) if total_count else 0.0
    lines = [
        f"Burn-down list ({len(grandfathered)}/{max_grandfathered} grandfathered max; "
        f"coverage {sampled_count}/{total_count} = {pct:.1f}%, floor {min_coverage_pct:.1f}%):",
    ]
    for rule_id in sorted(grandfathered):
        lines.append(f"  - {rule_id}: {grandfathered[rule_id]}")
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check rule corpus sample coverage")
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Enforce burn-down ratchet ceiling, coverage floor, and print visible burn-down list",
    )
    parser.add_argument(
        "--no-burndown",
        action="store_true",
        help="Require 100%% of rules to have corpus samples without burn-down exemptions",
    )
    args = parser.parse_args(argv)

    with _scoped_chdir(ROOT):
        surfaces = _corpus_surfaces()
        stats = _surface_stats(surfaces)
        breakdown = ", ".join(f"{name} {s}/{t} = {p:.1f}%" for name, s, t, p in stats)
        _code_name, sampled_count, total_count, _code_pct = next(
            s for s in stats if s[0] == "code"
        )
        all_rule_ids = next(
            rule_ids for name, _source, rule_ids, _corpus in surfaces if name == "code"
        )

        if args.no_burndown:
            code, errors = check_corpus(strict=args.strict, no_burndown=True)
            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                print(f"\nCorpus coverage: {breakdown}", file=sys.stderr)
                return code
            print(f"OK: Rule corpus samples verified ({breakdown}; 0 exemptions).")
            return 0

        try:
            max_grandfathered, min_coverage_pct, grandfathered = load_burndown()
        except ValueError as exc:
            print(f"ERROR: {exc}", file=sys.stderr)
            return 1

        code, errors = check_corpus(
            strict=args.strict,
            no_burndown=False,
            burndown=(max_grandfathered, min_coverage_pct, grandfathered),
        )
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            print(f"\nCorpus coverage: {breakdown}", file=sys.stderr)
            return code

        exempt_count = len(set(grandfathered.keys()) & all_rule_ids)
        print(
            f"OK: Rule corpus samples verified ({breakdown}; "
            f"{exempt_count} grandfathered code rules tracked)."
        )
        if args.strict:
            for line in format_burndown_summary(
                sampled_count, total_count, max_grandfathered, min_coverage_pct, grandfathered
            ):
                print(line)
        else:
            print(
                "All non-grandfathered rules across code, native, smali, and manifest sets "
                "have required positive and negative samples."
            )
        return 0


if __name__ == "__main__":
    sys.exit(main())
