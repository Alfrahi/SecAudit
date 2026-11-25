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
from tests.test_audit import TestRuleCorpus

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


def check_corpus(
    strict: bool = False,
    *,
    no_burndown: bool = False,
    burndown: tuple[int, float, dict[str, str]] | None = None,
) -> tuple[int, list[str]]:
    """Verify rule corpus coverage, sample quality, and burn-down ratchet invariants.

    Returns (exit_code, messages).
    """
    all_rule_ids = {r["id"] for r in RC.RULES}
    corpus = TestRuleCorpus.CORPUS
    errors: list[str] = []

    # 1. Verify quality of existing corpus entries
    for rule_id, samples in corpus.items():
        if rule_id not in all_rule_ids:
            errors.append(f"Corpus entry '{rule_id}' does not exist in rules_code.RULES")
        if not isinstance(samples, (tuple, list)) or len(samples) != 2:
            errors.append(f"Corpus entry '{rule_id}' must be a (positives, negatives) 2-tuple")
            continue
        positives, negatives = samples
        if not positives:
            errors.append(f"Corpus entry '{rule_id}' has 0 positive samples (at least 1 required)")
        if not negatives:
            errors.append(f"Corpus entry '{rule_id}' has 0 negative samples (at least 1 required)")

    all_unsampled = sorted(r for r in all_rule_ids if r not in corpus)
    sampled_count = len(set(corpus.keys()) & all_rule_ids)
    total_count = len(all_rule_ids)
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

    # 2. Verify burn-down list contains only existing, unsampled rules
    unknown_burndown = sorted(r for r in grandfathered if r not in all_rule_ids)
    if unknown_burndown:
        errors.append(
            f"Burn-down list references unknown rule(s): {', '.join(unknown_burndown)}"
        )

    stale_burndown = sorted(r for r in grandfathered if r in corpus)
    if stale_burndown:
        errors.append(
            f"Stale burn-down entry/entries already have corpus samples (remove from corpus_burndown.json): "
            f"{', '.join(stale_burndown)}"
        )

    # 3. Check for untracked rules lacking corpus samples
    new_unsampled = sorted(r for r in all_rule_ids if r not in corpus and r not in grandfathered)
    if new_unsampled:
        errors.append(
            f"New rule(s) without test corpus sample: {', '.join(new_unsampled)}. "
            "Every new detection rule must include at least 1 positive and 1 negative sample in TestRuleCorpus."
        )

    # 4. Enforce strict mode ratchet & coverage floor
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
        all_rule_ids = {r["id"] for r in RC.RULES}
        corpus_ids = set(TestRuleCorpus.CORPUS.keys())
        sampled_count = len(corpus_ids & all_rule_ids)
        total_count = len(all_rule_ids)
        pct = (sampled_count / total_count * 100.0) if total_count else 0.0

        if args.no_burndown:
            code, errors = check_corpus(strict=args.strict, no_burndown=True)
            if errors:
                for err in errors:
                    print(f"ERROR: {err}", file=sys.stderr)
                print(f"\nCorpus coverage: {sampled_count}/{total_count} ({pct:.1f}%)", file=sys.stderr)
                return code
            print(f"OK: Rule corpus samples verified ({sampled_count}/{total_count} rules sampled, {pct:.1f}%; 0 exemptions).")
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
            print(f"\nCorpus coverage: {sampled_count}/{total_count} ({pct:.1f}%)", file=sys.stderr)
            return code

        exempt_count = len(set(grandfathered.keys()) & all_rule_ids)
        print(
            f"OK: Rule corpus samples verified ({sampled_count}/{total_count} rules sampled, "
            f"{pct:.1f}%; {exempt_count} grandfathered rules tracked)."
        )
        if args.strict:
            for line in format_burndown_summary(
                sampled_count, total_count, max_grandfathered, min_coverage_pct, grandfathered
            ):
                print(line)
        else:
            print("All non-grandfathered rules have required positive and negative samples.")
        return 0


if __name__ == "__main__":
    sys.exit(main())
