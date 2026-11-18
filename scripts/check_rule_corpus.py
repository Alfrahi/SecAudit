#!/usr/bin/env python3
"""Check that code detection rules have corresponding test corpus samples."""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
venv_py = ROOT / ".venv" / "bin" / "python"
if __name__ == "__main__" and venv_py.exists() and Path(sys.executable).resolve() != venv_py.resolve():
    os.execv(str(venv_py), [str(venv_py)] + sys.argv)

os.chdir(ROOT)
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from lib import rules_code as RC
from tests.test_audit import TestRuleCorpus

# Existing rules grandfathered prior to mandatory corpus enforcement.
# As samples are added for these legacy rules, remove them from this set.
LEGACY_UNSAMPLED_RULES: frozenset[str] = frozenset({
    "AUTH-BIOMETRIC-NO-CRYPTO",
    "CODE-DESERIALIZE",
    "CRYPTO-ECB",
    "CRYPTO-HARDCODED-KEY",
    "CRYPTO-INSECURE-PRNG",
    "CRYPTO-KEYSTORE",
    "CRYPTO-KEYSTORE-NO-AUTH",
    "CRYPTO-LOW-ITERATIONS",
    "CRYPTO-RSA-PKCS1",
    "CRYPTO-WEAK-CIPHER",
    "IPC-CLIPBOARD-LEAK",
    "IPC-DYNAMIC-LOAD",
    "IPC-EXEC",
    "IPC-INTENT-REDIRECT",
    "IPC-PENDING-MUTABLE",
    "IPC-RECEIVER-UNEXPORTED",
    "LOG-SENSITIVE",
    "LOG-TOKEN-DUMP",
    "NET-CERT-PINNING",
    "NET-TLS-VERSION",
    "NET-TRUST-ALL",
    "PLAT-ENCRYPTED-SP",
    "PLAT-OVERLAY-WINDOW",
    "PLAT-TAPJACKING-PROTECTED",
    "PRIV-APP-VISIBILITY",
    "PRIV-BROADCAST",
    "PRIV-DEVICE-ID",
    "PRIV-LOCATION",
    "PRIV-SMS",
    "SECRET-AWS-KEY",
    "SECRET-FIREBASE-URL",
    "SECRET-GOOGLE-API",
    "SECRET-JWT-TOKEN",
    "SECRET-PRIVATEKEY",
    "SECRET-SLACK-WEBHOOK",
    "SECRET-STRIPE-KEY",
    "STORE-EXTERNAL",
    "STORE-MODE",
    "STORE-SQLI",
    "STORE-TEMP-FILE",
    "WEB-FILE-ACCESS",
    "WEB-HTTPAUTH-PROCEED",
    "WEB-INTENT-SCHEME",
    "WEB-JS-BRIDGE",
    "WEB-JS-ENABLED",
    "WEB-MIXED-CONTENT",
    "WEB-SAFEBROWSING-DISABLED",
    "WEB-UNIVERSAL-FILE-ACCESS",
})


def check_corpus(strict: bool = False) -> tuple[int, list[str]]:
    """Verify rule corpus coverage and quality.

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

    # 2. Check for new rules lacking corpus samples
    new_unsampled = sorted(r for r in all_rule_ids if r not in corpus and r not in LEGACY_UNSAMPLED_RULES)
    if new_unsampled:
        errors.append(
            f"New rule(s) without test corpus sample: {', '.join(new_unsampled)}. "
            "Every new detection rule must include at least 1 positive and 1 negative sample in TestRuleCorpus."
        )

    # 3. If strict mode, check all rules
    all_unsampled = sorted(r for r in all_rule_ids if r not in corpus)
    if strict and all_unsampled:
        errors.append(
            f"Strict mode: {len(all_unsampled)} rule(s) lack corpus samples: {', '.join(all_unsampled)}"
        )

    return (1 if errors else 0, errors)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check rule corpus sample coverage")
    parser.add_argument("--strict", action="store_true", help="Require 100% of rules to have corpus samples")
    args = parser.parse_args(argv)

    all_rule_ids = {r["id"] for r in RC.RULES}
    corpus_ids = set(TestRuleCorpus.CORPUS.keys())
    sampled_count = len(corpus_ids & all_rule_ids)
    total_count = len(all_rule_ids)
    pct = (sampled_count / total_count * 100.0) if total_count else 0.0

    code, errors = check_corpus(strict=args.strict)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"\nCorpus coverage: {sampled_count}/{total_count} ({pct:.1f}%)", file=sys.stderr)
        return code

    exempt_count = len(LEGACY_UNSAMPLED_RULES & all_rule_ids)
    print(f"OK: Rule corpus samples verified ({sampled_count}/{total_count} rules sampled, {pct:.1f}%; {exempt_count} legacy rules exempt).")
    print("All new rules have required positive and negative samples.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
