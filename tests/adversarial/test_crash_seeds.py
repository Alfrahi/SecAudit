"""Regression tests for committed crash seeds.

A crash seed is a minimised parser input that once violated an invariant
(unexpected exception type, unbounded output, a leak, ...) and is kept so the
violation can never silently return.  Every seed document must be well-formed
and its input must replay through the recorded target *within contract*
today, with the recorded expectation matching exactly - so a regression to
the historical behaviour fails the suite instead of passing quietly.

Seeds are added by ``scripts/mutate_artifacts.py --minimize-violations`` after
a campaign run finds a violation and the underlying parser gap is fixed.  The
directory starts empty: absence of seeds means no violation has survived a
fix, not that the machinery is unused (the harness mechanics are exercised in
``test_mutation_harness.py``).
"""
from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from tests.adversarial import campaign as CAMP  # noqa: E402
from tests.adversarial.targets import select_targets  # noqa: E402

CRASH_DIR = Path(__file__).resolve().parent / "crashes"

REQUIRED_KEYS = {
    "schema_version", "id", "family", "target", "invariant", "detail",
    "expectation", "input", "minimized", "minimization", "history",
    "environment",
}


class TestCrashSeedDirectory(unittest.TestCase):
    """Every committed seed is well-formed and replays within contract."""

    def test_seed_documents_are_well_formed_and_unique(self):
        seeds_found = sorted(CRASH_DIR.glob("*.json"))
        ids = []
        for path in seeds_found:
            doc = json.loads(path.read_text(encoding="utf-8"))
            missing = REQUIRED_KEYS - set(doc)
            self.assertFalse(missing, f"{path.name}: missing keys {sorted(missing)}")
            self.assertEqual(doc["schema_version"], CAMP.SEED_SCHEMA_VERSION)
            self.assertEqual(doc["id"], path.stem, f"{path.name}: id must match filename")
            self.assertIn(doc["expectation"].split(":")[0], ("ok", "handled", "violation"))
            self.assertLessEqual(
                doc["input"]["size_bytes"], CAMP.MAX_SEED_BYTES,
                f"{path.name}: seed input was not minimised below the cap",
            )
            ids.append(doc["id"])
        self.assertEqual(len(ids), len(set(ids)), "duplicate crash-seed ids")

    def test_known_seed_targets_exist(self):
        for path in sorted(CRASH_DIR.glob("*.json")):
            doc = json.loads(path.read_text(encoding="utf-8"))
            with self.subTest(seed=path.name):
                select_targets(names=[str(doc["target"])])  # raises when unknown

    def test_every_seed_replays_within_contract(self):
        seeds_found = sorted(CRASH_DIR.glob("*.json"))
        for path in seeds_found:
            with self.subTest(seed=path.name):
                conforms, detail = CAMP.replay_seed(path)
                self.assertTrue(conforms, detail)

    def test_replay_flags_changed_behaviour(self):
        """A seed whose recorded expectation no longer matches fails replay."""
        import base64
        import json as _json
        import tempfile

        target = select_targets(names=["native.parse_elf_bytes"])[0]
        # A valid ELF header parses cleanly, so the recorded expectation of an
        # exception no longer holds - replay must say so instead of passing.
        data = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 60
        doc = {
            "schema_version": CAMP.SEED_SCHEMA_VERSION,
            "id": "synthetic-changed",
            "family": target.family,
            "target": target.name,
            "invariant": "exception_contract",
            "detail": "historical behaviour no longer reproduces",
            "expectation": "handled:ValueError",
            "input": {
                "encoding": "base64",
                "input_name": target.input_name,
                "data": base64.b64encode(data).decode("ascii"),
                "size_bytes": len(data),
            },
            "minimized": False,
            "minimization": "hand-built negative fixture",
            "history": [{"observed": "2026-12-22", "behavior": "negative fixture"}],
            "environment": {"python": "test", "platform": "test"},
        }
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "synthetic-changed.json"
            path.write_text(_json.dumps(doc), encoding="utf-8")
            conforms, detail = CAMP.replay_seed(path)
        self.assertFalse(conforms)
        self.assertIn("recorded expectation", detail)


if __name__ == "__main__":
    unittest.main()
