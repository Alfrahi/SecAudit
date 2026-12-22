"""Seeded parser/plugin mutation campaign.

This package holds the deterministic mutation harness for SecAudit's
pure-Python parser and artefact-reader surfaces (APK/AAB/IPA archives, AXML
protobuf manifests, DEX, ELF, Mach-O, LZ4/XALZ, Hermes/IL2CPP/Xamarin
metadata, JSON finding documents, plugin output, and compressed offline OSV
databases).

Layout:

- ``seeds.py``    deterministic synthetic seed inputs per parser target;
- ``mutations.py`` seeded byte-level and archive-structure mutation operators;
- ``targets.py``  the parser-target registry (invoke + invariants per target);
- ``harness.py``  one-mutation execution with the invariant checks;
- ``campaign.py`` plan/execute/summarize a campaign (optionally subprocess
  isolated) plus crash-seed minimisation and persistence;
- ``worker.py``   subprocess entry point used by the isolated campaign;
- ``test_mutation_harness.py`` the always-on PR gate (small deterministic
  subset, harness mechanics, committed-seed regression);
- ``crashes/``    minimised inputs that once violated an invariant, replayed
  as permanent regression tests.

The campaign is deliberately NOT a coverage-guided fuzzer: it needs no new
runtime dependency and every input is reproducible from a seed string.
"""
