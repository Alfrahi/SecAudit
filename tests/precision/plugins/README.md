# Plugin benchmark label corpus

Adoption benchmark labels for the gated optional plugins. The intended
layout is one directory per plugin (`<plugin>/*.json`), but **no label
documents ship yet** — this directory currently contains only this README.
`scripts/benchmark_protocol.py` consumes the labels as the labelled universe
for its true-positive and false-positive gates and fails closed when a
plugin's directory is missing or empty, so every benchmark stays honestly
rejected (`evaluation_error`) until a real, labelled engine run exists.

## Format

Each document is one labelled case — one fixture APK — in the
`occurrence-expectations-v1` schema (validated by
`audit/lib/quality_metrics.py::validate_occurrence_labels`):

```json
{
  "schema": "occurrence-expectations-v1",
  "package": "com.secaudit.fixture",
  "platform": "android",
  "role": "tuning",
  "input": {
    "kind": "synthetic-android",
    "path": "apks/sec-fixture-vuln.apk",
    "sha256": "<64-hex sha256 of that APK>"
  },
  "occurrences": [
    {
      "id": "tp-1",
      "rule": "FLOW-<SOURCE>-<SINK>",
      "bucket": "defect",
      "expect": "finding",
      "entity": {"class": "com.secaudit.fixture.Example", "method": "send"},
      "severity": "high",
      "confidence": "potential"
    },
    {
      "id": "clean-1",
      "rule": "FLOW-<SOURCE>-<SINK>",
      "bucket": "clean_surface",
      "expect": "absence",
      "entity": {"class": "com.secaudit.fixture.Clean", "method": "safe"}
    }
  ]
}
```

- `input.path` is relative to the repository root and `input.sha256` pins the
  APK's bytes; a benchmark whose APK hash drifted from the pin rejects.
- `rule` is the plugin-local rule id the engine emits (`FLOW-*`, `CAPA-*`,
  `GHIDRA-*`, `RIZIN-*`); every rule the engine actually fires must be covered
  by some label, or the benchmark's label-universe gate blocks the
  false-positive measurement (unknown labels are never counted as zero FP).
- Matching is semantic: labels pin entities (normalized class/method, or an
  entity id such as a library path), never line numbers or tool spellings.
- Only `expect: "finding"` occurrences may declare `severity`/`confidence`;
  clean surfaces are `expect: "absence"` and must stay silent.

Label a case only after a real engine run on the pinned APK: the labels are
the ground truth the adoption verdict is measured against.
