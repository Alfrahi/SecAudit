# Ghidra headless deep-native plugin — benchmark measurement record

The optional analyst-mode headless analysis ships **disabled by default** and
is triple-gated: `analyzers.ghidra.enabled: true` **and**
`analyzers.ghidra.analyst_mode: true` (an explicit analyst decision per run)
**and** `SECAUDIT_EXPERIMENTAL=1`. It analyses only the .so libraries the
in-repo ELF hardening stage flagged, never every bundled library.

## Adoption gates

- under 10 minutes wall-clock per flagged library
- mapping layer emits canonical findings at `potential` confidence only
- analyst-triggered only; zero impact on default runs

## Recorded measurement (2026-11-30, this environment)

`scripts/benchmark_protocol.py --plugin ghidra` was executed against all four
labelled fixtures:

- every run returned the honest plugin-contract status `unavailable` with
  reason `ghidra analyzeHeadless not found` — Ghidra is not installed in this
  environment, so no headless run could be measured
- duration ~0.1 s/APK (launch failure only), peak RSS ~28 MB (interpreter only)
- no findings were emitted, so no FP evidence exists either way

## Verdict

**Rejected for adoption in this environment**: the gates cannot be measured
without Ghidra installed, and no gate is forced in. The plugin remains an
optional, default-off, analyst-triggered extra; the import/export summary →
canonical finding mapping layer is unit-tested against synthetic Ghidra
output. Re-run the benchmark on a host with Ghidra installed
(`analyzers.ghidra.binary` or `.ghidra_home`, or `analyzeHeadless` on `PATH`)
before considering enabling it.
