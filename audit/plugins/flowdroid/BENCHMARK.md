# FlowDroid taint plugin — benchmark measurement record

The optional experimental taint plugin ships **disabled by default** and is
double-gated (`analyzers.flowdroid.enabled: true` in config **and**
`SECAUDIT_EXPERIMENTAL=1` in the environment). It is never default-on.

## Adoption gates (from the tool-evaluation protocol)

- at least 1 new true critical/high finding on the vulnerable fixture
- under 5 minutes wall-clock per APK
- under 4 GB peak RSS per APK
- under 20% false-positive rate on the labelled fixtures (the occurrence
  evaluator's aggregate `fp/(tp+fp)` rate over the labelled corpus, recorded
  in `gate_results.labelled_false_positives.fp_rate`; null while precision
  is not estimated)

## Recorded measurement (2026-11-29, this environment)

`.venv/bin/python scripts/benchmark_protocol.py --plugin flowdroid` was
executed against the fixture APKs (`apks/sec-fixture-{vuln,clean,v1only,obfuscated}.apk`;
the script defaults to `apks/*.apk`, and no occurrence-label corpus ships
for this plugin, so a run without a label document records
`evaluation_error`):

- every run returned the honest plugin-contract status `unavailable` with
  reason `flowdroid binary/jar not found` — the FlowDroid executable is not
  installed in this environment, so no taint run could be measured
- duration ~0.1 s/APK (launch failure only), peak RSS ~29 MB (interpreter only)
- no findings were emitted, so the false-discovery gate is unmeasured (the
  harness records a null `fp_rate` rather than assuming a pass)

## Verdict

**Rejected for adoption in this environment**: the gates cannot be met without
the FlowDroid tool, and no gate is forced in. The plugin remains an optional,
default-off, double-gated extra; the curated source/sink specification lives in
`audit/data/flowspec.json` and the mapping layer is unit-tested against
synthetic FlowDroid output. Re-run the benchmark on a host with FlowDroid
installed (`analyzers.flowdroid.binary` or `.jar`, or `flowdroid` on `PATH`)
before considering enabling it.
