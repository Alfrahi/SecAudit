# Performance manifest and baselines

Two committed documents live here, produced and consumed by
`scripts/perf_capture.py` (see `audit/README.md` → "Continuous assessment"
for the full contract and RUNBOOK §11 for the fixed host):

- **`manifest.json`** — the measurement plan (`performance-manifest-v1`):
  which app families are measured (pinned sha256 per APK, build metadata,
  required characteristics), which stages, how many cold/warm iterations,
  the documented reset procedure, and the *proposed* regression threshold.
  Every defect in this file is unusable input; a family is flipped from
  `pending` to `measured` only when a real capture on the fixed host has
  recorded it.
- **`baseline.json`** — the committed measurement (`performance-baseline-v1`),
  written by an actual capture and reviewed before it is committed. It
  records per family and per mode (cold/warm never mix): p50/p95/max per
  stage and total, peak child process-tree RSS, the end-of-run size of the
  target's work directory, scanned/opaque byte coverage, and
  timeout/partial/error/fallback rates — next to the host/toolchain identity,
  iteration counts and manifest digest that produced them. A pending family
  appears with a reason, never a number.

The gate (`.venv/bin/python scripts/perf_capture.py --check FRESH BASELINE`) enforces the
baseline's recorded proposed p95 fraction, any new stage timeout, and the
`config.json` absolute budgets; a fresh capture whose recorded identity
differs from the baseline is a re-capture request (exit 2), never a false
regression. Without a measured baseline the gate is "not armed" (exit 0 with
a named note) — no performance claim is made before measurement.

Nothing in either document may carry a host path or a secret: the capture
sanitises both (canonical redaction, absolute-path and credential-key
refusal), and the tests pin that.
