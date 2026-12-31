# Rule authoring guide

How to add a detection rule that actually fires, is scored, is rendered with
remediation guidance, and passes every gate. The short version lives in
`audit/README.md` §Adding a rule and in `AGENTS.md` §Adding or changing a
detection rule; this guide is the full workflow.

## 1. Where rules live

Code-pattern rules are split by category into domain modules under
`audit/lib/rules/`. Each module holds one list of rule dicts:

| File | List | Covers |
|---|---|---|
| `audit/lib/rules/crypto.py` | `CRYPTO_RULES` | Cryptography and key management |
| `audit/lib/rules/network.py` | `NETWORK_RULES` | Network and TLS, plus the shared cleartext-HTTP host denylist helpers |
| `audit/lib/rules/storage.py` | `STORAGE_RULES` | Storage, databases, and SQL injection |
| `audit/lib/rules/webview_ipc.py` | `WEBVIEW_IPC_RULES` | WebView and IPC/component communication |
| `audit/lib/rules/privacy_platform.py` | `PRIVACY_PLATFORM_RULES` | Privacy, logging, platform hardening, authentication, code quality, resilience |
| `audit/lib/rules/secrets_rules.py` | `SECRETS_RULES` | Hardcoded-secret detection; also `SECRET_PUBLIC_PATTERNS` and `REDACT_RULES` |
| `audit/lib/rules/native.py` | `NATIVE_RULES` | Strings (regex rules) and ELF hardening checks (`kind`-based, no regex) in bundled native libraries (`lib/<abi>/*.so`) |
| `audit/lib/rules/smali.py` | `SMALI_RULES` | Smali fallback when jadx yields no sources; reuses canonical ids |
| `audit/lib/rules/metadata.py` | — | `RULE_META`, `POSITIVE`, `SKIP_PACKAGES`, permission hints, path classification |

`audit/lib/rules/__init__.py` assembles the domain lists into the canonical
`RULES` list. It owns `_RULE_ORDER` (the canonical id ordering) and, at import
time, checks that the order tuple matches the defined ids exactly and that no
id is duplicated — a mismatch raises `ValueError` at import, before any scan
runs. The same module precompiles `COMPILED`, `NATIVE_COMPILED`, and
`SMALI_COMPILED` (each rule dict plus a `regex_c` entry).

`audit/lib/rules_code.py` is a compatibility facade: it re-exports the package
surface (`RULES`, `COMPILED`, `NATIVE_RULES`, `SMALI_RULES`, `RULE_META`,
`POSITIVE`, `REDACT_RULES`, `SKIP_PACKAGES`, and friends) so existing imports
keep working. It holds no rule data of its own. Manifest and resource rules
are separate: they live in `audit/lib/rules_manifest.py` and are executed by
`audit/lib/static_manifest.py`.

### The import-time reactivity gap (read this first)

The compiled tables are built **once, at import time**: `COMPILED` is a
snapshot taken when `audit/lib/rules/__init__.py` is first imported. Appending
a dict to the facade's `RULES` list after import mutates that list object (the
facade and the package share it), but `COMPILED` does not change, and the
scanner iterates `COMPILED` — so a rule added that way **silently never
fires**. There is no runtime registration hook. The only supported path is
the one below: add the dict to a domain module and its id to `_RULE_ORDER` in
`audit/lib/rules/__init__.py`, then restart the process (a fresh
`./sec-audit` invocation re-imports).

## 2. Adding a code rule

### 2.1 Pick the domain module and append the dict

Choose the module by category from the table in §1 and append a dict to its
list. Fields: `id`, `title`, `severity`, `masvs`, `cwe`, `glob`,
`confidence`, `regex`, `note`. Optional: `min_target_sdk=N` (the rule only
describes a defect on newer platforms; `scan_code` gates it against the
decoded manifest's `targetSdkVersion`, and an unknown SDK means the rule
applies), `impact` (used when present instead of falling back to `note`),
and `"taint": true` (opts the rule into the bounded taint engine in
`static_flows.py`, which attaches `is_tainted`/`taint_path` evidence —
additive only, never a suppression or a confidence promotion; no shipped
rule opts in).

Conventions the tables follow:

- `glob` is usually `*.java`; a `*.java` glob also matches `.kt` files, and
  both `.java` and `.kt` decompiled sources are scanned. Use `*.kt` only for
  Kotlin-only shapes.
- `severity` is one of `info`, `low`, `medium`, `high`, `critical`, and
  `confidence` is one of the fixed vocabulary `confirmed`, `likely`,
  `potential` (see §4). A test checks every rule table against both sets.
- Binary-only surfaces do not belong in the Java/Kotlin lists: strings in
  `.so` files go to `NATIVE_RULES` in `audit/lib/rules/native.py`, and the
  smali fallback goes to `SMALI_RULES` in `audit/lib/rules/smali.py`
  (canonical ids, so findings dedupe with the jadx path; a smali entry must
  keep the same severity as its Java twin). Java/Kotlin rules without a smali
  twin are fine — the uncovered set is derived automatically as
  `SMALI_UNCOVERED_CODE_RULES`, and coverage reporting accounts for it.

### 2.2 Register the id in the canonical order

Add the new id to `_RULE_ORDER` in `audit/lib/rules/__init__.py`. The
integrity check there compares the tuple against the assembled domain lists:
a missing or duplicated id raises `ValueError` at import.

### 2.3 Add remediation metadata

Add the id to `RULE_META` in `audit/lib/rules/metadata.py` with `remediation`
and `verify` entries. A test fails for any code rule without both
(`TestCodeRuleMetadata.test_every_code_rule_has_remediation_guidance`), and
every rule must carry `impact` or `note`.

### 2.4 Register the taxonomy entry

Add the id to `audit/lib/catalog/rule_taxonomy.json` under `rules`, with
`masvs` equal to the rule's `masvs` (and `cwe` listed when the rule declares
one; `maswe` and `mastg_tests` entries must be valid catalogue ids when
present). Bump `rule_count` to match — a test asserts the count equals the
number of entries and that every registered rule id has an entry whose MASVS
matches the rule table. Also add a row to the code-rules table in
`audit/README.md`: the README table's MASVS cell is checked against the
taxonomy.

### 2.5 Account for the remediation example

Every registered rule id is accounted for exactly once
(`test_every_registered_rule_is_covered_excluded_or_positive`):

- covered: an entry in `audit/lib/catalog/remediation_examples.json` (the
  `examples` map, keyed by rule id, with `language`, `insecure`, and
  `secure` fields), or
- excluded: an entry in `audit/lib/catalog/remediation_exclusions.json` with
  a `category` (one of `informational`, `dynamic-collector`,
  `native-library`, `build-pipeline`, `chain-correlation`,
  `crossplatform-bundle`, `plugin-triage`) and a `reason`, or
- a positive control: the id is in `POSITIVE` (see §2.7).

A new rule in none of the three fails the accounting test.

### 2.6 Add corpus samples (positive and negative)

Add the id to `TestRuleCorpus.CORPUS` in
`tests/test_rule_corpus_samples.py` with at least one positive sample (must
match) and one negative sample (must stay silent). The corpus check is strict
at 100% for new rules: `./scripts/check_rule_corpus.py --strict` enforces the
burn-down ceiling in `tests/corpus_burndown.json` (currently zero
grandfathered rules at 100% coverage, so any uncovered rule fails; the
absolute no-exemptions mode is `--no-burndown`), and native/smali/manifest
surfaces must stay at 100% with no exemptions. Negative samples should cover the near-miss shapes that
look similar but are safe — that is where false positives come from.

### 2.7 Secret-bearing and positive rules

- If the match snippet can contain a secret value, add the id to
  `REDACT_RULES` in `audit/lib/rules/secrets_rules.py`. If the rule introduces
  a new secret *shape*, also add a pattern to `_redact_patterns` in
  `audit/lib/common/redact.py` (never to a report template; token shapes keep
  their prefix in the mask, e.g. `ghp_[REDACTED]`, never the value). Adding an
  id to `REDACT_RULES` also requires a representative sample in
  `test_every_redact_rule_masks_secret_values` in
  `tests/test_rules_detections.py` — that test's sample map must equal
  `REDACT_RULES` exactly. Rules whose id contains `SECRET` are checked for
  `REDACT_RULES` membership by a separate test.
- If the rule reports a *strength* (a defensive control correctly in place),
  add the id to `POSITIVE` in `audit/lib/rules/metadata.py` and declare
  severity `info`, following the neighbouring positive entries. Positive
  controls are reported as strengths and do not reduce the score; picking the
  wrong bucket changes gating, so choose deliberately.

### 2.8 Keep library code quiet

Rules that should stay quiet on library code rely on `SKIP_PACKAGES` in
`audit/lib/rules/metadata.py` (segment-boundary package prefixes) and on
`scan.skip_thirdparty_paths` in config. If a new rule fires on a well-known
SDK, extend those lists rather than narrowing the regex until it stops
matching the defect in app code.

### 2.9 Regex safety

Rule tables run against arbitrarily large decompiled sources. Keep regexes
free of catastrophic-backtracking shapes: no unbounded quantifier nested
inside another unbounded quantifier, no alternation under unbounded
repetition whose branches share a leading character (a bounded group wrapper
does not shield it), and no variable-width element inside an unbounded loop
body that can absorb its neighbours' characters. `./scripts/check_rule_regex.py`
enforces this mechanically in the CI lint job; a pattern the conservative
heuristic false-positives on is allowlisted in that script with the reason it
is safe — prefer bounding windows over allowlisting.

## 3. Adding a manifest rule

Manifest/resource rules are pure data in `audit/lib/rules_manifest.py`
(`MANIFEST_RULES`, keyed by rule id) plus a decision in
`audit/lib/static_manifest.py`. Both halves are required:

1. Add the entry to `MANIFEST_RULES` with `id`, `title`, `severity`,
   `masvs`, `cwe`, `description`, `impact`, `remediation`, `verify`, and
   `slots` (the payload keys the decision reads from the parsed manifest).
   Manifest entries carry their remediation guidance inline — there is no
   `RULE_META` entry for them.
2. Emit the finding from `manifest_findings()` in
   `audit/lib/static_manifest.py` via `_mk()` (defined in
   `audit/lib/static_common.py`). **Every id passed to `_mk()` must exist in
   `MANIFEST_RULES`** — `lookup()` raises `KeyError` otherwise, and a missing
   entry aborts the whole static stage.
3. Add the taxonomy entry in `audit/lib/catalog/rule_taxonomy.json` (§2.4)
   and account for the remediation example (§2.5) the same way code rules do.
4. Add positive and negative samples to `TestManifestRuleCorpus.CORPUS` in
   `tests/test_rule_corpus.py`.

Deliberate exceptions to "emit from `manifest_findings()`" — these findings
are emitted from `static.analyse_apk()` instead (their payloads/decisions
still live in `static_manifest.py`):

- `MANIFEST-FILEPROVIDER-PATHS` via `_paths_finding()` (the `<paths>`
  FileProvider payload is collected by `_paths_findings()`).
- `MANIFEST-FRAMEWORK` via `_framework_finding()` from the framework
  fingerprint. It is a coverage statement, not a control — keep it out of
  the positive controls.
- `MANIFEST-BACKUP-RULES` via `_backup_rules_finding()`.
- `MANIFEST-V1-ONLY-SIGNING` and `MANIFEST-SIGNING-MODERN` via
  `_signing_scheme_finding()` from the inventory signing record.

## 4. Confidence and severity policy

The confidence vocabulary is fixed: `confirmed | likely | potential`.

- `confirmed` is reserved for findings whose evidence the toolkit proves
  locally: literal attribute/API presence, structurally validated secret
  formats, and parsed binary structure. A heuristic match (for example a key
  used outside the Keystore) must not be promoted to `confirmed`. If a rule
  table default is `confirmed`, its id must be added to
  `_RULE_TABLE_ALLOWLIST` for that module in
  `tests/test_confidence_integrity.py` with a one-line justification — that
  guard pins every `confirmed` emission site in both directions.
- `likely` is for patterns that are strong evidence of the defect but depend
  on context the regex cannot see.
- `potential` is for leads: configuration observations and shapes that need
  human triage. Conditional observations (a setting that is only a defect in
  combination with something else) belong here.

Severity guidance: `critical`/`high` for directly exploitable or
credential-compromising defects, `medium`/`low` for defects that need a
supporting condition, `info` for inventories, configuration context, and
positive controls. When in doubt, match the nearest existing rule in the same
domain module.

## 5. Worked examples

### 5.1 A regex rule end-to-end: `CRYPTO-ECB`

Trace one existing rule through every surface; a new code rule touches the
same places with a new id:

1. The dict lives in `audit/lib/rules/crypto.py` (`CRYPTO_RULES`): id
   `CRYPTO-ECB`, severity `high`, `MASVS-CRYPTO-1`, `CWE-327`, glob
   `*.java`, confidence `likely`, regex anchored on
   `Cipher.getInstance(".../ECB...")`, note explaining the plaintext-structure
   leak.
2. `"CRYPTO-ECB"` is the first entry of `_RULE_ORDER` in
   `audit/lib/rules/__init__.py`; the import-time check ties the tuple to the
   domain lists.
3. `RULE_META["CRYPTO-ECB"]` in `audit/lib/rules/metadata.py` carries the
   `remediation` (use an authenticated mode with a fresh IV/nonce) and
   `verify` (confirm no `*/ECB/*` request remains) text rendered in reports.
4. `audit/lib/catalog/rule_taxonomy.json` has a `CRYPTO-ECB` entry whose
   `masvs` and `cwe` match the dict.
5. `audit/lib/catalog/remediation_examples.json` has a `CRYPTO-ECB` example
   (`language`, `insecure`, `secure`), so the id is covered in the §2.5
   accounting.
6. `TestRuleCorpus.CORPUS["CRYPTO-ECB"]` in
   `tests/test_rule_corpus_samples.py` holds the positive and negative
   samples the strict corpus check requires.
7. It is neither secret-bearing (`REDACT_RULES`) nor a positive control
   (`POSITIVE`) — matches are cipher transformation strings, not values.
8. The row in the code-rules table in `audit/README.md` shows the same
   severity, MASVS, CWE, and confidence as the dict.

### 5.2 A manifest rule end-to-end: `MANIFEST-DEBUGGABLE`

1. `MANIFEST_RULES["MANIFEST-DEBUGGABLE"]` in
   `audit/lib/rules_manifest.py`: severity `high`, `MASVS-RESILIENCE-1`,
   `CWE-489`, with `description`, `impact`, `remediation`, and `verify`
   inline, and `slots=("debuggable",)`.
2. `manifest_findings()` in `audit/lib/static_manifest.py` emits it via
   `_mk("MANIFEST-DEBUGGABLE", "confirmed", ...)` when the parsed manifest
   flags carry `debuggable="true"` — a literal attribute the decoded tree
   proves, hence `confirmed`. Every id passed to `_mk()` exists in
   `MANIFEST_RULES` (step 1), so `lookup()` cannot fail.
3. `audit/lib/catalog/rule_taxonomy.json` has the matching entry, and
   `audit/lib/catalog/remediation_examples.json` covers the id.
4. `TestManifestRuleCorpus.CORPUS["MANIFEST-DEBUGGABLE"]` in
   `tests/test_rule_corpus.py` requires the rule to fire on
   `android:debuggable="true"` and stay silent on `"false"`.

## 6. Validation gates before opening a PR

Run the gates that cover what you touched; a rule change touches most of
them:

```bash
.venv/bin/python -m pytest -q tests/test_rule_corpus_samples.py   # corpus + metadata
.venv/bin/python scripts/check_rule_corpus.py --strict            # corpus completeness
.venv/bin/python scripts/check_rule_regex.py                      # regex safety lint
.venv/bin/python -m ruff check .                                  # lint
.venv/bin/python -m mypy                                          # type check (correctness core)
.venv/bin/python -m pytest -q                                     # full suite
```

Then, when the change alters what the fixtures produce or what reports
render:

- Update the precision labels under `tests/precision/` if fixture behaviour
  changes, and re-run `./scripts/precision_harness.py --strict
  --min-rule-coverage 1.0 --check-baseline`.
- Regenerate golden reports with
  `./scripts/regen_golden_reports.py --regen-golden` (a mode flag is
  required; read its `--help` first — `--check` verifies without writing)
  and review the
  regenerated diff line by line — every changed line must be explained by
  the new rule.
- Run the fixture smoke tests:
  `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke`.
- If you added or removed tests, update the suite counts in
  `audit/README.md` and `AGENTS.md` in the same change — a test measures the
  real suite against them.
- Do an end-to-end check against a fixture:
  `./sec-audit all --apk apks/sec-fixture-vuln.apk` should show the new
  detection firing (or stay silent, for the clean fixture).
