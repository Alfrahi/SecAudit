# Changelog

All notable changes to SecAudit are documented in this file, generated from
`git log` and grouped by month, then by conventional commit prefix (`feat`,
`fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `chore`). Subjects that did
not follow the convention ("Add …", "Fix …", "Split …", `static:`,
`pipeline:`, `tests:`, `harden:`, `sca,sbom:`, …) are folded into the closest
group; every bullet keeps its short commit hash, so `git show <hash>` gives
the complete change.

## [v2026.12.0] — 2026-12-15

The first tagged release and the repository's baseline. **No tags existed
before this point** — the 156 commits between 2026-11-11 and 2026-12-14 were
never tagged, so there is no earlier known-good release marker; this tag is
the first.

### Release contents

- Apache-2.0 `LICENSE` and a root `NOTICE` itemising every vendored binary
  under `tools/` (apktool, jadx, OWASP dependency-check, OWASP ZAP — all
  unmodified Apache-2.0 releases), the OWASP data/schema attributions, and
  the copyleft boundary (external-subprocess-only GPL/AGPL/LGPL analyzers,
  pull-only MobSF image) (e751457).
- This `CHANGELOG.md` and the README "Releases" section describing the
  `vYYYY.M.P` tag convention and how releases are cut (added by the
  release-preparation commit).

### Highlights (detection-rule and behaviour changes)

- The detection surface grew to **215 rule entries over 161 distinct ids** —
  109 Java/Kotlin code rules, 18 native `.so` rules (including pure-Python
  ELF hardening), 53 smali fallback rules, and 35 manifest/resource/graph
  rules — pinned by a strict positive/negative sample corpus
  (`scripts/check_rule_corpus.py`) and a labelled precision/recall harness.
- **One population per number**: §1, SUMMARY, `--fail-on` gating and the
  risk score count the same primary defects; SDK, refuted, and
  positive-control findings are carried into SARIF with filterable
  properties and never render as open fails.
- Cross-engine correlation is **idempotent and order-invariant**; runtime
  observations refute/promote only entity-matched findings; ZAP alert rule
  ids derive from the full alert name so distinct alerts never merge.
- `finding_id` is **content-derived** (independent of the work directory),
  and the `--fail-on-regression` gate is suppression-dominant and
  bucket-complete.
- **Honest coverage**: `not_automated` never fails a gate, smali-fallback
  rules are not credited as "run", stage coverage carries Raw-items counts,
  partial/error markers and SCA `db_state` handling, and dynamic events are
  bounded with explicit skip/filter/unrepresented counters.
- **iOS parity**: `.ipa` first-class targets with Mach-O, entitlements and
  `PrivacyInfo.xcprivacy` ingestion, MASTG v2 iOS coverage, and the iOS
  Frida suite; Android keeps child gating, `--exercise`, and `--no-clear`.
- The **subprocess plugin host** (fixed failure contract, isolation,
  timeouts) drives 13 optional analyzers, including the double-gated
  experimental FlowDroid and AI-triage capabilities and the triple-gated
  capa/Ghidra deep-native plugins.

### Verification at tag time (P00 gate set, all green)

| Gate | Command | Result |
|---|---|---|
| Fast suite | `.venv/bin/python -m pytest -q` | 1798 passed, 6 skipped, 802 subtests passed |
| Lint | `ruff check .` | All checks passed |
| Types | `.venv/bin/python -m mypy` | no issues found in 3 source files |
| Config drift | `.venv/bin/python scripts/check_config_defaults.py` | OK — 220 keys compared, 3 documented divergences exempt |
| Rule corpus | `.venv/bin/python scripts/check_rule_corpus.py` | OK — code 109/109, native 18/18, smali 53/53, manifest 35/35 |
| Golden reports | `.venv/bin/python scripts/regen_golden_reports.py --check` | OK — all 16 golden reports match |

---

## 2026-12 (2026-12-01 → 2026-12-14)

### Features

- Add cross-platform extractors (bounded offline bundle scans), Frida
  child-gating/unpinning, `--compact-json`, and iOS pipeline parity (626e0f8).
- Add Cordova/Capacitor config-and-asset scans, Xamarin XABA/XALZ assembly
  parsing, and chunked cross-platform streaming (bbf803f).
- Update DataStore/WebView/Android 13–15 IPC rules, graph analysis, and
  Semgrep canonical dedupe (7c2cbe7).
- Cover native/R8 TLS unpinning, libc root hiding, crypto/DataStore, and
  obfuscated IPC in the dynamic hooks (5f4065d).
- Add `--no-clear` session reuse, the bounded `--exercise` UI/component
  driver, and default child gating (9467bdc).
- Add `.ipa` auto-discovery, SBOM/MobSF/cross-platform parity, Gadget
  attach, arbitration, and MASTG v2 iOS coverage (e782833).
- Expand iOS `.appex`/`.framework`/PrivacyInfo ingestion, dyld/ObjC/
  `__cstring` Mach-O analysis, and URLSession/Network.framework/BoringSSL
  Frida hooks (db724dc).
- Expand SCA/SBOM R8/DEX/native discovery, canonical dedupe, and offline
  OSV database support (63ffb77).
- Give `audit/config.json` and the in-code defaults one enforced surface in
  `default_config()` + `scripts/check_config_defaults.py` (ef39d3e).
- Slim `Dockerfile.analyzers` to system CLIs and wire the container fallback
  into sec-audit (166c9f0); harden container sidecar execution and align
  `setup_analyzers.sh` (e9ad360).
- Auto-detect sibling split APKs and filter multi-ABI splits on adb install
  (458876d).
- Tighten report honesty, taint correlation, smali coverage, and precision
  calibration (249f7a2).
- Reap process groups with bounded output capture; harden URL/MASVS/coverage
  gates (7b93e42).
- Add stage deadlines, validate SARIF at write time, and bound dynamic event
  collection (501bcb7).

### Fixes

- Derive `finding_id` from APK content rather than the work directory,
  across all engines (14c8624).
- Make global CLI options position-independent with suppressed subparser
  defaults (71a23cd); reject `--apk` on mobsf lifecycle sub-commands and
  share the zap cfg path with the `start` alias (6d56849).
- Contain per-event failures, treat partial persistence as a stage error,
  downgrade non-permissive unpin observations, and target the ZAP proxy
  port (56104fb).
- Decide cross-engine copy attribution on the complete finding set, keeping
  unattributable reports flagged for review and out of the score regardless
  of engine order (e456acf).
- Fix continuous trend ordering, stage-failure coverage reporting, stage
  exit codes, SARIF URI splitting, and static config forwarding (f13d36e).
- Fix hook telemetry accuracy and overload coverage in the dynamic Frida
  bundle (82b3c0b); fix Frida hook unpinning, `Runtime.exec[]`
  classification, native-load dedupe, VirtualDisplay flags, and
  PendingIntent mutability (0696fa1).
- Scope PendingIntent/manifest guards, isolate finding suppressions and dual
  arbitration, and standardize runner exit outcomes (069cc2d).
- Align the default ZAP proxy port on 8090 and harden listener, validation,
  and device-proxy handling (c90bede).
- Normalize iOS keychain pdmn fourcc values and inspect SecAccessControl
  biometric flags (9f8b2c4).
- Harden static/frida rule scoping, Kotlin analysis, and layout-XML line
  tracking (17648ac).
- Fix AAPT2 proto manifest fields, AAB SHA/workdir handling, analyzer venv
  parity, and gadget/mitmproxy edge cases (615070c).
- Resolve ZAP passive scope, Frida child-gating deadlock, inventory
  ownership, and gadget build/signing issues (edd5411).
- Harden plugin crash detection, report rendering, and CLI validation
  (a258517).
- Make `Dockerfile.analyzers` multi-stage, fix rizin/apkid/semgrep builds,
  and add `.dockerignore` (1850dd8).
- Isolate androguard/mitmproxy venvs, fix Cipher.init/SQLite hooks and adb
  stderr logging, and reduce TrustManager/ZAP/Semgrep/APKiD noise
  (bb4a3b2).
- Fix objection live mode: auto-bootstrap frida-server/app and preserve
  stdout error diagnostics (8fe92ee); detect and thaw cached-apps-frozen
  targets, retry mid-batch re-freezes, and classify frida stop-timeouts as
  unavailable (b9e0220).
- Pin pytest in CI, add the `--canary-all` golden gate, and harden
  tool-output parsing (d3cc7c5).
- File ZAP alerts by real severity and control, mark MobSF strengths
  positive, and keep score, summary counts, and SARIF in agreement
  (54c5304).
- Attribute cross-engine copies in one deterministic deferred post-pass,
  making correlation idempotent and order-invariant (df6edb7).
- Declare per-target batch failures — drivers raise `StageFailure` naming
  their targets, and an unnamed non-zero exit marks every target failed
  (84a9a0d).
- Make the regression gate suppression-dominant and bucket-complete —
  newly-suppressed counts as improved, SDK findings gate, refuted/positive
  stay unchanged-count only (915e527).
- Count one primary-defect population across §1, SUMMARY, and `--fail-on`;
  positive controls render in §3/positives only (6946b55).
- Carry SDK and refuted findings into SARIF with filterable properties —
  refuted and potential rows render as review, never as open fails
  (902f049).
- Roll coverage up honestly for smali fallback and catalogue gaps —
  `not_automated` never gates, forced-partial and target-SDK-skipped rules
  never count as automated, and unautomatable MASTG tests stop failing the
  test gate (df9a2c2).
- Make stage-coverage counts and SCA `db_state` handling honest — Raw items
  column, partial/error markers and coverage notes for degenerate CVE
  scans, trend primary follows §1 (2ed11c1).
- Fix multi-dex smali graph facts, PI-rule immutability parity, chain-fold
  sample guard, and occurrence-prose recompute — static analyzer version
  bump for the changed output shape (edc808b).
- Rules: unquoted-key secret assignments, case/camel log keywords, and
  resource key=value forms; `STORE-PLAINTEXT` java/smali parity with
  count/flag/metric-suffix exemptions; `SECRET-ASSIGN` skips only true
  concatenation fragments; escaped-quote values classify and mask correctly
  (0228bcc).
- Rules: the ECB rule defers RSA to its dedicated rule on both engines;
  Kotlin expression-body and typed PRNG/factory receivers close silent
  gaps; fully-qualified `ObjectInputStream`/`Intent` constructors and
  case-insensitive emulator literals fire (daccbbc).
- Dynamic: occurrence collapse keys on the payload subject (crypto's
  key-algorithm field excluded); sensitive log lines under noisy tags are
  reported as potential leads instead of silently dropped; skip/filter/
  unrepresented counters replace the silent tag filter with an honest
  bounded surface (d01b0a1).
- Runtime observations must agree with a finding's entity before refuting
  or promoting it — anchorless observations flag `needs_review` instead of
  applying rule-wide; ZAP alert rule ids derive from the full alert name
  (bounded slug plus a stable digest) (dae0bed).
- Baseline: migration dedupe keys on the entity scope so entity-scoped
  siblings survive and re-migration stays idempotent; the typo check knows
  every plugin-local rule-id family and keeps suggestions inside a typo's
  own family (6761285).
- Insert the HTML Contents nav at the first h1's index so it precedes the
  report title (5cce0f6).
- Route description/impact/remediation/verify through the prose cleaner so
  an embedded newline in app- or plugin-derived text cannot mint a bespoke
  list item or heading (f9205b8).
- Make Appendix B state the count of leads folded into §1 under
  `--include-potential` instead of a hardcoded `Count: 0` (4c55c15).
- Newline- and backtick-harden every derived finding field against markdown
  injection; state folded-lead counts consistently across markdown, JSON
  and SARIF; distinguish the severity gate from `--fail-on-regression`;
  warn on unparsable SUMMARY rows instead of dropping them (ff26a19).
- WebView per-class attribution scans type spans on string-blanked text
  with full Outer keys and a file-level bucket, models every SSL-proceed
  and URL-override site per class, falls back to file-wide taint variables
  for cross-class flows, and keeps heuristics from contaminating sibling
  classes (6c8f458).

### Performance

- Index Java/Kotlin context in a single pass and add static progress logs
  (1d27b12).

### Refactoring

- Split `lib/common` into a package facade; restore redaction and child-env
  safety (e4c9329).
- Split `lib/dynamic` into a package facade; route constants through the
  facade and guard the import-time cycle (f9ded94).
- Dissolve the Android↔iOS dynamic and static↔inventory import cycles
  behind a platform-provider contract (3e90e57).
- Give the ten hand-wired stage wrappers one contract and a declarative
  registry in `lib/pipeline.py` (f25bc3b).

### Tests

- Complete the rule-corpus burn-down, harden static code guards and
  precision coverage, and make mock-binary tests noexec-safe (c5ea5b4).
- Split the 17K-line `tests/test_audit.py` into 17 area files (byte-exact
  class moves, shared `tests/_suite_meta.py`) and gate the facade private
  re-export tax, trimming 31 dead seams (9e53f7d).

### Documentation

- Align redaction and dynamic-PID documentation with the code and verify
  `REDACT_RULES` masking (bcff1b5).
- Correct the smali-fallback intro to cover jadx's partial-class fallback,
  document the nine per-surface confidence divergences with their
  partial-merge precedence, and pin every per-surface catalogue heading
  against its rule module (866de60).

### CI

- Add the live static-to-golden canary check and run smoke tests in
  parallel (0dde983).
- Expand the synthetic precision corpus to 100% rule coverage and enforce
  the strict CI gate (1675a6d).
- Give the tree two real gates — `[tool.ruff.lint]` + `[tool.mypy]` with a
  blocking CI lint job, gitignored tool caches, and the fixes that made
  them pass (two undefined-Any bugs, 45 core type errors, 186 ruff
  findings) (939b02d).

## 2026-11 (2026-11-11 → 2026-11-30)

### Features

- Initial `init` import of the SecAudit toolkit (90b74b0).
- Expand the MASVS code-rule set with universal snippet redaction and
  clause-gated SQLi detection (c6ab8e0).
- Add native `.so` and smali scanning surfaces, baseline suppression, the
  `clean` stage, and per-app ZAP export, plus review fixes (d5d840c).
- Derive the stage-coverage table (§1.1) from the per-stage result files
  (12532ae).
- Add framework fingerprinting — the informational `MANIFEST-FRAMEWORK`
  finding plus report header/Limitations note for opaque runtimes
  (dcc05ef).
- Add rules `NET-TLS-VERSION`, FileProvider `<paths>` grants, and native
  GitHub/Slack/Google token shapes; fix the long-standing
  `MANIFEST-PINNING` KeyError and extend the redact patterns (f96e8e3).
- Add the `10_privacy` Frida hook — clipboard reads, biometric gates, auth
  tokens, package queries — with secret-free events and dedupe aliases
  (3d199b5).
- Add the device-privacy rule surface (device IDs, SMS, location, weak bare
  ciphers, keystore auth binding, overlays, accessibility services) with a
  collapsing dynamic collector and smali/jadx parity (5f313f6).
- Automate the MobSF container lifecycle and API-key management (fd44edf).
- Add the clean baseline fixture (`sec-fixture-clean.apk`), dynamic
  build-tools resolution, and the precision reporting harness (0e72260).
- Add confidence-aware risk scoring, the Appendix-B triage annex, and
  `--fail-on` build gating (1cb8d49).
- Partition component intent filters and exempt launcher entry points from
  unguarded-export warnings (fa08bea).
- Extract a shared non-network HTTP denylist and establish java/smali
  cleartext rule parity (ee61d56).
- Refine crypto and storage detection precision and classify non-security
  contexts (687fed7).
- Implement permission-gated reachability annotation, badging extraction,
  and triage-annex routing (f2dc335).
- Implement first-party vs third-party source partitioning with
  segment-boundary prefix matching (39d70a0).
- Add the secret entropy engine, allowlist, and resource-surface scanning
  (89e21e4).
- Implement dynamic evidence arbitration and observation tracking
  (e9fb1db).
- Add SCA OSV enrichment and unconditional SBOM generation (e1bedce).
- Implement stage-level not-run tracking, unified workdir resolution
  (`common.workdir_for()`), and device-layer robustness (a26d0eb).
- Harden the supply chain, enforce ZAP alert attribution, and assert mirror
  list invariants (84aa297).
- Implement end-to-end config threading, CI test-coverage instrumentation,
  and rule-corpus enforcement (8fd149f).
- Expand Android security detection coverage with rules and fixtures
  (155c288).
- Add multi-format reporting (markdown/json/sarif/html), coverage gating,
  parallel execution, and audit hardening (bb2ba72).
- Harden container lifecycle, escaped-secret redaction, target isolation,
  and dynamic orchestration (59ecfb2).
- Declare the passive ZAP observed-host scope in the report methodology
  (af0192c).
- Validate CLI arguments and config readability early (5e81ebe).
- Unify log formatting with an optional module prefix and `SECAUDIT_LOG_TS`
  timestamps (9a5bbbd).
- Add subprocess progress heartbeats, CLI-flag redaction, and safe timeout
  handling (4a3a4d8).
- Log a finding-deduplication summary with merge reasons (db612ea).
- Add per-rule occurrence counts and reconcile merged occurrence totals
  (e76d596).
- Enforce a configurable evidence-location cap in report rendering
  (9bf3fc7).
- Add the canonical finding schema (finding-v1), engine adapters, and
  validation (ba6d2d0).
- Add the control-level MASVS coverage engine, the §1.2 matrix, and
  `--coverage-gate` (5b80a54).
- Add instance-scoped baseline v2 suppressions with expiry,
  pre-canonicalisation ordering, and a migration helper (d315b3e).
- Emit static coverage markers, distinct dynamic SARIF fingerprints,
  taxonomies, and the package driver version (5e97ac6).
- Enforce write-time artefact redaction and add property-based value-shape
  fuzz tests (4df591f).
- Add pure-Python ELF hardening and JNI-export analysis for bundled `.so`
  libraries (9d428c7).
- Add privileged-service, media-projection, usage-stats, and
  weak-cipher-suite detection across Java, smali, and native rules
  (54777c0).
- Add crypto, storage, clipboard, and notification rules and repair
  regex/builder/smali detection gaps (aced2b8).
- Add five runtime Frida hooks (sqlite, provider-file, UI capture, native
  load, analytics) and the subprocess APKiD packer/tracker plugin
  (439d608).
- Link static and dynamic findings via runtime join keys with provenance
  and review flags (237b55e).
- Complete 132-rule fixture expectations, baseline report verification, and
  advisory CI precision thresholds (3772673).
- Harden the subprocess plugin host — guarded launch, failure-path artefact
  cleanup, corrupt-artefact errors, minimal-env/cwd isolation, work-root
  scoping (169d1fc).
- Wire APKiD through the isolated plugin host, harden native coverage, and
  add split-module tests (42cac42).
- Add the optional Semgrep local-rules plugin and generic `plugins` CLI
  dispatch (5b0374e).
- Add the optional subprocess-isolated Androguard APK/DEX inspection plugin
  (ef74ebd).
- Add the optional subprocess-isolated Rizin native-binary analysis plugin
  (9a8c0af).
- Add the optional data-only Exodus tracker-signature plugin (98e66eb).
- Add the optional offline Syft SBOM/component-discovery plugin (e233af0).
- Add the optional r2frida native-runtime instrumentation plugin (30ea546).
- Add the optional passive mitmproxy traffic-analyzer plugin (5601587).
- Add the optional offline/analyst-mode Objection inspection plugin
  (703c3d0).
- Add SARIF enrichment, the cross-run `--compare` diff, `--explain-score`,
  and `--bundle` export (42c73af).
- Add the component/permission graph, the WebView trust-boundary model, and
  reachability verdicts in reports (d2efa28).
- Add the double-gated experimental FlowDroid taint plugin with anchored
  source/sink matching, hardened output parsing, and recorded benchmark
  rejection (c74affc).
- Add the triple-gated analyst-mode capa and Ghidra deep-native plugins
  with contained tool resolution and recorded benchmark rejection
  (730b28c).
- Add the double-gated optional AI triage with redaction-before-prompt,
  Appendix-B-only hypotheses, remote HTTPS enforcement, and deterministic
  fallback (6f65fb7).
- Add the opt-in finding-history trend, the `--fail-on-regression` diff
  gate, and the CI differential-regression job (439dcba).

### Fixes

- `10_privacy` hooks: retry until framework classes load, preserve `this`
  in `__safe` callbacks, and unwrap `Java.Field` proxies (007a216).
- Redact whole sink arguments and keep MobSF/findings artefacts inside the
  redaction boundary (6d2eb76).
- Repair four false-positive sources in manifest and code rules (9e185d5).
- Guard argv-only execution and make dynamic runs crash-safe (d797b12).
- Qualify score-only "critical" ratings (2cf55b2).
- Canonicalize inventory signer digests and harden the suite-count test
  helpers (c099e91).
- Align MASVS v2.1.0 taxonomy mappings and vendor the OWASP catalogues
  (a1a38a8).
- Redact before finding-ID hashing, forward cfg, isolate tests, and sync
  docs (aa67839).
- Make native coverage honest — real `native.enabled`, read-before-ELF
  ordering, unknown library count on decode failure, consistent in-tree
  error paths (5f603af).
- Resolve vendored tools without a loaded config and document the
  cipher-suite rule surface (905896c).
- SBOM: unify app-hash derivation, version-aware dedupe, lazy SCA import,
  and config-independent switches (0bf5e36).
- Clean process-owned temporary and fallback directories safely (ce90316).

### Performance

- Harden workdir concurrency, per-APK stage reporting, and cache integrity
  (bf71429).

### Refactoring

- Harden dynamic instrumentation, improve secret redaction, and expand
  tests (fefb8e4).
- Remove unused utilities, dedupe SCA dependencies, enable unittest
  discovery, and mock a clean TTY in tests (1c2e76e).
- Split `report.py` into common/baseline/arbitrate/load/score/render
  modules behind the facade and harden finding handling (7db9877).
- Split `static.py` into decode/manifest/scan_code/scan_smali/scan_native/
  scan_resources/analyse modules behind the facade (bd187f4).

### Tests

- Drop a shadowed duplicate privacy-hook test method (13ddc64).
- Derive the documented suite counts from the real test run (d58b70e).
- Make signer-cert tests assert without requiring the fixture (58c7cdc).
- Add redaction edge-case and backtracking-resilience unit tests
  (51e6252).
- Add golden-file report tests and a regeneration script for all fixture
  APKs (d86af02).
- Enforce the strict rule-corpus burn-down ratchet and expand code-rule
  samples (bfe4117).
- Extend the positive/negative rule corpora to native, smali, and manifest
  rules (8d76538).
- Add the labelled fixture precision/recall harness and baseline
  expectations (cebc7f6).
- Harden pipeline-orchestration tests, evidence-location sampling, and
  reporting merge logic (3569623).

### Documentation

- Add AGENTS.md for the SecAudit toolkit (e4e0c2b).
- Make `audit/README.md` a comprehensive reference — rule catalogue,
  config/stage tables, DYN rules, troubleshooting (c60fb8b).
- Add a usage-examples epilog to the CLI help output (1e44451).
- Correct `--strict`/exit-4 semantics, plugin config keys, and benchmark
  and fixture coverage in README/AGENTS (99a4244).

### CI

- Enforce the strict corpus, golden-report, and advisory precision-harness
  gates in CI (d293d7c).
