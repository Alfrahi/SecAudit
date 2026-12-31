# Changelog

All notable changes to SecAudit are documented in this file, generated from
`git log` and grouped by month, then by conventional commit prefix (`feat`,
`fix`, `perf`, `refactor`, `test`, `docs`, `ci`, `chore`). Subjects that did
not follow the convention ("Add …", "Fix …", "Split …", `static:`,
`pipeline:`, `tests:`, `harden:`, `sca,sbom:`, …) are folded into the closest
group; every bullet keeps its short commit hash, so `git show <hash>` gives
the complete change.

## Unreleased

Post-v2026.12.1 work on `main` (77 commits after the version-unification
commit `ac9be22`), grouped by prefix.

### Features

- Manual verification workflow: `verify` CLI records operator decisions in
  a `verification-v1` sidecar merged at report load (21f4d63).
- `suppress` CLI subcommand with add/remove/list/validate baseline CRUD
  helpers (9423983).
- Opt-in compliance-framework overlays (PCI DSS, GDPR, SOC 2) with iOS rule
  mappings (bcf2b6b, 59572d7), heuristic CVSS v3.1 scoring (7fcfb33), the
  OWASP Mobile Top 10 (2024) overlay, and their wiring into the Markdown,
  HTML, JSON and SARIF renderers (84738e5).
- Context-aware rule suppression for test sources, placeholder literals and
  allowlisted public keys (6a4bb67); opt-in intra-procedural taint analysis
  with same-class summaries (a9a6324, c1e319c).
- Cross-run incremental static analysis skipping (b93bdb3); configurable APK
  size cap (35b79ff); non-destructive `setup` command for dynamic analysis
  (3d2773a); SVG summary charts and badges (02730b4); Markdown navigation
  and inline compare summary (59bcfe4); AI citation-validation hardening
  (af76873).

### Fixes

- Report/exporter and CLI hardening; refuted findings dropped from scored
  populations (ccf3603); cross-format report parity — SARIF completeness,
  arbitration metadata, refuted populations, coverage gating, facade
  exports (827195e, ba13dd1, 3bb0d75).
- iOS binary-plist and export-trie bounds (f91d47e); bounded Frida lifecycle
  watchdog (7942667).
- Coverage/SBOM identity verification and malformed-marker refusal
  (4878c2b); dynamic-coverage metrics extracted to a leaf module (9ed3493);
  malformed-arbitration guard (582c690).
- Work-directory artifact safety: symlinked artifact paths refused and
  analyzer output bounded (2ef3ef1); `open_nofollow_regular` primitives
  (5f1a821); plugin child environments stripped of credential variables
  (b853d0f); linear-time analyzer parsing (11ad409); bootstrap download
  redirect/tar hardening (08ed9d0).
- Frida hook hardening (68ede3a) and frida-setup ABI/redirect/IO bounds
  (47737f0); strict `config_bool` fail-closed toggles (a8b756b).
- Detection accuracy: bounded rule regexes and tightened crypto/cleartext,
  WebView/IPC/logging/native boundaries (e75f5af, 991874b, e112e36),
  secret-rule backtracking removed (a89999d), smali `min_target_sdk`
  enforcement and fallback parity (53af80f); cache digests completed
  (76a6718, f7cc687); redaction grammar hardening (accaa29, 1c56d84);
  ZAP stage status, truncation disclosure and export completeness
  (0a5625b, 376986c); pipeline artefact/proxy/pipe hygiene (173f636).

### CI, tests, docs, refactor

- Differential CI job proving comparison-tool integrity and render
  reproducibility (92c5938); loopback stub-server MobSF/ZAP client tests
  (664282f); occurrence-corpus expansion with count guards (a559105);
  strict typing extended to renderers and the load path (c05f309).
- Governance documentation (0726089); rule-authoring guide rewritten for
  the domain-module layout (961edf0); README contract alignment for
  compare exit codes and diff coverage (e1090c8).

---

## [v2026.12.1] — 2026-12-27

The second release version bump (the `v2026.12.1` tag itself is pending —
only `v2026.12.0` is tagged). The toolkit version is now unified under a
single source of truth: `TOOLKIT_VERSION` in `audit/lib/common/misc.py`
is the constant every reported version derives from (`--version`, report
headers and envelopes, SBOM tool stamps, the static analyzer version
string), and the `pyproject.toml` `[project].version` is kept equal to
it by a parity test in the suite-meta area, which also pins the
`audit.lib` `__version__` literal and this changelog heading. The
previous generic `0.1.0` package version is retired; reports now carry
the CalVer release version (`2026.12.1`, the patch increment after
`v2026.12.0`). A release now bumps the constant and the pyproject
version together, adds the changelog entry, and tags `v<version>` —
see the README "Releases" section.

### Release contents (since v2026.12.0)

- Supply-chain automation: monthly Dependabot streams (`pip` +
  `github-actions`), `CODEOWNERS` (`* @Alfrahi`), `SECURITY.md` (GitHub
  private vulnerability reporting, toolkit-only scope), and a weekly
  fail-closed `pip-audit` workflow over the venv pins plus its own
  digest-pinned scanner (`requirements-pip-audit.txt`), all pinned by
  `TestSupplyChainMeta` (7f10d53).
- Fetched toolchain: `tools/` is no longer tracked in git —
  `scripts/fetch_tools.py` installs the release archive pinned in
  `audit/toolchain.json` (version, URL, SHA-256; verified before extraction,
  fail-closed), CI's `test`/`coverage`/`smoke` jobs fetch it automatically,
  and `TestToolchainFetch` pins the manifest shape, the script's guarantees
  and the wiring (7cbe571).
- Git history rewritten to remove `tools/` from every commit (pack
  354.03 MiB → 11.03 MiB); the short-hash references in this changelog
  were remapped to the rewritten history (9c206ef).

### Verification at tag time (core gates, all green)

| Gate | Command | Result |
|---|---|---|
| Fast suite | `.venv/bin/python -m pytest -q` | see README "Verification" for the current count |
| Lint | `ruff check .` | All checks passed |
| Types | `.venv/bin/python -m mypy` | no issues found |
| Golden reports | `.venv/bin/python scripts/regen_golden_reports.py --check` | OK — all 16 golden reports match |

---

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
  pull-only MobSF image) (c13ef72).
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

### Verification at tag time (core gates, all green)

| Gate | Command | Result |
|---|---|---|
| Fast suite | `.venv/bin/python -m pytest -q` | 1798 passed, 6 skipped, 802 subtests passed |
| Lint | `ruff check .` | All checks passed |
| Types | `.venv/bin/python -m mypy` | no issues found in 7 source files |
| Config drift | `.venv/bin/python scripts/check_config_defaults.py` | OK — 220 keys compared, 3 documented divergences exempt |
| Rule corpus | `.venv/bin/python scripts/check_rule_corpus.py` | OK — code 109/109, native 18/18, smali 53/53, manifest 35/35 |
| Golden reports | `.venv/bin/python scripts/regen_golden_reports.py --check` | OK — all 16 golden reports match |

---

---

## 2026-12 (2026-12-01 → 2026-12-14)

### Features

- Add cross-platform extractors (bounded offline bundle scans), Frida
  child-gating/unpinning, `--compact-json`, and iOS pipeline parity (1a118fb).
- Add Cordova/Capacitor config-and-asset scans, Xamarin XABA/XALZ assembly
  parsing, and chunked cross-platform streaming (8fcb683).
- Update DataStore/WebView/Android 13–15 IPC rules, graph analysis, and
  Semgrep canonical dedupe (1c8845d).
- Cover native/R8 TLS unpinning, libc root hiding, crypto/DataStore, and
  obfuscated IPC in the dynamic hooks (79a6b9c).
- Add `--no-clear` session reuse, the bounded `--exercise` UI/component
  driver, and default child gating (9f76b6d).
- Add `.ipa` auto-discovery, SBOM/MobSF/cross-platform parity, Gadget
  attach, arbitration, and MASTG v2 iOS coverage (f0a8718).
- Expand iOS `.appex`/`.framework`/PrivacyInfo ingestion, dyld/ObjC/
  `__cstring` Mach-O analysis, and URLSession/Network.framework/BoringSSL
  Frida hooks (84c583f).
- Expand SCA/SBOM R8/DEX/native discovery, canonical dedupe, and offline
  OSV database support (038bd56).
- Give `audit/config.json` and the in-code defaults one enforced surface in
  `default_config()` + `scripts/check_config_defaults.py` (c6ca925).
- Slim `Dockerfile.analyzers` to system CLIs and wire the container fallback
  into sec-audit (48999ce); harden container sidecar execution and align
  `setup_analyzers.sh` (24f6f1f).
- Auto-detect sibling split APKs and filter multi-ABI splits on adb install
  (5dea158).
- Tighten report honesty, taint correlation, smali coverage, and precision
  calibration (7995275).
- Reap process groups with bounded output capture; harden URL/MASVS/coverage
  gates (1d935fb).
- Add stage deadlines, validate SARIF at write time, and bound dynamic event
  collection (1150f02).

### Fixes

- Derive `finding_id` from APK content rather than the work directory,
  across all engines (bcd9b23).
- Make global CLI options position-independent with suppressed subparser
  defaults (e339a78); reject `--apk` on mobsf lifecycle sub-commands and
  share the zap cfg path with the `start` alias (3357e9b).
- Contain per-event failures, treat partial persistence as a stage error,
  downgrade non-permissive unpin observations, and target the ZAP proxy
  port (d1abc63).
- Decide cross-engine copy attribution on the complete finding set, keeping
  unattributable reports flagged for review and out of the score regardless
  of engine order (2c9f1c8).
- Fix continuous trend ordering, stage-failure coverage reporting, stage
  exit codes, SARIF URI splitting, and static config forwarding (232e524).
- Fix hook telemetry accuracy and overload coverage in the dynamic Frida
  bundle (dad62b8); fix Frida hook unpinning, `Runtime.exec[]`
  classification, native-load dedupe, VirtualDisplay flags, and
  PendingIntent mutability (fd6236f).
- Scope PendingIntent/manifest guards, isolate finding suppressions and dual
  arbitration, and standardize runner exit outcomes (6add311).
- Align the default ZAP proxy port on 8090 and harden listener, validation,
  and device-proxy handling (c4b90d6).
- Normalize iOS keychain pdmn fourcc values and inspect SecAccessControl
  biometric flags (daa2164).
- Harden static/frida rule scoping, Kotlin analysis, and layout-XML line
  tracking (3cf6a9b).
- Fix AAPT2 proto manifest fields, AAB SHA/workdir handling, analyzer venv
  parity, and gadget/mitmproxy edge cases (9c3545b).
- Resolve ZAP passive scope, Frida child-gating deadlock, inventory
  ownership, and gadget build/signing issues (c41eb6c).
- Harden plugin crash detection, report rendering, and CLI validation
  (9340310).
- Make `Dockerfile.analyzers` multi-stage, fix rizin/apkid/semgrep builds,
  and add `.dockerignore` (eb7a36e).
- Isolate androguard/mitmproxy venvs, fix Cipher.init/SQLite hooks and adb
  stderr logging, and reduce TrustManager/ZAP/Semgrep/APKiD noise
  (5a91df5).
- Fix objection live mode: auto-bootstrap frida-server/app and preserve
  stdout error diagnostics (09346ed); detect and thaw cached-apps-frozen
  targets, retry mid-batch re-freezes, and classify frida stop-timeouts as
  unavailable (c86c5af).
- Pin pytest in CI, add the `--canary-all` golden gate, and harden
  tool-output parsing (de9ba5b).
- File ZAP alerts by real severity and control, mark MobSF strengths
  positive, and keep score, summary counts, and SARIF in agreement
  (17a3e06).
- Attribute cross-engine copies in one deterministic deferred post-pass,
  making correlation idempotent and order-invariant (b83a128).
- Declare per-target batch failures — drivers raise `StageFailure` naming
  their targets, and an unnamed non-zero exit marks every target failed
  (8bcb908).
- Make the regression gate suppression-dominant and bucket-complete —
  newly-suppressed counts as improved, SDK findings gate, refuted/positive
  stay unchanged-count only (20405e0).
- Count one primary-defect population across §1, SUMMARY, and `--fail-on`;
  positive controls render in §3/positives only (2310a13).
- Carry SDK and refuted findings into SARIF with filterable properties —
  refuted and potential rows render as review, never as open fails
  (25b0ead).
- Roll coverage up honestly for smali fallback and catalogue gaps —
  `not_automated` never gates, forced-partial and target-SDK-skipped rules
  never count as automated, and unautomatable MASTG tests stop failing the
  test gate (82aced9).
- Make stage-coverage counts and SCA `db_state` handling honest — Raw items
  column, partial/error markers and coverage notes for degenerate CVE
  scans, trend primary follows §1 (4477ba0).
- Fix multi-dex smali graph facts, PI-rule immutability parity, chain-fold
  sample guard, and occurrence-prose recompute — static analyzer version
  bump for the changed output shape (e4a48c4).
- Rules: unquoted-key secret assignments, case/camel log keywords, and
  resource key=value forms; `STORE-PLAINTEXT` java/smali parity with
  count/flag/metric-suffix exemptions; `SECRET-ASSIGN` skips only true
  concatenation fragments; escaped-quote values classify and mask correctly
  (6f876f2).
- Rules: the ECB rule defers RSA to its dedicated rule on both engines;
  Kotlin expression-body and typed PRNG/factory receivers close silent
  gaps; fully-qualified `ObjectInputStream`/`Intent` constructors and
  case-insensitive emulator literals fire (b897f42).
- Dynamic: occurrence collapse keys on the payload subject (crypto's
  key-algorithm field excluded); sensitive log lines under noisy tags are
  reported as potential leads instead of silently dropped; skip/filter/
  unrepresented counters replace the silent tag filter with an honest
  bounded surface (c8a0500).
- Runtime observations must agree with a finding's entity before refuting
  or promoting it — anchorless observations flag `needs_review` instead of
  applying rule-wide; ZAP alert rule ids derive from the full alert name
  (bounded slug plus a stable digest) (502d4cf).
- Baseline: migration dedupe keys on the entity scope so entity-scoped
  siblings survive and re-migration stays idempotent; the typo check knows
  every plugin-local rule-id family and keeps suggestions inside a typo's
  own family (0c9d585).
- Insert the HTML Contents nav at the first h1's index so it precedes the
  report title (8efec77).
- Route description/impact/remediation/verify through the prose cleaner so
  an embedded newline in app- or plugin-derived text cannot mint a bespoke
  list item or heading (859dceb).
- Make Appendix B state the count of leads folded into §1 under
  `--include-potential` instead of a hardcoded `Count: 0` (7e96e05).
- Newline- and backtick-harden every derived finding field against markdown
  injection; state folded-lead counts consistently across markdown, JSON
  and SARIF; distinguish the severity gate from `--fail-on-regression`;
  warn on unparsable SUMMARY rows instead of dropping them (8362911).
- WebView per-class attribution scans type spans on string-blanked text
  with full Outer keys and a file-level bucket, models every SSL-proceed
  and URL-override site per class, falls back to file-wide taint variables
  for cross-class flows, and keeps heuristics from contaminating sibling
  classes (526cc17).

### Performance

- Index Java/Kotlin context in a single pass and add static progress logs
  (a49e1b2).

### Refactoring

- Split `lib/common` into a package facade; restore redaction and child-env
  safety (849ed9b).
- Split `lib/dynamic` into a package facade; route constants through the
  facade and guard the import-time cycle (0fd7c2d).
- Dissolve the Android↔iOS dynamic and static↔inventory import cycles
  behind a platform-provider contract (62248bc).
- Give the ten hand-wired stage wrappers one contract and a declarative
  registry in `lib/pipeline.py` (8d88bc0).

### Tests

- Complete the rule-corpus burn-down, harden static code guards and
  precision coverage, and make mock-binary tests noexec-safe (7802518).
- Split the 17K-line `tests/test_audit.py` into 17 area files (byte-exact
  class moves, shared `tests/_suite_meta.py`) and gate the facade private
  re-export tax, trimming 31 dead seams (39c9b3b).

### Documentation

- Align redaction and dynamic-PID documentation with the code and verify
  `REDACT_RULES` masking (a885444).
- Correct the smali-fallback intro to cover jadx's partial-class fallback,
  document the nine per-surface confidence divergences with their
  partial-merge precedence, and pin every per-surface catalogue heading
  against its rule module (2c1aad6).

### CI

- Add the live static-to-golden canary check and run smoke tests in
  parallel (13f7ef4).
- Expand the synthetic precision corpus to 100% rule coverage and enforce
  the strict CI gate (cea3cd1).
- Give the tree two real gates — `[tool.ruff.lint]` + `[tool.mypy]` with a
  blocking CI lint job, gitignored tool caches, and the fixes that made
  them pass (two undefined-Any bugs, 45 core type errors, 186 ruff
  findings) (e15581d).

## 2026-11 (2026-11-11 → 2026-11-30)

### Features

- Initial `init` import of the SecAudit toolkit (636fcd6).
- Expand the MASVS code-rule set with universal snippet redaction and
  clause-gated SQLi detection (57f7b09).
- Add native `.so` and smali scanning surfaces, baseline suppression, the
  `clean` stage, and per-app ZAP export, plus review fixes (f937b55).
- Derive the stage-coverage table (§1.1) from the per-stage result files
  (cea6dbc).
- Add framework fingerprinting — the informational `MANIFEST-FRAMEWORK`
  finding plus report header/Limitations note for opaque runtimes
  (df06872).
- Add rules `NET-TLS-VERSION`, FileProvider `<paths>` grants, and native
  GitHub/Slack/Google token shapes; fix the long-standing
  `MANIFEST-PINNING` KeyError and extend the redact patterns (5aa2722).
- Add the `10_privacy` Frida hook — clipboard reads, biometric gates, auth
  tokens, package queries — with secret-free events and dedupe aliases
  (c831ca0).
- Add the device-privacy rule surface (device IDs, SMS, location, weak bare
  ciphers, keystore auth binding, overlays, accessibility services) with a
  collapsing dynamic collector and smali/jadx parity (a865954).
- Automate the MobSF container lifecycle and API-key management (ec54eeb).
- Add the clean baseline fixture (`sec-fixture-clean.apk`), dynamic
  build-tools resolution, and the precision reporting harness (f834838).
- Add confidence-aware risk scoring, the Appendix-B triage annex, and
  `--fail-on` build gating (f26f3e1).
- Partition component intent filters and exempt launcher entry points from
  unguarded-export warnings (e122a5c).
- Extract a shared non-network HTTP denylist and establish java/smali
  cleartext rule parity (41da9be).
- Refine crypto and storage detection precision and classify non-security
  contexts (21143cc).
- Implement permission-gated reachability annotation, badging extraction,
  and triage-annex routing (57de14c).
- Implement first-party vs third-party source partitioning with
  segment-boundary prefix matching (40a1dfb).
- Add the secret entropy engine, allowlist, and resource-surface scanning
  (18d9493).
- Implement dynamic evidence arbitration and observation tracking
  (1526b59).
- Add SCA OSV enrichment and unconditional SBOM generation (d3ef245).
- Implement stage-level not-run tracking, unified workdir resolution
  (`common.workdir_for()`), and device-layer robustness (ef7b10a).
- Harden the supply chain, enforce ZAP alert attribution, and assert mirror
  list invariants (6f71ec1).
- Implement end-to-end config threading, CI test-coverage instrumentation,
  and rule-corpus enforcement (178e6d1).
- Expand Android security detection coverage with rules and fixtures
  (2ac8744).
- Add multi-format reporting (markdown/json/sarif/html), coverage gating,
  parallel execution, and audit hardening (1d86544).
- Harden container lifecycle, escaped-secret redaction, target isolation,
  and dynamic orchestration (cad0b19).
- Declare the passive ZAP observed-host scope in the report methodology
  (e8b9da0).
- Validate CLI arguments and config readability early (597465e).
- Unify log formatting with an optional module prefix and `SECAUDIT_LOG_TS`
  timestamps (7898698).
- Add subprocess progress heartbeats, CLI-flag redaction, and safe timeout
  handling (436b544).
- Log a finding-deduplication summary with merge reasons (7b8bde8).
- Add per-rule occurrence counts and reconcile merged occurrence totals
  (04c1bc7).
- Enforce a configurable evidence-location cap in report rendering
  (ddfc43e).
- Add the canonical finding schema (finding-v1), engine adapters, and
  validation (9560243).
- Add the control-level MASVS coverage engine, the §1.2 matrix, and
  `--coverage-gate` (d7e97ee).
- Add instance-scoped baseline v2 suppressions with expiry,
  pre-canonicalisation ordering, and a migration helper (b47b496).
- Emit static coverage markers, distinct dynamic SARIF fingerprints,
  taxonomies, and the package driver version (73eda88).
- Enforce write-time artefact redaction and add property-based value-shape
  fuzz tests (2ffcd40).
- Add pure-Python ELF hardening and JNI-export analysis for bundled `.so`
  libraries (ec0aa51).
- Add privileged-service, media-projection, usage-stats, and
  weak-cipher-suite detection across Java, smali, and native rules
  (2c6c405).
- Add crypto, storage, clipboard, and notification rules and repair
  regex/builder/smali detection gaps (33e53f4).
- Add five runtime Frida hooks (sqlite, provider-file, UI capture, native
  load, analytics) and the subprocess APKiD packer/tracker plugin
  (71eac50).
- Link static and dynamic findings via runtime join keys with provenance
  and review flags (aa6b14e).
- Complete 132-rule fixture expectations, baseline report verification, and
  advisory CI precision thresholds (9e11c15).
- Harden the subprocess plugin host — guarded launch, failure-path artefact
  cleanup, corrupt-artefact errors, minimal-env/cwd isolation, work-root
  scoping (db59ac0).
- Wire APKiD through the isolated plugin host, harden native coverage, and
  add split-module tests (1888629).
- Add the optional Semgrep local-rules plugin and generic `plugins` CLI
  dispatch (0bbfe91).
- Add the optional subprocess-isolated Androguard APK/DEX inspection plugin
  (aa4f527).
- Add the optional subprocess-isolated Rizin native-binary analysis plugin
  (6a2665c).
- Add the optional data-only Exodus tracker-signature plugin (bc009ff).
- Add the optional offline Syft SBOM/component-discovery plugin (b85d64d).
- Add the optional r2frida native-runtime instrumentation plugin (7799f21).
- Add the optional passive mitmproxy traffic-analyzer plugin (f9b9b72).
- Add the optional offline/analyst-mode Objection inspection plugin
  (8030408).
- Add SARIF enrichment, the cross-run `--compare` diff, `--explain-score`,
  and `--bundle` export (b64e275).
- Add the component/permission graph, the WebView trust-boundary model, and
  reachability verdicts in reports (d522d65).
- Add the double-gated experimental FlowDroid taint plugin with anchored
  source/sink matching, hardened output parsing, and recorded benchmark
  rejection (603dc4c).
- Add the triple-gated analyst-mode capa and Ghidra deep-native plugins
  with contained tool resolution and recorded benchmark rejection
  (2db5a55).
- Add the double-gated optional AI triage with redaction-before-prompt,
  Appendix-B-only hypotheses, remote HTTPS enforcement, and deterministic
  fallback (fadd371).
- Add the opt-in finding-history trend, the `--fail-on-regression` diff
  gate, and the CI differential-regression job (b40c5d2).

### Fixes

- `10_privacy` hooks: retry until framework classes load, preserve `this`
  in `__safe` callbacks, and unwrap `Java.Field` proxies (e7f336e).
- Redact whole sink arguments and keep MobSF/findings artefacts inside the
  redaction boundary (d0457e6).
- Repair four false-positive sources in manifest and code rules (85ed96d).
- Guard argv-only execution and make dynamic runs crash-safe (8f0d8b5).
- Qualify score-only "critical" ratings (b53e751).
- Canonicalize inventory signer digests and harden the suite-count test
  helpers (6362dbf).
- Align MASVS v2.1.0 taxonomy mappings and vendor the OWASP catalogues
  (81e31e0).
- Redact before finding-ID hashing, forward cfg, isolate tests, and sync
  docs (c6d4f57).
- Make native coverage honest — real `native.enabled`, read-before-ELF
  ordering, unknown library count on decode failure, consistent in-tree
  error paths (b828247).
- Resolve vendored tools without a loaded config and document the
  cipher-suite rule surface (a23ce3f).
- SBOM: unify app-hash derivation, version-aware dedupe, lazy SCA import,
  and config-independent switches (9abf5db).
- Clean process-owned temporary and fallback directories safely (7ed239d).

### Performance

- Harden workdir concurrency, per-APK stage reporting, and cache integrity
  (df8c9e1).

### Refactoring

- Harden dynamic instrumentation, improve secret redaction, and expand
  tests (65ca9da).
- Remove unused utilities, dedupe SCA dependencies, enable unittest
  discovery, and mock a clean TTY in tests (1f8035d).
- Split `report.py` into common/baseline/arbitrate/load/score/render
  modules behind the facade and harden finding handling (2cf86df).
- Split `static.py` into decode/manifest/scan_code/scan_smali/scan_native/
  scan_resources/analyse modules behind the facade (a690645).

### Tests

- Drop a shadowed duplicate privacy-hook test method (6f9742f).
- Derive the documented suite counts from the real test run (3262746).
- Make signer-cert tests assert without requiring the fixture (7b2f97f).
- Add redaction edge-case and backtracking-resilience unit tests
  (8f9de5b).
- Add golden-file report tests and a regeneration script for all fixture
  APKs (9a7b6f7).
- Enforce the strict rule-corpus burn-down ratchet and expand code-rule
  samples (473715a).
- Extend the positive/negative rule corpora to native, smali, and manifest
  rules (e234339).
- Add the labelled fixture precision/recall harness and baseline
  expectations (98406af).
- Harden pipeline-orchestration tests, evidence-location sampling, and
  reporting merge logic (e2572f7).

### Documentation

- Add AGENTS.md for the SecAudit toolkit (45b488b).
- Make `audit/README.md` a comprehensive reference — rule catalogue,
  config/stage tables, DYN rules, troubleshooting (37f8ceb).
- Add a usage-examples epilog to the CLI help output (e60ba97).
- Correct `--strict`/exit-4 semantics, plugin config keys, and benchmark
  and fixture coverage in README/AGENTS (3a36c2c).

### CI

- Enforce the strict corpus, golden-report, and advisory precision-harness
  gates in CI (ac90e82).
