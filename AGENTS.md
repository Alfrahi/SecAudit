# AGENTS.md — SecAudit

`audit/README.md` is the authoritative product/tooling doc and is accurate;
read it for *what* the pipeline does. This file only covers facts an agent
otherwise gets wrong (entry points, non-obvious behaviour, conventions).

Doc hierarchy: `audit/README.md` (product/tooling behavior) > this file (agent
gotchas) > source code + tests (actual behavior) > `audit/config.json`
(runtime defaults). If docs conflict with code or tests, investigate the
discrepancy and fix the right doc — don't silently pick one.

## Running things

- Always use the wrapper: `./sec-audit <cmd> ...` (it is `exec .venv/bin/python
  audit/audit.py "$@"`). Never `python3 audit/audit.py` — `frida`, `frida_tools`,
  `requests` only exist in `./.venv`.
- Pinned dependencies in `requirements.txt` and `pyproject.toml` mirror `./.venv`;
  GitHub Actions CI (`.github/workflows/ci.yml`) runs unit tests, script syntax, rule corpus verification, config-defaults drift verification, dependency-pin parity verification (`scripts/check_dep_pins.py` — the four top-level pin surfaces must name identical versions; RUNBOOK, "Monthly dependency review"), golden-report verification, the live static-to-golden canary and the strict precision harness in one job — as a `fail-fast: false` matrix over Python 3.11/3.12/3.13 (the `requires-python = ">=3.11"` floor is proven, not claimed; a version-specific failure is fixed in code, never excluded from the matrix; the `lint`/`coverage`/`smoke`/`differential` jobs stay on the single 3.13 pin for cost) — a `lint` job (`ruff check .`, mypy over the correctness core, and the `scripts/check_rule_regex.py` rule-regex safety lint, all blocking — CI carries no `continue-on-error` step) in parallel (`needs: []`), suite test coverage in a separate job (its `coverage report` enforces the `fail_under` ratchet from `pyproject.toml` — the floor may move up, never down), the fixture smoke test (these three jobs fetch the pinned, SHA-256-verified toolchain first — `tools/` is untracked — and pin + print JDK 21 via `setup-java`, because the test/coverage jobs' canaries and suite invoke apktool/jadx and the smoke job builds fixtures with aapt2/d8/apksigner; the toolkit resolves Java via `JAVA_HOME` first, RUNBOOK §8), and a differential job proving both the comparison tool's integrity (`scripts/compare_runs.py` gates on exit `3` for a new finding) and render reproducibility (re-rendering all golden reports from the committed pinned inputs must be byte-identical; the end-to-end drift catcher remains the live static-to-golden canary) — plus two gitleaks secret-scanning jobs: a push/PR commit-range scan and a weekly scheduled full-history pass (`schedule` trigger; `.gitleaks.toml` allowlists the deliberate synthetic secret content paths-only; the five core jobs guard themselves out of scheduled runs with `if: github.event_name != 'schedule'`).
  `.github/` also carries the supply-chain files: `dependabot.yml` (monthly `pip` +
  `github-actions` update streams — a Dependabot PR that bumps a requirements file
  must carry the matching `pyproject.toml` bump in the same change, because the two
  pin sets mirror the venv by hand; the parity test in `TestSupplyChainMeta` keeps
  that true), `workflows/mutation-campaign.yml` (weekly scheduled + manual-dispatch
  seeded parser mutation campaign over `tests/adversarial/` — deliberately **not**
  push-gated: the PR gate is the small always-on subset in
  `test_mutation_harness.py`, the full subprocess-isolated campaign is too slow
  for every push; blocking on violations, uploads the measured summary
  artefact on red runs too, least-privilege `contents: read`),
  `workflows/pip-audit.yml` (weekly scheduled + manual-dispatch
  advisory scan over the venv pin files, the `constraints.txt` transitive
  lock, plus its own scanner pin (self-audit)
  — deliberately **not** push-gated, blocking
  and fail-closed (`-S`), no `continue-on-error`, least-privilege `contents: read`,
  and network-dependent (queries PyPI/OSV; the other network-dependent CI step
  is the pinned gitleaks binary download in `ci.yml`); the scanner itself is
  pinned in `requirements-pip-audit.txt`, deliberately outside the venv mirror
  and the transitive lock; the `-r` scans resolve the pins' transitives at
  latest-compatible at audit time (the fast detector) while a `--no-deps`
  scan audits the exact locked set — the lock is a `pip freeze` of a fresh
  venv, regenerated monthly with the Dependabot batch (RUNBOOK, "Monthly
  dependency review") and deliberately stale between regenerations; it sends
  the pins' public names/versions to PyPI/OSV, never an APK or
  scan artefact), `device-smoke.yml` (nightly scheduled + manual-dispatch
  device smoke + one bounded dynamic run on the self-hosted `emulator`-labelled
  runner per RUNBOOK §9 — provisions nothing from the pre-provisioned
  workspace, reads no GitHub secrets, checks out the default branch with
  `clean: false` + `persist-credentials: false`, uploads **fixture-scoped** run
  manifests, dynamic evidence and reports on red runs too (`work/com.secaudit.fixture*`,
  `reports/com.secaudit.fixture*` — never a bare `reports/`, so nothing the
  persistent workspace accumulated from other runs can be swept into a GitHub
  artifact), and is never push-gated), `SECURITY.md`
  (disclosure scope: the toolkit itself; apps
  under audit are out of scope; the private channel is GitHub private
  vulnerability reporting, enabled by the owner in repository settings) and
  `CODEOWNERS` (one default rule — every
  pull request's review routes to `@Alfrahi`). `tests/test_lint_config.py::TestSupplyChainMeta`
  pins all of this.
- Stage commands: `preflight`, `setup {doctor,env,services}`, `inventory`, `static [--no-decompile] [--no-cache]
  [--include-sdk-sources] [--ios-optional-tools]`, `sca`,
  `sbom`, `apkid`, `plugins [--list] [--name NAME] [--skip NAME]`, `mobsf`,
  `dynamic [--duration N] [--spoof|--hide-root|--unpin|--proxy] [--proxy-engine zap|mitmproxy] [--attach] [--no-clear] [--exercise [MODE]]`,
  `patch-gadget [--apk X] --gadget-so SO [--arch ARCH] [--host HOST] [--port N] [--on-load wait|resume] [--no-inject-smali]`,
  `verify --apk X --finding-id ID --state {verified,refuted,needs-review} [--exploitability {proven,likely,unknown,not-applicable}] [--reason TEXT] [--by NAME] [--entity TEXT] [--rule-id ID]`,
  `suppress {add,remove,list,validate} [--file PATH] ...`,
  `zap start|export`, `report [--format FMT] [--compact-json] [--platform {auto,android,ios}] [--fail-on SEV] [--fail-on-confidence CONF] [--fail-on-coverage] [--coverage-gate GATE] [--coverage-profile NAME] [--include-potential] [--compare PREV_JSON] [--fail-on-regression] [--explain-score] [--bundle OUT_ZIP]`,
  `all [--jobs N] [--format FMT] [--compact-json] [--platform {auto,android,ios}] [--fail-on SEV] [--fail-on-confidence CONF] [--fail-on-coverage] [--coverage-gate GATE] [--coverage-profile NAME] [--include-potential] [--compare PREV_JSON] [--fail-on-regression] [--with-dynamic] [--duration N] [--proxy] [--proxy-engine zap|mitmproxy] [--spoof] [--hide-root] [--unpin] [--attach] [--no-clear] [--exercise [MODE]] [--ios-optional-tools] [--skip …]` (honors `--skip report`).
  Every stage also accepts the global `--config/--work-dir/--reports-dir` and
  `--strict`, which exits `2` when a stage cannot run at all (`StageUnavailable`
  → `not_run`, or an enabled optional plugin that fails) — deliberately **not**
  on ordinary stage failures: an unreachable MobSF or a failed scan is recorded
  as `error` in `run_manifest.json` and `all` continues, so gate on those with
  `--fail-on-coverage` (exit `4`). `preflight`/`clean` accept the flag but ignore
  it. `report`/`all` exit `3` on `--fail-on SEV` **or** `--fail-on-regression`;
  `report` also exits `1` when any app's report could not be rendered (a SARIF
  schema-validation refusal skips that app only — the others still render and
  land in SUMMARY) or when stage-artefact health fails for an app (a core
  result that is truncated, corrupt, the wrong shape, symlinked, or whose
  every finding failed validation — the report renders what could be loaded
  and names the artefact, but a malformed stage artefact can never yield a
  clean exit `0`; `--fail-on-coverage` exit `4` also fails on those integrity
  failures in every gate mode, and `--fail-on` exit `3` still wins when it
  fires, with the partial-render/integrity facts logged as warnings.
  `--fail-on-regression` exit `3` is decided after the report stage returns
  (in `_run_report_stage`), so it likewise replaces rc `1` (partial render,
  integrity failure, failed export payload) and rc `4` (coverage gate) when a
  regression fires; a primary report that could not be rendered skips the
  compare and keeps rc `1`).
  `report` also exits `1` when an opt-in `--export-tracker` payload could not
  be generated for some app (the failure is logged per target; an earlier
  return — refused/incomplete render, integrity failure, or a `3`/`4` gate —
  keeps its exit code). `--compare`/`--bundle` require exactly
  one `--apk` (guards fire before any
  report work).  The mapping itself is uniform (`lib/pipeline.py:run_stage`);
  before F4 each stage carried its own copy of it and `sbom`'s `not_run` path
  quietly returned `0` even under `--strict`, contrary to this documented
  contract — it now does not.
- Service commands: `mobsf start|stop|status` and its top-level alias
  `start mobsf|zap` (identical code paths; `zap start` also still works).
  `mobsf start` creates the container from everything pre-defined in
  `config.json: mobsf` — no hand-written `docker run` anywhere.
- Every stage without `--apk` targets **all** `apks/*.apk`, `apks/*.aab`, and `apks/*.ipa` (sorted) under `--platform auto` (`--platform android` filters `*.apk` + `*.aab`, `--platform ios` filters `*.ipa`); `dynamic`
  prompts on stdin and defaults to 60s when stdin is not a TTY. For `.aab` targets, `aab.py` prefers `tools.bundletool` (`build-apks --mode=universal`) and falls back to bounded pure-Python `base/` extraction + protobuf `AndroidManifest.xml` parsing (`dynamic` raises `StageUnavailable` without `bundletool`). For `.ipa` targets, `all` runs `inventory`, `static` (plus Flutter `App.framework`/`Unity` `global-metadata.dat` cross-platform extraction), `sbom` (`Frameworks/*.framework/Info.plist`, `Podfile.lock`, `Package.resolved`), iOS-compatible plugins (`osv_scanner`, `syft`, `mitmproxy`), `mobsf` (`scan_type=ipa`), `dynamic` (with `--attach`/Gadget fallback), and `report` (iOS methodology, SARIF `"ios"` tags, and `mastg_v2_ios.json` coverage), while skipping Android-only `apkid`/`sca` and Android-only plugins.
- The globals (`--config`, `--work-dir`, `--reports-dir`, `--strict`,
  `--quiet`/`-q`, `--verbose`/`-v`, `--log-format {text,json}`, `--version`)
  are position-independent: `./sec-audit --work-dir X clean` and
  `./sec-audit clean --work-dir X` are equivalent. Every sub-parser re-declares
  the same options with `default=argparse.SUPPRESS` so a sub-parser default can
  never shadow a value the root parser already consumed (argparse copies the
  sub-parser's whole namespace over the parent's). This holds at every command
  depth, including the nested service sub-commands
  (`mobsf start|stop|status`, `zap start|export`) and the `start <service>`
  alias. Accepted is not the same as *effective*, though — on
  `mobsf start|stop|status` and `zap start` the path overrides are read by
  nothing (those stages only consult the `mobsf`/`zap` config sections);
  there `--config` and `--strict` are the globals that matter, while
  `zap export --work-dir` does steer the export destination. Stage-specific
  flags stay with the sub-parser that consumes them: `--out`/`--apk` on
  `zap export`, `--apk` on the `mobsf` scan form (`--apk` combined with a
  `mobsf start|stop|status` lifecycle action is rejected outright).
  `TestCliGlobalOptionPosition` latches both positions for top-level and
  nested commands alike.
- `--apk` is a filesystem path; stage output always lands in
  `work/<slugified-package>/` (see below), not in a directory named after the
  APK file.

## Verification

- Tests: `.venv/bin/python -m pytest -q` (pytest 9.2.0 in the venv; the suite
  is `unittest.TestCase`, so pytest collects it unchanged). Fast suite: 3829 passed,
  9 skipped (~8 min). No device or network is touched, but the fixture-pipeline
  tests in `TestFindingIdentityStability` do invoke apktool/jadx, so a checkout
  that has not run `scripts/fetch_tools.py` is not assumed green. (The count is asserted
  against the real suite by the doc-count test, which measures it through
  unittest discovery, so update it whenever tests are added or removed.)
  Fixture smoke tests: `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke`
  (runs vulnerable `TestFixtureSmoke`, clean `TestCleanFixtureSmoke`, v1-only `TestV1OnlyFixtureSmoke`, and obfuscated `TestObfuscatedFixtureSmoke`).
  Live device test: `.venv/bin/python -m pytest -q -k TestDeviceSmoke --requires-device`.
  Live iOS device test (manual only, needs a Frida-Gadget `.ipa` on a connected
  device): `SECAUDIT_IOS_DEVICE=1 SECAUDIT_IOS_IPA=<gadget .ipa> .venv/bin/python -m pytest -q tests/test_ios_device.py`.
  Single test: `.venv/bin/python -m pytest tests/test_zap.py::TestZapProxy`.
  The unittest equivalents also work: `.venv/bin/python -m unittest tests.test_zap`
  or `.venv/bin/python -m unittest discover -s tests -t .`.
  The core-library tests live in area files (`test_core_common`,
  `test_tooling_cli`, `test_zap`, `test_mobsf`, `test_sca_deps`,
  `test_dynamic_driver`, `test_frida_hooks`, `test_inventory_manifest`,
  `test_rules_detections`, `test_rules_repairs`, `test_rule_corpus_samples`,
  `test_report_core`, `test_stage_pipeline`, `test_evidence_findings`,
  `test_secrets`, `test_fixture_smoke`, `test_suite_meta`), the seeded
  parser mutation campaign in the `tests/adversarial/` package (always-on
  PR subset in `test_mutation_harness.py`, committed crash-seed replays in
  `test_crash_seeds.py`; the harness itself lives in non-test modules, so
  unittest discovery collects only the two test files), with the suite-count
  helpers in the non-test module `tests/_suite_meta.py`; the class names are
  unchanged, so `-k` selectors keep working across the split.
  Config defaults: `./scripts/check_config_defaults.py` fails the build when
  `audit/config.json` and `default_config()` (`lib/common/config.py`) drift —
  a key on only one side, an undocumented value difference, a type change, a
  key `KNOWN_CONFIG_SCHEMA` does not declare, or a recorded divergence that
  stopped differing. It also runs in CI.
  Lint: `ruff check .` (pinned 0.17.7 in the `dev` extra and
  `requirements-dev.txt`; rules from `[tool.ruff.lint]` in `pyproject.toml`) and
  `.venv/bin/python -m mypy` (pinned 1.18.2; the single source of truth for
  the type-checked surface is the `[tool.mypy]` `files` list in
  `pyproject.toml` — the correctness-core modules whose mistakes are silent:
  schema/validator, plugin host, correlator, subprocess seam, redaction leaf,
  AAB parser, pipeline contract, report scoring/arbitration/baseline core,
  exporters, format renderers + report load/view path, manifest analysis,
  coverage machinery, config/paths/tools/log/misc helpers, secret classifier,
  occurrence-quality evaluator). Both run in CI's `lint` job
  and are blocking — CI has **no** `continue-on-error` step, a property the
  precision-harness test pins. Extending the mypy `files` list is a promotion:
  add a module only once it is clean.
  Run the suite after any change under `audit/`.
- `./sec-audit preflight` is the environment self-check (tools, adb, docker,
  frida, MobSF/ZAP reachability) and works even if a `lib/` module is broken,
  because `audit.py` imports stage modules lazily — keep that property.

## Layout & boundaries

- `audit/audit.py` — argparse CLI, argument validation, and the per-stage
  keyword plumbing; all stage logic in `audit/lib/*`.  Stage modules stay
  imported lazily inside `main()` so `preflight` works with a broken module
  tree; only `lib.common` and `lib.pipeline` (the orchestrator contract) are
  imported at module level.
- `audit/lib/pipeline.py` — the uniform stage contract and pipeline registry:
  `StageSpec` (name, platforms, skip key, batch/service-lock/device/with-dynamic
  flags, wrapper name) + `CORE_STAGES`/`build_pipeline()` ordering, `run_stage()`
  for the single-target stages (`StageUnavailable` → `not_run`, anything else →
  `error`, both a `--strict` `2`), `run_plugin_stage()` for the subprocess
  plugin status vocabulary, and `run_batch_stage()` for `sca`/`mobsf`/`dynamic`
  (per-target recording, explicit `C.StageFailure` preferred over the artefact
  cross-check, which is kept as a disagreement warning).  A batch rule may
  also carry `partial_reason`: SCA records `partial (<reason>)` when a fresh
  `sca.json` self-declares that dependency-check identified no package
  identifiers (and `error` when it self-declares no usable report at all);
  `partial` keeps `ran=True` and never trips `--strict` or the coverage
  gates.  The `_run_*_stage`
  wrappers in `audit.py` keep their names so `mock.patch("audit._run_*_stage")`
  still intercepts them; the single-target ones must *not* re-implement the
  error contract by hand (pinned by `tests/test_pipeline.py`).
- `audit/lib/common/` — shared-helper package (facade is `audit/lib/common/__init__.py`,
  imported as `lib.common`): `config.py`, `paths.py`, `exec.py`, `tools.py`,
  `log.py`, `redact.py`, `stage.py`, `cache.py`, `baseline.py`, `misc.py`.
  Everything goes through the facade.  Submodules intentionally call back through
  `from .. import common as C` for shared seams (`C.warn`, `C.run`, `C.CONFIG`,
  `C.ROOT`, `C.AUDIT`, `C.subprocess`, `C.threading`, ...) so the existing
  `mock.patch("lib.common.X")` sites keep working.
- `audit/lib/assessment_context.py` — the target/run identity contract
  (`TargetIdentity`, `AssessmentRun`) consumed by the report loader, the
  coverage tables, the plugin host and the optional analyzers.  The identity
  anchor is the `assessment` block the inventory stage writes into
  `inventory.json`; a work directory carrying it is *identity-aware*, which is
  what makes legacy (identity-less) artefacts quarantine instead of load.
  Freshness comparisons key on the recorded canonical SHA-256 and only
  enforce when the current target hash is known — never invent a hash, and
  never derive the "current" identity from an artefact's own claims (only
  from the work directory's inventory record, `sha256` field, or the
  `apk.path` marker file).  `observations.json` stays a bare list with no
  identity block of its own; the loader pairs its authority to the dynamic
  `findings.json` written by the same persist step.  Legacy acceptance is
  opt-in via `report.trust_legacy_artefacts` (never overrides a recorded
  stale/foreign hash, and never extends to the optional analyzers' *input*
  gates — decoded trees/static native inputs/SBOM inputs are refused on
  legacy regardless of the flag, because scanning them mints new
  target-labelled evidence; §1.2 control coverage likewise denies
  rule-executed credit to a plugin artefact whose identity does not match).
- `audit/lib/clean.py` — `clean` stage: deletes the reclaimable work/
  intermediates (`RECLAIMABLE` + `DYNAMIC_SCRATCH`) and keeps every JSON
  result, so `report` and `static --no-decompile` still work.  `dynamic/` is
  deliberately *not* reclaimable — it holds `findings.json` and `zap/` results
  that `report.load_findings()` reads. `run()` requires `--yes` off a TTY.
- `audit/baseline.json` — accepted-risk suppressions (`rule_id`, optional
  `package`, reason/by/date); applied by `report.apply_baseline()`, excluded
  from `_score`/`_table`/`_masvs_table` but still rendered as their own report
  section. `finding_id`-scoped entries hash the *relocated* evidence/location
  (`static_common.relocate_work_paths`), so they are content-derived and
  independent of the work directory — regenerate the baseline after a SecAudit
  upgrade, and prefer `entity`/`rule_id` scope for anything long-lived. Config
  only — never secrets.
- Rule data: the Java/Kotlin rules live in domain modules under
  `audit/lib/rules/` (`crypto.py`, `network.py`, `storage.py`,
  `webview_ipc.py`, `privacy_platform.py`, `secrets_rules.py`, plus
  `native.py` for `.so` strings and `smali.py` for the fallback when jadx
  yields no sources; smali reuses canonical rule ids so it dedupes with
  jadx), with `RULE_META`/`POSITIVE`/`SKIP_PACKAGES` in `metadata.py`.
  `audit/lib/rules/__init__.py` assembles them via the canonical
  `_RULE_ORDER` and precompiles `COMPILED`/`NATIVE_COMPILED`/`SMALI_COMPILED`
  **once at import** — a dict appended to the facade's `RULES` after import
  never fires. `audit/lib/rules_code.py` is a pure re-export facade over that
  package; `rules_manifest.py` holds the manifest rules. The `static_*.py`
  modules execute them. Full authoring workflow: `docs/RULE-AUTHORING.md`.
  `report.py` is the facade (`report_{common,baseline,arbitrate,load,score,diff,render}.py`
  handle loading, baseline, arbitration, scoring, diff/bundle, and rendering;
  `report_view.py` is the immutable per-app view model both report drivers
  consume), `correlate.py`
  cross-engine join-key correlation
  and conflict flagging (`needs_review`, never promotes confidence from merging
  alone), `dynamic/` (facade + hooks/events/exercise/session/run modules) frida,
  `frida_setup.py` frida-server install, `device.py` adb, `zap.py` passive proxy.
- Manual verification workflow: `report.verification_enabled` (default `false`,
  mirrored in both config surfaces) gates merging the `verification-v1`
  sidecar (`work/<slug>/verification.json`, preserved by `clean`) during
  `load_findings_with_diagnostics()`. `./sec-audit verify` records operator
  decisions using CLI shorthand (`verified`→`manually_validated`,
  `refuted`→`manually_refuted`, `needs-review`→`needs_review`); exploitability
  is strictly producer-supplied (never inferred) and verification metadata
  never alters `finding_id` or scoring.
- Cross-run incremental static analysis: `cache.incremental_enabled` (default
  `false`, mirrored in both config surfaces) enables fast-path skipping in
  `static.analyse_apk()` when an existing `work/<slug>/static.json` matches the
  current APK SHA-256, `cache.key`, `cache.scan_config_digest`, and
  `cache.inv_digest` (and was not interrupted). `--no-cache` disables both
  `cache.enabled` and `cache.incremental_enabled`.
- Compliance framework overlays: `report.compliance_frameworks` (default `[]`,
  mirrored in both config surfaces) selects versioned compliance mapping
  catalogs (`pci_dss`, `gdpr`, `soc2`) under `audit/lib/catalog/compliance/`
  with per-rule mappings in `rule_taxonomy.json:rules[*].compliance`
  (Android/shared rules; `ios_rules` not yet mapped). Wired into the Markdown
  (and HTML) and JSON renderers via `enabled_compliance_frameworks()`,
  `compliance_summary()`, and `render_compliance_markdown()` in
  `audit/lib/report_render_common.py`; omitted when empty.
- Heuristic CVSS v3.1 & OWASP Mobile Top 10 overlays: `report.cvss_enabled`
  and `report.owasp_top10_enabled` (both default `false`, mirrored in both
  config surfaces) gate additive heuristic CVSS v3.1 base-score estimates
  (`audit/lib/report_score.py:CVSS_METRIC_MAP`, `compute_cvss_base()`; not
  authoritative CVSS scores) and the OWASP Mobile Top 10 (2024) M1–M10 catalog
  overlay (`audit/lib/catalog/owasp_mobile_top10.json`,
  `rule_taxonomy.json:owasp_top10_category`,
  `audit/lib/report_render_common.py:render_owasp_top10_markdown()`). Wired
  into the Markdown (and HTML), JSON, and (for heuristic CVSS) SARIF renderers;
  heuristic scores never overwrite upstream CVSS and are marked with
  `cvss_heuristic: true` / `CVSS_HEURISTIC_DISCLAIMER`.
- Context-aware rule suppression: `scan.suppression` (`enabled`,
  `test_source_patterns`, `placeholder_value_patterns`, `public_key_allowlist`;
  default enabled, mirrored in both config surfaces and included in the scan
  cache digest) classifies test/mock source paths, quoted placeholder literals,
  and allowlisted public keys during `scan_code()`. `SECRET-ASSIGN` and
  `STORE-PLAINTEXT` skip keys matching `public_key_allowlist` and downgrade
  placeholder values (and `SECRET-ASSIGN` test paths) to `info` / `potential`
  while leaving genuine production findings unchanged.
- Taint-aware rule opt-in: `scan.taint_analysis` (`enabled`/`max_hops`/
  `max_statements`, default off, mirrored in both config surfaces) gates the
  bounded intra-procedural taint engine in `static_flows.py`
  (`taint_context_for_match`, `taint_engine_settings`). A rule opts in with
  `"taint": true` in its rule dict and receives `is_tainted`/`taint_path`
  evidence per match — additive only: never a suppression, never a confidence
  promotion, and any engine failure warns once and degrades to the regex-only
  result. No shipped rule opts in, so the default state is behaviourally
  identical to the engine being absent. `static_scan_code` imports
  `static_flows` lazily (the latter imports the former at module level) — do
  not turn that into a module-level import.
- `report.py` and `static.py` are **facades** over split sub-modules
  (`report_{common,baseline,arbitrate,load,score,diff,render,view}.py` and
  `static_{common,decode,manifest,scan_code,scan_smali,scan_native,scan_resources,crossplatform,graph,flows,webview,analyse}.py`).
  `static_crossplatform.py` runs chunked bounded offline extractors (`config.json: scan.crossplatform`) for React Native
  (`index.android.bundle` / Hermes `.hbc`), Flutter (`libapp.so` / `libflutter.so`),
  Unity IL2CPP (`global-metadata.dat` / `libil2cpp.so`), Xamarin / .NET MAUI
  (`assemblies/*.dll`, `assemblies.blob` `XABA`/`XALZ` LZ4 + UTF-16LE / `#US`),
  Cordova (`res/xml/config.xml` + `assets/www/`), and Capacitor
  (`assets/capacitor.config.json` + `assets/public/`)
  without duplicating Java AST rules, recording scanned vs opaque byte counts
  into `static.json` (`coverage.crossplatform_scan`) and `coverage.json`.
  `audit/lib/ios/` (`ipa.py`, `macho.py`, `rules_ios.py`, `analyse.py`,
  `events.py`, `dynamic_ios.py`) + `audit/frida/ios/*.js` provide the opt-in `--platform ios`
  / `.ipa` ingestion, `Info.plist`/entitlements checks, bounded Mach-O parser,
  and iOS Frida suite without altering Android defaults.
  `report.render_app`/`run` and `static.analyse_apk`/`_analyse_apk_impl` stay in the facade so
  the sub-stage calls they make resolve through it.  `dynamic/__init__.py` is the same idea
  for Frida: the driver lives in `dynamic/run.py`, and *every* helper call — including one
  helper calling another inside the same submodule — routes through the facade (`DYN`) so
  `mock.patch("lib.dynamic.X")` keeps working.
  **F3 (Android↔iOS dynamic coupling) is resolved**: `dynamic/common.py` is the shared
  contract leaf — `_events_to`/`_persist` for persistence plus the event-classification
  registry (`PLATFORM_PROVIDERS`, `register_platform_provider`, `platform_provider`).
  `lib/ios/events.py` is the iOS translation leaf; it imports nothing from the Android
  driver and *registers itself* with `dynamic/common` at import time, so `dynamic.events`
  classifies `ios_*` events via `DYN.platform_provider(hook)` **without importing `lib.ios`
  at all** (module level or lazy). `lib/ios/*` may only depend on that leaf within
  `lib/dynamic/` — never on a driver submodule. `lib/ios/dynamic_ios.py` keeps the hooks,
  device acquisition and session loop; patch the *owning* module, e.g.
  `mock.patch("lib.ios.events.classify_ios_events")`. `inventory.py` likewise imports
  `parse_manifest` from the `static_manifest` leaf, not the `static` facade, so
  `static → inventory → static_manifest` runs one way only. Import-time invariants asserted by
  `tests/test_split_modules.py` (`TestDynamicFacadeImportSafety`) plus the cycle guards in
  `TestF3PlatformSeamImportSafety`: no dynamic submodule reads `DYN.<name>` at module level;
  nothing under `lib/dynamic/` imports `lib.ios`; the dynamic+ios and static+inventory import
  graphs are acyclic (packages collapsed, lazy imports included); a fresh interpreter
  resolves `platform_provider("ios_*")` through the lazy-import fallback.
  The stdlib/shared aliases in `__all__` (`C`, `D`, `SC`, `json`, `importlib`,
  ...) are deliberate compatibility, not decoration.
  iOS dynamic persistence intentionally omits `process_coverage`/`exercise_coverage`: the
  iOS driver neither instruments child processes nor exercises the app, and empty dicts
  would read as "measured, nothing found" instead of "not measured" — the keys stay absent.
  When monkeypatching in tests, patch the
  module that owns a helper (e.g. `mock.patch("lib.static_manifest._paths_findings", ...)` for an
  intra-module helper); only the facade driver's direct call targets (`lib.static.<substage>` /
  `lib.report.<fn>`) are still interceptable via the facade name.
  **The facade re-export tax is pinned** by
  `tests/test_split_modules.py::TestFacadePrivateReExportTax`: a facade
  (`static`, `report`, `dynamic`, `common`) may re-export a *private* submodule
  name only when (a) the facade's own code uses it, (b) something reaches it
  through the facade (string patch target, module-alias attribute access, or a
  direct private import), or (c) its bare name is mentioned somewhere else in
  the tree, so a dynamic `getattr(module, "name")` consumer cannot be ruled
  out — `audit.py` accesses `static._EXTERNAL_STAGE_RECORDER` exactly that way,
  which is why a static "no consumers" scan is not sufficient evidence to
  delete a re-export.  Anything else is a dead seam and must be deleted from
  both the import block and `__all__`; the per-facade private counts are
  ratcheted downward in `PINNED_PRIVATE_COUNTS` (F8 trimmed 31 dead names:
  179 → 150 private re-exports; the one documented widening since is
  `lib.static` 28 → 31 for the shared private occurrence-prose rewriter,
  its file-count extractor, and the suffix helper the fold/merge adjusters
  call), so widening the surface is a deliberate, test-failing act.
- Plugins — external analyzers are subprocess-only; their Python is *never*
  imported into the SecAudit process.  The host is `audit/lib/plugins/runner.py`
  (discovery of `audit/plugins/<name>/plugin.json`, manifest validation with a
  plugins-dir containment check, `<venv-python> entry --apk --workdir` process
  isolation, per-plugin timeouts, and a fixed failure contract
  `ok|ran_no_findings|not_run|unavailable|error|timeout|denied_network`).  Each
  plugin is a dir under `audit/plugins/<name>/` holding `plugin.json` + `runner.py`
  that writes `work/<slug>/<artefact>` in the canonical schema.  GPL/LGPL tools
  (APKiD, FlowDroid) run strictly as external subprocesses — no GPL/LGPL code is
  bundled or imported into the Python process; `network: required` is denied under
  the local-only posture unless `plugins.allow_network` is set, and children get a
  minimal environment (no host credentials; `SECAUDIT_PLUGIN_ISOLATED=1` blocks
  `.env` reloading in isolated children) unless `plugins.inherit_env` is set.
  Both `apkid` and `all` CLI stages execute APKiD through `lib.plugins.runner`
  (forwarding sanitized config via `SECAUDIT_PLUGIN_CONFIG` to
  `audit/plugins/apkid/runner.py`, which delegates to `lib/apkid.py`) and record
  its status/budget/duration into `run_manifest.json`.
  **Gating:** a manifest with `"experimental": true` (flowdroid, capa, ghidra)
  needs its config key *and* `SECAUDIT_EXPERIMENTAL=1`; the analyst-mode
  manifests (capa, ghidra) additionally need `analyzers.<name>.analyst_mode: true`
  (flowdroid has no analyst-mode gate — it is double-gated, not triple).
  `runner.run_plugin` forwards `SECAUDIT_EXPERIMENTAL` only to the specific
  experimental child, never into the shared `common.child_env()`.  Plugin-local
  rule ids (`RIZIN-*`, `MITM-*`, `CAPA-*`, `GHIDRA-*`, `FLOW-*`, …) get no
  `RULE_META` entry.  A new plugin rule-id family must be registered in
  `PLUGIN_RULE_ID_PREFIXES` in `lib/common/baseline.py` (plus
  `DYNAMIC_PLUGIN_RULE_ID_PREFIXES`, and `DYNAMIC_PLUGIN_ID_SHAPES` when the
  emitter has an authoritative id shape, for runtime-generated families), in
  `_PLUGIN_RULE_SOURCES` in `lib/report_baseline.py` when its ids are
  enumerable literals, and in `coverage_engine.rule_stage` for stage routing —
  tests in `tests/test_core_common.py` pin all three plus a sweep asserting
  every plugin-emitted id literal is known.  `scripts/benchmark_protocol.py --plugin <name>` measures the
  adoption gates against the labelled fixtures and writes the JSON measurement to
  `--out FILE` (printing it to stdout otherwise); it never writes
  `audit/plugins/<name>/BENCHMARK.md` — those files are hand-written adoption
  records for the gated plugins, not generated output.  The gates are
  enforced, not assumed: TP/FP/FN come only from the shared occurrence
  evaluator (`lib.quality_metrics`) over committed label documents under
  `tests/precision/plugins/<plugin>/` (occurrence-expectations-v1 with the
  fixture APK + its SHA-256 pinned as the case input), so a run that emits
  nothing on every fixture always rejects, every benchmarked APK needs a
  hash-verified label document, and a fired rule the label universe does not
  cover blocks the FP measurement instead of reading as zero.  Time budgets
  follow each plugin's documented basis — per APK (flowdroid) vs per flagged
  library (capa/ghidra, scaled by the `libraries_analyzed`/`libraries_inspected`
  count the plugin artefact itself reports; absent ⇒ unmeasured ⇒ rejected).
  Peak memory is the sampled concurrent child-process-tree RSS from `/proc`
  (`tree_peak_rss_kb`), with the kernel's `RUSAGE_CHILDREN` maximum recorded as
  a floor — the floor is the largest single descendant, not the concurrent sum,
  and sampling can miss sub-interval spikes.  The document splits
  `deterministic` (gates/manifest/command shape/fixture+label+data-file
  hashes/environment) from `measured` (durations/RSS/status/verdict); the exit
  code is always 0, so consumers must read `verdict`, not the exit code.
- Also in `audit/lib/`: `preflight.py` (env self-check stage), `inventory.py`
  (hashes, signer cert, manifest metadata), `sca.py` (dependency-check known-
  vulnerability scan), `sbom.py` (CycloneDX 1.5 primary + SPDX 2.3 serialisers,
  DEX library fingerprinting, CVE dedupe; both documents validated against the
  vendored schemas before anything is written), `osv.py` (opt-in OSV queries, off by default to keep
  the offline-first posture), `osv_scanner.py` (optional offline `osv-scanner` subprocess plugin behind an offline-DB measurement gate, off by default), `semgrep_plugin.py` (optional local-rules Semgrep subprocess plugin, off by default), `androguard_plugin.py` (optional offline Androguard subprocess plugin for DEX/ARSC/signing/xref inspection, off by default; `androguard` never imported into the host process), `rizin_plugin.py` (optional offline Rizin subprocess plugin for bundled native `.so` symbol/import analysis, off by default), `exodus_plugin.py` (optional offline data-only tracker signature matching plugin using curated `audit/plugins/exodus/trackers.json`, off by default; no AGPL-3.0 code bundled or imported), `syft_plugin.py` (optional offline Syft subprocess SBOM/component discovery plugin, off by default), `r2frida_plugin.py` (optional r2frida native runtime subprocess plugin for authorized emulator/USB targets, off by default), `mitmproxy_plugin.py` (optional offline capture + loopback `--mode regular` read-only observer mitmproxy plugin complementing ZAP without replacing it, off by default; `mitmproxy` never imported into the host process), `objection_plugin.py` (optional analyst-mode GPL-3.0 Objection runtime subprocess plugin using a strict read-only command allowlist or saved transcripts, off by default; `objection` never imported or vendored), `flowdroid_plugin.py` (optional experimental taint plugin mapping the curated `audit/data/flowspec.json` sources/sinks onto FlowDroid subprocess output into `FLOW-*` findings at `potential` confidence only; double-gated, off by default), `deep_native.py` (optional analyst-mode capa/Ghidra subprocess plugin mapping capability and import/export summaries into `CAPA-*`/`GHIDRA-*` findings over the `.so` libraries the in-repo ELF stage already flagged; triple-gated, off by default), `ai.py` (optional experimental AI *hypotheses* over Appendix-B leads — redaction-before-prompt, Appendix-B-only rendering, deterministic fallback; double-gated, off by default), `continuous.py` (opt-in finding history + version-to-version trend behind `report.history_enabled`, feeding `--fail-on-regression`), `secrets.py` (entropy/format classification of
  candidate secrets), `precision.py` (volume/precision stats), `precision_harness.py` (labelled-fixture precision gate behind `scripts/precision_harness.py`), `apkid.py` (in-house mapping layer for the APKiD subprocess plugin), `native.py` (bundled `.so` extraction helper), `schema.py` (JSON schema helpers; the canonical validator enforces `schemas/finding-v1.1.schema.json`, a strict superset of the unchanged `finding-v1.schema.json` that declares the optional finding-kind/verification/evidence metadata), `finding_semantics.py` (a leaf that derives that metadata — `finding_kind`/`verification_state`/`evidence_quality` from rule family, engine provenance and arbitration outcomes; `exploitability` is only ever honored from a producer, never inferred — with lazy imports so the schema layer never pulls the report package at import time), `masvs_taxonomy.py` (MASVS control ↔ rule taxonomy rendered in §1.2), `coverage_engine.py` (control/row/surface coverage model behind `--fail-on-coverage`), `plugin_allowlists.py` (per-plugin capability/network allowlists).  `audit/lib/catalog/` holds the
  vendored MASVS v2.1.0 / MASTG / MASWE data plus `rule_taxonomy.json`. Not exhaustive —
  see README's Stage reference for the full layout.
- `audit/lib/coverage.py` — stage-coverage data (`STAGE_ARTEFACTS`, `STAGES`,
  `COUNTS_KEY`, `NO_COUNTS`, `STAGE_COVERS`) read from the result JSON files
  under `work/<slug>/`, all of which `clean.py` preserves, so report §1.1 and
  the SUMMARY column stay truthful after intermediates are reclaimed.  Pure
  functions, never scored; staleness window comes from
  `config.json: report.stale_after_days` (default 30, mirrored in
  `common.load_config()` defaults).  The same module owns the assessment
  profiles (`BUILTIN_PROFILES`, mirrored under `config.json:
  coverage_profiles`; a config entry of the same name wins) and the
  required-stage machinery behind `report`/`all --coverage-profile`:
  `STAGE_PLATFORMS` (per-stage platform applicability, pinned by test against
  the pipeline registry and the plugin manifests), `resolve_profile()`
  (unknown name/stage → loud failure), `required_stage_outcomes()` (unified
  core + SBOM + plugin stage verdicts for the gate) and the profile metadata
  rendered into `coverage.json`/JSON reports.  Without `--coverage-profile`
  the fixed six-stage gate behaviour is unchanged; the `control`/`test` gate
  modes stay unfiltered (only the run-level staleness pre-check is
  profile-scoped) — deliberate, documented in README *Stage coverage*.
- `audit/frida/*.js` — hook scripts, order from `config.json: frida.hooks`
  (mirror it in `DEFAULT_HOOKS` inside `dynamic/hooks.py`, re-exported by the
  `dynamic/__init__.py` facade; that is the *Android* list). The iOS suite has
  its own second list, `IOS_DEFAULT_HOOKS` in `lib/ios/dynamic_ios.py`
  (re-exported by `lib/ios/__init__.py`), which is **not** config-backed —
  nothing merges the two, and `config.json: frida.hooks` cannot order iOS
  hooks.  Hooks talk only through `_util.js`'s `__send()`.  Two of its
  helpers bite on device: `__safe(fn)` calls `fn()` **with no receiver**, so a
  callback reading `this` must capture `var self = this` first (10_privacy.js
  does; 02_storage.js never needs it because it only reads parameters), and it
  ignores a second "default" argument, returning `null` on failure.
- `frida/10_privacy.js` reports clipboard reads, both
  `BiometricPrompt.authenticate` overloads, `AccountManager.getAuthToken` and
  `getInstalledPackages`.  Never emit a secret *value* — flags, lengths and
  types only, as `08_logs.js` does.  Java *field* reads come back as
  `Java.Field{...}` proxies, so unwrap them (`.value`) before reporting.
  These classes load later than the installer runs, so every hook goes through
  a retrying `install(name, attempts, apply)` and reports `hook_unavailable`
  instead of failing silently.  Its rules live in `dynamic._collect_keys`'s
  `h == "privacy"` branch and dedupe via `report.DEDUPE_ALIASES`; a
  crypto-bound biometric gate (`DYN-AUTH-BIOMETRIC-BOUND`) is intentionally
  *unaliased* because it is the intended use, not a defect.
- `work/`, `reports/`, `.frida/`, `.mobsf/`, `apks/*` are git-ignored output;
  the four synthetic fixture APKs are tracked, and the `.idsig` sidecars of
  three of them (v1only was signed v1-only and has none). Agents must
  not commit regenerated reports.
- `tools/` (apktool, jadx, dependency-check, the whole ZAP 2.17.0 distribution)
  is **not tracked in git** — it was removed from history (2026-12-15) and is
  materialised by `scripts/fetch_tools.py` from the release archive pinned in
  `audit/toolchain.json` (SHA-256-verified, fail-closed; the `test`/`coverage`/
  `smoke` CI jobs fetch it automatically). Don't modify fetched tools or
  "clean" them; to change the toolchain, rebuild the archive, attach it to a
  release, and bump the digest — never hand-patch files in place.

## Adding or changing a detection rule (the most common change)

Full workflow: `docs/RULE-AUTHORING.md`. The gotcha that matters most:
`COMPILED` (with `regex_c` precompiled) is built **once at import** in
`audit/lib/rules/__init__.py` and is not reactive — appending a dict to the
`rules_code` facade's `RULES` after import mutates the shared list but the
rule silently never fires. Always go through the domain module + order tuple
below, in a fresh process.

1. Code rules: append a dict to the category's list in its domain module
   under `audit/lib/rules/` (`crypto.py`, `network.py`, `storage.py`,
   `webview_ipc.py`, `privacy_platform.py`, `secrets_rules.py`)
   (`id, title, severity, masvs, cwe, glob, confidence, regex, note`), and
   add the id to the canonical `_RULE_ORDER` tuple in
   `audit/lib/rules/__init__.py` (import-time integrity check: tuple must
   match the assembled ids exactly, duplicates raise). A rule that only
   describes a defect on newer platforms sets `min_target_sdk=N`;
   `static.scan_code(src, target_sdk)` then gates it against the decoded
   manifest's `targetSdkVersion` (unknown SDK ⇒ rule applies).  Binary-only
   surfaces use `NATIVE_RULES` in `audit/lib/rules/native.py` (`.so`
   strings) or `SMALI_RULES` in `audit/lib/rules/smali.py` (smali fallback,
   canonical ids so they dedupe with jadx findings; a smali entry keeps the
   Java twin's severity — uncovered Java rules are derived automatically as
   `SMALI_UNCOVERED_CODE_RULES`, nothing to register).
2. Also add the id to `RULE_META` in `audit/lib/rules/metadata.py` with
   `remediation` + `verify` — a test fails otherwise
   (`TestCodeRuleMetadata.test_every_code_rule_has_remediation_guidance`).
   Same test suite requires every rule to carry `impact` or `note`. Add the
   `audit/lib/catalog/rule_taxonomy.json` entry (masvs/cwe must match the
   rule; bump `rule_count`), the README rule-table row, and account for the
   id exactly once as covered (`remediation_examples.json`), excluded
   (`remediation_exclusions.json`), or positive (`POSITIVE` in
   `audit/lib/rules/metadata.py`) — an exact-accounting test fails otherwise.
   Add positive **and** negative corpus samples
   (`TestRuleCorpus.CORPUS` in `tests/test_rule_corpus_samples.py`;
   `./scripts/check_rule_corpus.py --strict` is 100% for new rules). A
   `confirmed` default also needs an allowlist entry in
   `tests/test_confidence_integrity.py` (locally-authoritative evidence only).
3. If the match snippet can contain a secret value, add the id to
   `REDACT_RULES` in `audit/lib/rules/secrets_rules.py` (plus a sample in
   `test_every_redact_rule_masks_secret_values`, whose map must equal
   `REDACT_RULES` exactly); if the rule reports a *strength*, add it to
   `POSITIVE` in `audit/lib/rules/metadata.py` with severity `info`.  A
   *new secret shape* also needs a pattern in `common._redact_patterns`
   (never a report-template change) — token shapes keep their prefix so the
   report says which credential leaked (`ghp_[REDACTED]`), never the value.
4. Manifest/resource rules: `MANIFEST_RULES` in `rules_manifest.py` is pure
   data; the payload extraction and decision live in `static_manifest.py:
   manifest_findings()`. Adding a rule means editing both.  **Every id passed
   to `_mk()` must exist in `MANIFEST_RULES`** — `MANIFEST-PINNING` was
   missing for a long time and any app with a `pin-set` crashed the whole
   `static` stage with `KeyError`.  The payload for `<paths>` FileProvider
   configuration lives in `static_manifest._paths_findings()` and is emitted from
   `analyse_apk` (like the framework rule), not from `manifest_findings`.
5. `static.analyse_apk()` additionally emits `MANIFEST-FRAMEWORK` from
   `static.detect_framework(ap)` — pure `info`, MASVS-RESILIENCE-1, naming a
   Flutter/React Native/Cordova/Capacitor/Unity/Xamarin runtime plus the
   markers it was seen in (`assets/flutter_assets`, `index.android.bundle`,
   `lib/<abi>/libflutter.so`, ...). It is deliberately *not* raised from
   `manifest_findings()`, whose 3-arg signature direct callers depend on, and
   fires only for opaque runtimes: a plain app that merely bundles a JNI `.so`
   is `native`, not opaque. The fingerprint is written to `static.json` *and*
   `inventory.json` (report reads inventory first, then static.json) so it
   survives `clean`. It is a coverage statement, not a control — do not add it
   to `report.POSITIVE_IDS`.
6. Rules that should stay quiet on library code need a `SKIP_PACKAGES` hit
   (`audit/lib/rules/metadata.py`, re-exported as `rules_code.SKIP_PACKAGES`)
   or `scan.skip_thirdparty_paths` in config.
   Both `.java` and `.kt` are scanned (a `*.java` glob also matches `.kt`).

## Runtime gotchas that will bite

- jadx exits non-zero even on success — `static_decode.decompile()` (re-exported
  as `static.decompile()`) judges success by
  whether `sources/**/*.java` exist. Do not "fix" that exit-code handling.
- The inventory and static stages gate the whole APK archive before any work:
  above `scan.max_apk_bytes` (default 100 MiB, mirrored in both config
  surfaces) inventory records `size_warnings` in `inventory.json` and static
  warns; `scan.max_apk_bytes_strict: true` refuses via `StageUnavailable`
  before apktool/jadx run (the pipeline records that as `not_run`, not
  `error`). The gate helper is `static_decode.apk_size_gate()`; static calls
  it in `_analyse_apk_impl` before `workdir_for`, inventory after recording
  `size_bytes`. Plain APK inputs only — `.aab` inputs are not gated (their
  extraction carries its own caps), and this cap is unrelated to the
  plugin-scoped `analyzers.syft.max_apk_bytes`.
- `static.analyse_apk()` may run twice (once to learn the package from the
  decoded manifest) and **moves** `apktool/` output from
  `work/<apk-stem>/` to `work/<package-slug>/`, deleting the stem dir. Stages
  resolve the directory through `common.workdir_for()` (marker file `apk.path`
  + inventory lookup), so always call that, never build paths by hand.
- Frida 17 no longer auto-injects the `Java` bridge: `dynamic.load_scripts()`
  concatenates, in order, `_util.js` → `globalThis.__SEC = <opts>` →
  `frida_tools/bridges/java.js` → hook scripts → `__boot()`. Options must come
  before the hooks (they read `__SEC` at load time) and `__boot()` must run
  last. Reordering silently disables `--spoof/--hide-root/--unpin`.
- Hook scripts communicate only through `_util.js`'s `__send()`; turning raw
  events into findings is `dynamic._collect_keys()`. On Android 15 frida lists
  processes by app *label*, so `dynamic.run()` polls `adb shell pidof <pkg>`
  after spawn and inspects `adb shell ps` for companion/WebView processes. When
  `config.json: dynamic.enable_child_gating` is `true` (default `false` — on Android 15 emulators the `child-added` attach wedges
  frida-server's dispatcher for isolated renderers *and* app-uid forks, freezing the target; enable only on proven host+image pairs,
  and even then sandboxed renderers are resumed uninstrumented instead of attached), `dynamic.run()` enables
  Frida `child-added` gating and attaches child PIDs (falling back gracefully to
  discrete process-discovery checkpoints — post-launch, post-exercise, pre-detach — when the Frida target/session does not support child gating,
  while always resuming failed child-attach PIDs so the app never deadlocks);
  any uninstrumented child, Zygote-forked `:remote` / `sandboxed_process`, or
  post-spawn PID is recorded in `dynamic/findings.json` (`process_coverage`) and
  surfaced as an explicit `DYN-COVERAGE-GAP` (`uninstrumented_child_process`)
  instead of failing silently. `--no-clear` (or `dynamic.clear_data: false`)
  skips `pm clear` and keeps the app installed across runs even when
  `uninstall_after: true`. `--exercise [none|components|ui|full]` (or
  `dynamic.exercise`) runs the bounded, package-confined component & UI
  exerciser after `07_ipc`'s 2.5s settle (round-robin across exported activities/deeplinks/broadcasts, clamped to hard upper caps 200/100/500 and a 120s interactive TTY deadline; both `--no-clear` and `--exercise` are Android-only and logged/ignored on `--platform ios`) and records `exercise_coverage` in
  `dynamic/findings.json` (surfaced via `coverage.py`, `report.py`, and §1.1 / JSON).
- Emulator headless boots need `-gpu host` (headless with this toolkit's
  `-gpu guest` renderer — the emulator's own default mode is `auto` —
  SIGSEGVs this QEMU build; windowed boots work either way);
  AVDs `Root` (userdebug, `adb root`) and `Default` (root-detecting
  apps) per `config.json: device`.
- `zap.sh` runs in `safe` mode; passive scanning is enabled separately by
  `zap.config_passive()`. ZAP has no real "passive" mode — don't rely on
  config modes alone.
- ZAP 2.17's `-port` (`zap.port`, default `8090`) binds `mainProxy` in
  `API_AND_PROXY` mode (serving both API and HTTP/HTTPS proxy on one port).
  `zap.proxy_port` defaults to `zap.port` (`8090`, and tracks `zap.port`
  overrides when omitted); only when `zap.proxy_port != zap.port` does
  `zap.start()` configure a secondary proxy-only listener via
  `network.localServers.servers.server(0)` / `addLocalServer`. `dynamic --proxy`
  verifies `zap.proxy_port` reachability before spawning and restores/clears
  device `http_proxy` in `finally`.
- `mobsf.py` owns the container, not just the API: `_api_key()` resolves
  `MOBSF_API_KEY` (env/.env) → the generated `mobsf.data_dir/api-key` (0600,
  git-ignored) that `start()` writes, because the stage runs in a different
  process than `start`.  The same key is passed
  to the container via a 0600 `--env-file` (a single `MOBSF_API_KEY=…` line,
  deleted once `docker run` returns) — never `-e` on the argv, which would
  expose it in the process table (MobSF prefers the env var over a
  `~/.Mobsf/secret` file), so a hand-made container without that env yields a
  permanent 401 —
  the code reports it with a `docker rm -f` + restart hint instead of looping.
  Container is published loopback-only; `startup_timeout_sec` (180s) governs
  the readiness wait; `mount_data_dir` is opt-in because the container runs as
  uid 9901 and cannot write a host-owned bind mount.  `mobsf.image_digest`
  (digest-pinned by default in both config surfaces; an empty value runs the
  floating tag) pins the engine: only `sha256:<64 lowercase hex digits>` is
  usable (bare hex is prefixed; anything else is malformed — `start()` refuses
  with a reason, `status`/`preflight` name it, and the floating warning keeps
  firing so a typo cannot hide the problem).  When set, `start()` runs
  `<repo>@<digest>` with the floating tag dropped (`mobsf.image_ref()`; a
  registry `host:port` prefix is never mistaken for a tag), stamps the
  container `secaudit.image_ref=<ref>` and recreates an existing container
  whose stamp is missing or stale — setting/changing the pin recreates once.
  `status`/`preflight` warn while no digest is configured, and the stage
  records best-effort engine facts (the reference the container was created
  from — container truth via `.Config.Image`, with a warning when it
  disagrees with the configured reference — plus the container image ID;
  MobSF has no version endpoint and the image no version label, so the image
  ID is the version anchor) into the mobsf `run_manifest.json` entry's
  `tool_versions` — ok markers only, never on `error`/`not_run`, so an
  unscanned target claims no engine.
- Unwritable `work/`/`reports/` silently fall back to `/tmp/secaudit/…`
  (`common.work_dir()`), copying existing contents once.

## Config, secrets and honesty rules

- `audit/config.json` must stay free of API keys and machine-specific absolute
  paths; credentials come only from `.env` (git-ignored, template
  `.env.example`) or the environment, where existing env vars win.
- The config surface is duplicated **on purpose**: `audit/config.json` is the
  documented file and `default_config()` in `lib/common/config.py` is what a
  missing/unreadable file falls back to. Keep the two in step —
  `scripts/check_config_defaults.py` (CI + `tests/test_config_defaults.py`)
  fails on a key present on only one side, an undocumented value difference, or
  a recorded divergence that stopped differing. Deliberate divergences belong in
  that script's `INTENTIONAL_DIVERGENCES` table **with a reason**.
- Provenance pins are fail-closed, not advisory. The analyzer sidecar is
  pinned twice: `Dockerfile.analyzers` pins its base image by digest
  (`ARG BASE_IMAGE_DIGEST`; every `FROM` is `tag@sha256:…`), and
  `plugins.container_image_digest` pins the built image's ID —
  `_resolve_analyzer_container()` in `lib/common/tools.py` refuses the
  container route on a mismatched or malformed pin (loud warning, never a
  silent float) and warns once per run while an unpinned sidecar is used.
  Container-routed plugin runs record `analyzer_container` +
  `analyzer_container_id` in the artefact's `tool_versions`; adapters build
  that record with `C.provenance_tool_versions()` (empty versions are
  omitted — absence reads as "not measured"). `audit/toolchain.json` may
  list `"mirrors"`; `fetch_tools.py --mirror/--url/--archive` all verify
  against the same pinned `sha256`, so a secondary copy restores the
  toolchain but can never redefine it. `requirements-hashes.txt` mirrors
  `constraints.txt` pin-for-pin with artifact SHA-256s — regenerate both
  together monthly (`scripts/build_wheelhouse.py`, `tests/test_wheelhouse.py`
  fails on pin drift).
- Every text that reaches a report passes through `common.redact()` (and
  `report_render.redact_finding()` deep-redacts finding fields regardless of
  `rule_id`). New secret-shaped patterns belong in `common._redact_patterns`,
  never in the report templates. `REDACT_RULES`
  (`audit/lib/rules/secrets_rules.py`, re-exported by the `rules_code`
  facade) is the documented convention for rules whose matches can carry
  secrets; unit tests keep
  `*SECRET*`-named rules registered (`test_secret_shaped_rules_are_registered_for_redaction`)
  and verify rule-representative value masking across rendered finding fields
  for every `REDACT_RULES` entry (`test_every_redact_rule_masks_secret_values`).
- Confidence vocabulary is fixed: `confirmed | likely | potential`; heuristic
  matches (e.g. a key outside Keystore) must not be promoted to `confirmed`.
- ZAP alerts enter through `schema.from_zap()` only: the textual risk label
  (`Informational/Low/Medium/High`, or the numeric `0…3` codes) maps to
  severity there, an unknown spelling becomes `medium` + a note (never a silent
  demotion to `low`), and the alert name selects its MASVS control from
  `schema.ZAP_MASVS_KEYWORDS`. Never re-introduce a hardcoded
  `MASVS-NETWORK-1`/`low` default.
- MobSF `good`/`secure` rows are positive controls (`positive: True`), not
  informational defects; keep them out of `_is_positive` negative handling.
- Arbitration-`refuted_by_observation` findings are reported but never scored
  and never `--fail-on`-eligible; `_compute_score_breakdown` and `run()`'s
  `eligible` list both exclude them so the score agrees with §1/SUMMARY.
- Evidence is redacted exactly once, by the canonical adapter at load time
  (that is what `finding_id` hashes, so the id stays content-derived); the
  report stage scores/partitions the loader's list directly and every renderer
  redacts independently. Do not add a second `redact_finding` pass above
  `_score`/`explain_score` — the score-time dedupe keys on evidence, and a
  twice-redacted list can collapse findings the loader kept apart.
- Cross-engine duplicates are canonicalised via `report.DEDUPE_ALIASES`
  (e.g. `mobsf-android_aes_ecb → CRYPTO-ECB`; alias lookup is case-insensitive)
  before scoring; the risk score
  uses per-severity caps so repetition cannot saturate it.
- Environment gates (all opt-in, none default-on): `SECAUDIT_EXPERIMENTAL=1`
  unlocks `ai.enabled: true` (strict boolean or `"1"/"true"/"yes"/"on"`;
  non-bool truthy values stay off) and the `"experimental": true` plugin manifests (flowdroid, capa, ghidra)
  on top of their config keys; `SECAUDIT_AI_REMOTE=1` plus
  `plugins.ai.allow_remote: true` unlocks a remote AI triage endpoint (HTTPS,
  loopback excepted, TLS always verified); `SECAUDIT_LOG_TS=1` prepends
  timestamps to structured log lines; `SECAUDIT_SMOKE=1` enables the fixture
  smoke tests; `SECAUDIT_PLUGIN_ISOLATED=1` (set by the host, not by an
  operator) blocks `.env` reloading in plugin children.
- Run-to-run comparison for CI: `scripts/compare_runs.py CURRENT.json PREVIOUS.json
  [--out diff.json] [--fail-on-regressed] [--summary-out FILE]` exits `0` clean
  (or when `--fail-on-regressed` is not passed), `3` on new/worsened findings
  with `--fail-on-regressed`, `2` on unusable input; `report`/`all --compare`
  write the same diff to `reports/<slug>-compare.json`.
- Phase-over-phase operational drift (stage statuses/durations/finding counts
  over the four fixtures) is observed by `scripts/observe_snapshot.py` against
  the committed `tests/observe/baseline.json` (`--check` exits `3` on
  regression, `2` on unusable input — including a baseline whose
  `schema_version` differs). Capture resets fixture state first and needs the
  environment up (tools fetched, MobSF container running): `clean` deliberately
  preserves the per-stage `*.status.json` markers and `dynamic/`,
  `run_manifest.json` is synthesized from those markers when absent, and the
  report stage re-renders preserved dynamic findings — the documented capture
  clears all three so the baseline describes exactly one `all` invocation.
  Durations are host-relative: after changing host or toolchain, re-capture
  before running `--check` — comparing artifacts from another environment
  against the committed baseline is meaningless (README → Continuous
  assessment). `--perf` adds the performance baseline to the same file's
  `perf` key: median per-stage wall-clock over three cold `all --apk` runs
  per fixture (run-major order) with a UTC timestamp and host-class note;
  budgets are the enforcement ceiling, the perf medians are the observation
  floor and never a gate — `--check` validates only their shape.  The
  work-tree reset cannot clear MobSF's server-side scan cache, so the perf
  `mobsf` medians are cached re-scans of a previously uploaded APK (the cold
  MobSF cost is the snapshot's `mobsf` row); the duration gate therefore
  floors `mobsf` at 30s, so a cache-warm baseline cannot turn the first
  cold scan after a container recreate into a false regression.  The reset
  must drop `dynamic/` or preserved dynamic findings leak into the counts.
- Family performance distributions (five cold + five warm runs per app) are
  measured by `scripts/perf_capture.py` against the plan in
  `tests/performance/manifest.json`; the committed
  `tests/performance/baseline.json` carries p50/p95/max, process-tree RSS and
  target-work-directory disk per stage and mode next to the host/toolchain
  identity.
  Non-obvious: the gate refuses to compare when identity, iteration counts or
  the manifest digest differ (exit 2, re-capture — never a false regression);
  a family without a measured baseline is "not armed" (exit 0, a named note —
  no invented numbers); a new stage `timeout` always blocks (exit 3); the p95
  fraction is *proposed*, recorded inside the baseline it compares; cold/warm
  (and therefore MobSF's cache-hit caveat) never mix; capture mode reuses the
  four-fixture reset via `observe_snapshot`, so the same `clean`-preserves-
  markers gotcha applies. The scheduled `perf-snapshot` workflow runs the
  fresh snapshots and the gate on the fixed `perf`-labelled runner (RUNBOOK
  §11) and never on push/PR.

## Security boundaries

- Treat all APK-derived data as untrusted (manifest, dex, smali, decompiled
  source, XML resources, `.so`, tool output). Never execute an APK or an
  extracted executable on the host — dynamic analysis runs only on the
  configured emulator or an explicitly authorized test device.
- Never send APKs, extracted source, credentials, or scan artifacts to
  external services unless explicitly configured and authorized; MobSF and
  ZAP stay loopback-only.
- Never disable TLS verification, expose API keys in command-line output,
  logs, or reports, or weaken authentication, redaction, or network isolation
  to make tests pass.
- Fixtures and tests use synthetic credentials only — never commit real keys,
  tokens, signing credentials, or customer APKs.

## Fixture / end-to-end smoke test

Synthetic test fixtures live under `apks/` and are built by
`audit/fixtures/build_testapk.sh [vuln|clean|v1only|obfuscated|all]` (aapt2 + d8 + apksigner, no gradle):
- `apks/sec-fixture-vuln.apk`: deliberately vulnerable APK exercising core rule detections.
  `./sec-audit all` against it produces critical/high findings and a critical score.
- `apks/sec-fixture-clean.apk`: well-written baseline APK verifying scanner precision
  and absence of high/critical alerts on clean patterns.
- `apks/sec-fixture-v1only.apk`: the vulnerable sources rebuilt with targetSdk 29, bundled
  JNI libraries and pre-compiled Kotlin classes, signed with the legacy v1 (JAR) scheme
  only — exercises `MANIFEST-V1-ONLY-SIGNING` and the native `.so` rules.
- `apks/sec-fixture-obfuscated.apk`: the vulnerable sources with a corrupted DEX signature,
  so jadx yields no sources and the apktool smali fallback must carry code coverage
  (`TestObfuscatedFixtureSmoke` asserts smali findings appear).
Build tools, platform jar (`platforms/android-*/android.jar`), and JDK (`javac`, `keytool`)
are resolved dynamically from the environment (`ANDROID_HOME`, `JAVA_HOME`, `PATH`), with a
shared debug keystore (`audit/fixtures/debug.keystore`) ensuring reproducible builds.
Analyst volume and precision summaries can be inspected with `./scripts/precision_report.py`.

## Before you call a task done

- Inspect the relevant code and tests before changing anything; make minimal,
  focused changes over refactoring.
- Add/update tests for changed behavior; run targeted tests, then the full
  suite after any change under `audit/`; run the smoke tests when detection
  rules, APK parsing, reporting, or stage integration change.
- Report which files changed and what they do; state the tests you actually
  ran and their results, and disclose anything skipped or not runnable.
- Never claim a test passed that wasn't executed, a stage complete when it
  failed, a finding `confirmed` without sufficient evidence, or coverage
  complete when required stages were skipped.

## Style

`from __future__ import annotations` in every module; relative imports
(`from . import common as C`); 4-space indent; module/function docstrings. No
formatter or linter is configured — match the surrounding file.
