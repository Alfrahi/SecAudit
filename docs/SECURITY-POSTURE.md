# Security posture register

A living register of the toolkit's own security posture: one row per risk
area, named by its technical issue, with the file/symbol evidence, a severity,
and a status that moves as fixes land. This is the single place posture is
tracked; each row stands on its own technical description.

Scope: the **toolkit itself** — not the apps under audit. Security issues in
an analysed app belong in the report the pipeline produces for it; disclosure
rules for the toolkit live in [.github/SECURITY.md](../.github/SECURITY.md).

**Status vocabulary**

- **Mitigated** — the fix or control is in place and covered by tests,
  settings, or a recorded procedure.
- **Partially mitigated** — the main exposure is closed; named residual work
  remains (spelled out in the row).
- **Open** — known and deliberately tracked; not yet addressed.
- **Monitoring** — no single fix; a recurring process keeps the risk bounded.

**How to update**: when a posture-relevant change lands, update the row's
status and evidence in the same change, and name the technical issue (never a
tracking label) if a new row is needed. Severities are the maintainer's
judgement of impact if the row's issue were exploited or, for process rows, of
the damage its failure would cause.

| Risk area | Technical issue | Evidence (file / symbol) | Severity | Status |
|---|---|---|---|---|
| Device command injection | APK-derived package/component/URI strings reach adb `shell` command lines, which the device shell interprets after adb joins them with spaces | `audit/lib/device.py` `pkg_installed()`/`clear_data()`, `audit/lib/dynamic/session.py`, `audit/lib/dynamic/run.py`, `audit/lib/objection_plugin.py` — every such token passes through `shlex.quote()` (as `audit/lib/dynamic/exercise.py` already did); command-construction tests cover hostile package names | High | Mitigated |
| Child-process credential leakage | Non-plugin children (JVM analyzers, adb, docker) inherited the full process environment, including `.env` credentials | `audit/lib/common/exec.py` `run()` default merge strips credential-shaped variables (`is_credential_env_key()`); plugin children keep the `child_env()` allowlist | Medium | Mitigated |
| Secrets on child argv | NVD key on the dependency-check command line; MobSF container key on `docker run -e` — both readable from the process table | `audit/lib/sca.py` `_nvd_property_file()` (0600 throwaway `--propertyfile`, deleted in `finally`); `audit/lib/mobsf.py` `_container_env_file()` (0600 `--env-file`) | Medium | Mitigated |
| Plugin network denial by convention only | A `network: denied` plugin manifest launched with full host network | `audit/lib/plugins/runner.py` `_apply_network_isolation()` — probed `unshare --net` / rootless `--user --map-root-user --net` namespace wrap under `plugins.network_isolation: auto`; per-plugin manifest opt-out; the applied posture is recorded per run, and degradation warns loudly. The container route (`--network=none`, `--cap-drop=ALL`) stays the strong guarantee | Medium | Mitigated |
| GitHub perimeter controls | Secret scanning, push protection, Dependabot alerts/fixes, and private vulnerability reporting were disabled on the now-public repository | RUNBOOK §2 (enablement record, 2026-12-17); `.github/SECURITY.md`; `.github/dependabot.yml` | Medium | Mitigated (non-provider patterns and validity checks are not offered by the current plan; branch protection is an open owner decision) |
| Plaintext service endpoints off loopback | MobSF/ZAP API keys ride plaintext HTTP with no TLS option; a non-loopback endpoint is unprotectable | `audit/lib/common/config.py` `validate_config()` loopback warnings for `mobsf.api_url`, `zap.host`, `analyzers.mitmproxy.listen_host`; loopback-only container publication in `audit/lib/mobsf.py` | Medium | Mitigated (defaults stay loopback; pointing an endpoint off loopback warns instead of failing silently) |
| Opt-in third-party egress | The local-only posture has two explicit escape hatches: the remote AI triage endpoint sends redacted Appendix-B leads off-host, and online OSV queries send package identifiers to an OSV service — either could leak more than intended if enabled carelessly | `audit/lib/ai.py` (double gate: `plugins.ai.allow_remote` + `SECAUDIT_AI_REMOTE=1`, HTTPS with TLS always verified, loopback excepted; redaction before prompt); `audit/lib/osv.py` (`sca.osv.enabled`, default `false`); both off by default | Medium | Mitigated (defaults off; enablement is a deliberate operator decision, and the AI path redacts before prompting) |
| Floating MobSF engine | The container image tag resolved to whatever the registry served at pull time | `audit/config.json` + `default_config()` `mobsf.image_digest` (`sha256:…` pin); stamp/recreate logic and engine facts in `audit/lib/mobsf.py`; a new engine is a deliberate digest bump | Medium | Mitigated |
| Unscoped CI artifact uploads | Unbounded artifact globs on the persistent self-hosted runner could sweep non-fixture (potentially client) evidence into GitHub artifacts | `.github/workflows/device-smoke.yml` — uploads scoped to the synthetic fixture package prefix, `reports/SUMMARY.md` deliberately excluded, rationale in the workflow header | Medium | Mitigated |
| Unlocked transitive dependency set | Installs resolved transitive dependencies at latest-compatible at install time | `constraints.txt` (fresh-venv freeze, monthly regeneration); `-c constraints.txt` in CI installs and the documented bring-up; `--no-deps` locked-set scan in `.github/workflows/pip-audit.yml`; pin/lock parity test `test_requirements_pins_mirror_pyproject`. The artifact-substitution residual (a same-version republish or mirror swap a name==version lock still accepts) is covered by the tracked `requirements-hashes.txt` + offline `--require-hashes` wheelhouse install built and verified by `scripts/build_wheelhouse.py` (`tests/test_wheelhouse.py`) | Medium | Mitigated (the lock goes stale by design between monthly regenerations; the parity test catches drift) |
| Analyzer sidecar as a mutable image | `plugins.container_image` is a locally built `latest` tag: a rebuild under the same tag silently changed what every container-routed analyzer executed, and nothing recorded which image ran | Build-time base digest pin in `Dockerfile.analyzers` (`ARG BASE_IMAGE_DIGEST`, every stage `FROM tag@sha256:…`); run-time image-ID pin `plugins.container_image_digest` enforced in `lib/common/tools.py` `_resolve_analyzer_container()` — mismatch or malformed pin refuses the container route loudly, unpinned use warns once per run; container-routed runs record image reference + image ID into the artefact `tool_versions` (forwarded to `run_manifest.json`) | Medium | Partially mitigated (enforcement is implemented and tested, but `plugins.container_image_digest` ships empty `""` until an operator builds the local image and populates its digest; unpinned use warns once per run) |
| Toolchain archive as a single trust anchor | The whole build depends on one release asset; losing the release (or the repository) breaks fresh bootstrap | `audit/toolchain.json` + `scripts/fetch_tools.py` (fail-closed SHA-256, HTTPS-only); CI auto-fetch; restore path exercised by the recorded fresh-clone drill (RUNBOOK §10). Secondary restore copies are first-class: manifest-listed `"mirrors"`, ad-hoc `--url`, and local `--archive` all verify against the same pinned digest — a copy can restore the toolchain but never redefine it (RUNBOOK §10 records the mirror + restore procedure) | Medium | Partially mitigated (digest-verified secondary restore paths are implemented and tested, but `audit/toolchain.json` `"mirrors"` ships empty `[]` until an off-host mirror URL is registered; an automated remote-digest monitor in the weekly supply-chain workflow also remains open) |
| External-input trust boundaries | Vulnerability reports reach the maintainer unverified; the toolchain digest pin is trusted on first use from the in-repo manifest; release tags are signed only when a signing key is configured | `.github/SECURITY.md` (private vulnerability reporting enabled); README §Releases (tag signing policy); `audit/toolchain.json` provenance (ADR-0001) | Medium | Partially mitigated (single-maintainer reality; owner-side verification steps recorded in RUNBOOK; residual accepted) |
| Test-suite environment sensitivity | Ambient `SECAUDIT_WORK_DIR`/`SECAUDIT_REPORTS_DIR` overrides took precedence over per-test config and failed the suite | `tests/conftest.py` `pytest_sessionstart`/`pytest_sessionfinish` scrub + helper behaviour test | Medium | Mitigated |
| Stale documentation facts | A wrong bundled add-on count in NOTICE misstated the distributed set | `NOTICE` — "48 add-on plugins", counting rule stated | Low | Mitigated |
| Untested capability allowlist | The per-plugin command allowlist had only transitive test coverage, so a regression could pass the suite | `tests/test_plugin_allowlists.py` (allowlist contents, consumer accept/reject paths, module surface) | Low | Mitigated |
| iOS dynamic path exercised only through mocks | The iOS dynamic driver had no real-device smoke at all | `tests/test_ios_device.py` — opt-in via `SECAUDIT_IOS_DEVICE`/`SECAUDIT_IOS_IPA`, manual only, no CI wiring; procedure in README §iOS | Low | Mitigated (a live run needs hardware; recorded when performed) |
| Line-length lint deferral | `E501` is excluded from ruff, so line length is unchecked until a format decision lands | `pyproject.toml` `[tool.ruff.lint]` deferral comment | Low | Open (deliberate deferral; re-evaluate together with a `ruff format` adoption decision) |
| Single-maintainer continuity | Operating knowledge and release authority concentrated in one person | `docs/ONBOARDING.md`, `docs/adr/`, RUNBOOK (host baseline, drills, monthly rhythms), `CHANGELOG.md`, the release procedure; fresh-clone drill (RUNBOOK §10); governance documented in [MAINTAINERS.md](../MAINTAINERS.md) and [SUPPORT.md](../SUPPORT.md) | Medium | Partially mitigated (documentation and rhythms are durable; a second maintainer has not yet bootstrapped in practice) |
| Host-relative observation baselines | Durations and counts in the committed snapshot are host-relative; cross-environment comparison is meaningless | `tests/observe/baseline.json` (re-captured with perf block, 2026-12-18); `scripts/observe_snapshot.py --check` gate; re-capture procedure in README | Low | Monitoring (re-capture after every host or toolchain change; the gate trips by design on a foreign environment) |
| Fresh-clone bootstrap unverified | The "clone and go" claim had never been proven end to end | RUNBOOK §10 (drill 2026-12-18: tokenless toolchain fetch, expected preflight shape, static + report green on the vulnerable fixture) | Low | Mitigated (re-run the drill after major bring-up changes) |
| Untrusted-input execution boundary | APK-derived executables must never run on the host | Static stages parse only (bounded decoders and extractors); dynamic analysis runs solely on the configured emulator or an explicitly authorized device (`audit/lib/dynamic/`, `audit/lib/device.py`); boundary statement in AGENTS.md — a standing control every new stage must preserve | High | Mitigated |
| Secret material in tracked files | Config surfaces, baselines, and reports must stay credential-free | `audit/config.json` carries no keys (drift-checked); `.env` git-ignored (template `.env.example`); `audit/baseline.json` identifiers only; `common.redact()` at every report boundary; gitleaks jobs with a paths-only allowlist for the deliberate synthetic content — a standing control | High | Mitigated |

## Cross-links

- Architecture decisions behind several rows: [docs/adr/](adr/) — in particular
  the toolchain trust anchor (ADR-0001), the local-only posture and plugin
  boundary (ADR-0002), and the public distribution (ADR-0003).
- Operating procedures that keep the monitoring rows bounded: RUNBOOK
  ("Monthly dependency review", §7/§9 device-smoke acceptance, §10 drill).
- The second-maintainer guide that distils those procedures:
  [docs/ONBOARDING.md](ONBOARDING.md).
