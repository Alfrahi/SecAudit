# Onboarding — second-maintainer guide

The distilled guide for a second maintainer picking the project up: how to
stand the environment up, the rules the tree enforces, what to run before
calling work done, and where the deeper documentation lives. It links rather
than duplicates — `audit/README.md` is the product/tooling reference,
`RUNBOOK.md` records the host-dependent environment, `AGENTS.md` carries
agent-facing gotchas, [docs/adr/](adr/) records the architecture decisions,
and [docs/SECURITY-POSTURE.md](SECURITY-POSTURE.md) tracks the toolkit's own
risk register.

Suggested reading order: this file → `audit/README.md` (skim the Contents) →
`RUNBOOK.md` → `AGENTS.md` → the ADRs.

## 1. What this repository is

SecAudit is a defensive, client-side security analysis toolkit for Android
(`.apk`/`.aab`) and iOS (`.ipa`) apps, built on OWASP MASVS v2 / MASTG. One
pipeline serves both platforms: `inventory → static → apkid → sca → sbom →
osv_scanner → (optional plugins) → mobsf → dynamic → report`, where the
Frida `dynamic` stage is opt-in (`all --with-dynamic`) and a passive-only
ZAP proxy can front it. Everything runs locally by default — no app data,
extracted source, or scan artefact is sent to a third party, and the
services the toolkit itself spawns bind loopback only (the exceptions are
explicit opt-ins: the remote AI triage endpoint and online OSV queries,
both off by default). The honesty architecture (ADR-0004) governs what the
reports are allowed to claim.

```bash
./sec-audit preflight               # verify the environment
./sec-audit all --apk apks/sec-fixture-vuln.apk
./sec-audit report --fail-on high   # gate on severity
```

## 2. Bootstrap a working environment (first hour)

Host prerequisites (JDK 21 via `JAVA_HOME`, Android SDK + emulator, Docker,
optionally `unshare`) are tabulated in RUNBOOK §1; the known-good versions
recorded on this project's reference host are in RUNBOOK §2. The bring-up
itself is these six commands (compare README §Quick start and RUNBOOK §5,
which list their own, longer sequences):

```bash
python3 -m venv .venv                                  # Python >= 3.11
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
python3 scripts/fetch_tools.py                         # install tools/ (pinned, digest-verified)
cp .env.example .env                                   # $EDITOR .env — service keys, NVD key
./sec-audit preflight
./sec-audit start mobsf                                # create/start the MobSF container
```

What "working" looks like:

- On a fully provisioned host `preflight` reports 18/18 PASS (RUNBOOK §2). A
  fresh clone on an already-provisioned machine reports a different shape
  (14/18) — the per-checkout services and the emulator are expected to fail
  until pointed at; RUNBOOK §10 explains every expected FAIL.
- `./sec-audit all --apk apks/sec-fixture-vuln.apk` exits 0 and yields
  critical/high detections; the clean fixture yields none. `sca` on the
  fixtures records `partial` (a DEX-only app has no package identifiers) —
  that is the documented honest state, not an error.
- The emulator is a known trap: headless boots need `-gpu host` (RUNBOOK §4).

## 3. Working conventions — the invariants

These are the rules the tree (and its tests) enforce. Violating any of them
fails CI or breaks the project's guarantees.

1. **Interpreter discipline.** Drive everything through the `./sec-audit`
   wrapper (it execs `.venv/bin/python audit/audit.py`); never run pipeline
   commands with bare `python3` — `frida`, `frida_tools` and `requests` exist
   only in the venv. The one documented exception is
   `python3 scripts/fetch_tools.py`, which by design runs before the
   venv-based pipeline exists.
2. **`tools/` is untracked and untouchable.** Install it only with
   `python3 scripts/fetch_tools.py` (digest-pinned in `audit/toolchain.json`,
   SHA-256-verified, fail-closed). Never hand-edit fetched tools, never
   re-vendor, never "clean" them; upgrades go through the documented
   rebuild-archive → release → digest-bump flow (README §Tools).
3. **Generated and sensitive paths never enter git.** `reports/`, `work/`,
   `.env`, and real target APKs are git-ignored. `apks/` tracks exactly the
   four synthetic fixtures plus the `.idsig` sidecars of three of them (a
   whitelist in `.gitignore`; the v1-only fixture has none). A working
   checkout may also hold git-ignored real client APKs — never commit, upload,
   or scan those without explicit authorization, and pass an explicit fixture
   `--apk` when validating an environment.
4. **Keep the tree green.** `ruff check .`, `.venv/bin/python -m mypy` over
   the pinned correctness core, and the full suite
   (`.venv/bin/python -m pytest -q`) must pass. CI carries no
   `continue-on-error` step anywhere — a test pins its absence; never add one.
5. **Workflow hygiene.** Every `uses:` in every workflow stays 40-hex
   SHA-pinned with a `# vX.Y.Z` comment, and every job keeps least-privilege
   `permissions:` (typically `contents: read`). If a change trips a pin in
   `tests/test_lint_config.py`, update that pin deliberately in the same
   change and say why in the commit body.
6. **Config keys are mirrored on purpose.** A new key must exist in BOTH
   `audit/config.json` and `default_config()` in
   `audit/lib/common/config.py`; `scripts/check_config_defaults.py` (run by
   CI) fails on drift in either direction.
7. **Suite-count discipline.** Adding or removing tests means updating the
   "N passed, M skipped" strings in `audit/README.md` AND `AGENTS.md` (a test
   measures the real suite and compares). Introducing a NEW opt-in skip-gate
   environment variable means extending `_baseline_skip_count` in
   `tests/_suite_meta.py`, or the count math breaks.
8. **Security rules that never bend.** Never disable TLS verification; never
   weaken redaction, authentication, or network isolation; never echo secret
   values into logs, reports, commands, or commit messages. Fixtures and
   tests use synthetic credentials only.
9. **How changes land.** Work as a staged diff and stop — the maintainer
   reviews the staged change and commits it manually. Never run `git commit`,
   `git push`, or any branch/release/tag command from a working session;
   stage exactly the files the change touched. (Cutting a release is the
   maintainer's own manual procedure — see §5.)
10. **Repository artifacts stand on their own.** Internal working notes,
    roadmap files, and tracking labels live outside the repository and are
    never copied into code, docs, tests, or commit messages; comments and
    documentation describe the actual technical behaviour on its own terms.
11. **Keep the posture register current.** When a change affects a row of
    [docs/SECURITY-POSTURE.md](SECURITY-POSTURE.md), update that row in the
    same change.

## 4. Verification battery (run after every change)

```bash
.venv/bin/ruff check .
.venv/bin/python -m mypy
.venv/bin/python -m pytest -q                                   # full suite (update doc counts!)
SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke         # stages/rules/fixtures/reporting changed
.venv/bin/python scripts/check_config_defaults.py               # config keys changed
.venv/bin/python scripts/check_rule_corpus.py                   # rules changed
.venv/bin/python scripts/check_rule_regex.py                    # rule regexes changed (CI lint job, blocking)
.venv/bin/python scripts/regen_golden_reports.py --check        # rendering/scoring changed
.venv/bin/python -m pytest -q tests/test_lint_config.py         # workflows/docs/pins changed
```

Run what applies; when detection rules, APK parsing, reporting, or stage
integration change, also run the fixture smoke tests. The suite touches no
device and no network, but it is **not** tool-free — a checkout that has not
run `python3 scripts/fetch_tools.py` is not assumed green (README §Tests).

## 5. Release procedure

Releases are cut from `main` as CalVer-style tags named `vYYYY.M.P`
(README §Releases):

1. Gate set green on the tagged commit: the fast suite, `ruff check .`, `mypy`
   over the correctness core, `scripts/check_rule_regex.py`,
   `scripts/check_config_defaults.py`,
   `scripts/check_rule_corpus.py`, and
   `scripts/regen_golden_reports.py --check`. Record the results in
   `CHANGELOG.md` (grouped by month and conventional prefix) and in the tag
   message.
2. Tag `vYYYY.M.P`. Tags are GPG-signed when a signing key is configured
   (annotated otherwise) and are never pushed automatically — pushing a tag is
   an explicit maintainer action.
3. If the toolchain changed: rebuild the archive from a cleanly fetched tree,
   attach it to the release, and bump `audit/toolchain.json` in the same
   change; re-run the golden/canary gates and the fixture smoke tests. The
   full procedure, including the drift gates, is in README §Tools.
4. Record environment/maintenance actions (host baselines, drills) in
   RUNBOOK so the next operator inherits them.

## 6. Device-smoke acceptance trail

The dynamic stage is only as trustworthy as its host pair (emulator image ×
frida-server). Before trusting a pair — and before the nightly self-hosted
device workflow is considered healthy — the recorded acceptance trail
(RUNBOOK §7/§9) is:

- the device smoke
  (`.venv/bin/python -m pytest -q -k TestDeviceSmoke --requires-device`) green
  **twice consecutively** on the target host;
- one bounded full-pipeline run with dynamic,
  `./sec-audit all --with-dynamic --duration 30 --apk apks/sec-fixture-vuln.apk`,
  exiting 0;
- CI artifacts from that runner stay fixture-scoped (the workflow's upload
  paths are pinned to the synthetic fixture package prefix), the workflow is
  never push-gated, and no step reads a GitHub secret.

A red device smoke with the known signature (few detections, WebView silence)
is documented in RUNBOOK §7 — check `dynamic/findings.json` for
`DYN-COVERAGE-GAP` entries before suspecting the pipeline.

## 7. Recurring rhythms

| Cadence | What | Where |
|---|---|---|
| Weekly (automatic) | `pip-audit` advisory scan over the pins + the transitive lock; gitleaks full-history scan; parser mutation campaign; performance snapshot capture | `.github/workflows/pip-audit.yml`, `ci.yml` `gitleaks_history`, `mutation-campaign.yml`, `perf-snapshot.yml` |
| Monthly | Process the Dependabot batch (a requirements bump must carry the matching `pyproject.toml` bump) and regenerate `constraints.txt` in the same merge — including the lowest-supported-interpreter resolution check | RUNBOOK, "Monthly dependency review" |
| After every host/toolchain change | Re-capture the observation (and optionally perf) baselines, then `scripts/observe_snapshot.py --check` | README, differential-regression / observation-snapshot sections |
| After major bring-up changes | Re-run the fresh-clone drill | RUNBOOK §10 |
| Continuous | Update [docs/SECURITY-POSTURE.md](SECURITY-POSTURE.md) rows as fixes land | this guide, invariant 11 |

## 8. Where things live (doc map)

| Question | Answer in |
|---|---|
| What does a stage do; what artefacts does it write? | `audit/README.md` §Stage reference |
| How do I add a detection rule? | [docs/RULE-AUTHORING.md](RULE-AUTHORING.md) (full workflow); `audit/README.md` §Adding a rule; `AGENTS.md` §Adding or changing a detection rule |
| Why is `tools/` fetched, and how do I upgrade it? | [ADR-0001](adr/0001-toolchain-distributed-as-a-digest-pinned-release-archive.md); `audit/README.md` §Tools (drift gates + upgrade procedure) |
| Why are analyzers subprocess-isolated; what enforces the local-only posture? | [ADR-0002](adr/0002-local-only-posture-and-subprocess-plugin-boundary.md); `audit/README.md` (plugin sections) |
| What can the reports claim, and why? | [ADR-0004](adr/0004-honesty-architecture-arbitration-coverage-scoring-bounds.md); `audit/README.md` §Confidence & honesty policy |
| What are the host's prerequisites and known-good versions? | RUNBOOK §1–§2 |
| The emulator SIGSEGVs at boot / device smoke is red | RUNBOOK §4, §7–§8 |
| How does the nightly device workflow stay safe? | RUNBOOK §9; `.github/workflows/device-smoke.yml` header |
| What is the current security posture and its open items? | [docs/SECURITY-POSTURE.md](SECURITY-POSTURE.md) |
| What gotcha will bite an automated agent? | `AGENTS.md` |
| Symptom → fix lookup | `audit/README.md` §Troubleshooting; RUNBOOK §8 |
