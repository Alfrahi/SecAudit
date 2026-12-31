# SecAudit — Android & iOS App Security Audit Toolkit

Defensive, **client-side** security assessment of Android apps (local shops,
e-wallets, official portals) and iOS apps (`.ipa` bundles) using OWASP
**MASVS v2 / MASTG** criteria. Both platforms share one pipeline, one report
and one set of gates — each with its own rule catalogue — and the Android-only
stages (`apkid`, `sca`) are skipped cleanly for `.ipa` targets.

Everything runs locally. **No active traffic is ever sent to any third-party
service.** ZAP runs passive-only, and dynamic testing uses apps installed on
your own emulator with test accounts you own. Server-side behaviour is never
attacked or probed.

```bash
./sec-audit preflight               # verify environment
./sec-audit all                     # full pipeline (no dynamic)
./sec-audit report                  # render reports
./sec-audit dynamic --duration 30   # Frida runtime analysis
```

## Contents

1. [Quick start](#quick-start)
2. [Repository layout](#repository-layout)
3. [Tools](#tools)
4. [Commands](#commands)
5. [Local services (MobSF container, ZAP daemon)](#local-services-mobsf-container-zap-daemon)
6. [Configuration reference](#configuration-reference)
7. [Secrets, .env and redaction](#secrets-env-and-redaction)
8. [Stage reference](#stage-reference)
9. [Static analysis](#static-analysis)
10. [Rule catalogue](#rule-catalogue)
11. [Framework fingerprinting](#framework-fingerprinting)
12. [iOS support (`.ipa`)](#ios-support-ipa)
13. [Dynamic analysis](#dynamic-analysis)
14. [Frida hook catalogue](#frida-hook-catalogue)
15. [Privacy hooks (10_privacy.js)](#privacy-hooks-10_privacyjs)
16. [Device privacy hooks (11_deviceprivacy.js)](#device-privacy-hooks-11_deviceprivacyjs)
17. [Binary & SDK triage plugin (APKiD)](#binary--sdk-triage-plugin-apkid)
18. [SCA (dependency-check)](#sca-dependency-check)
19. [SBOM export](#sbom-export)
20. [ZAP passive proxy](#zap-passive-proxy)
21. [Reports](#reports)
22. [Stage coverage](#stage-coverage)
23. [Dedupe and scoring](#dedupe-and-scoring)
24. [Evidence arbitration](#evidence-arbitration)
25. [Analyst review sidecar](#analyst-review-sidecar)
26. [Evidence bundle (`--bundle`)](#evidence-bundle-bundle)
27. [Accepted risks (baseline)](#accepted-risks-baseline)
28. [Continuous assessment (differential regression)](#continuous-assessment-differential-regression)
29. [Emulator notes](#emulator-notes)
30. [Confidence & honesty policy](#confidence--honesty-policy)
31. [Disk usage](#disk-usage)
32. [Optional AI triage (opt-in, non-authoritative)](#optional-ai-triage-opt-in-non-authoritative)
33. [Fixture apps](#fixture-apps)
34. [Parser mutation campaign](#parser-mutation-campaign)
35. [Tests](#tests)
36. [Troubleshooting](#troubleshooting)
37. [Adding a rule](#adding-a-rule)
38. [Licensing](#licensing)
39. [Releases](#releases)

Project documentation outside this README: the second-maintainer guide
([docs/ONBOARDING.md](../docs/ONBOARDING.md)), the living security-posture
register ([docs/SECURITY-POSTURE.md](../docs/SECURITY-POSTURE.md)), and the
architecture decision records ([docs/adr/](../docs/adr/)).

## Quick start

```bash
# one-time
python3 -m venv .venv                 # Python >= 3.11 (CI proves 3.11/3.12/3.13)
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
python3 scripts/fetch_tools.py  # install tools/ (pinned, SHA-256-verified)
cp .env.example .env            # add MOBSF_API_KEY / ZAP_API_KEY / NVD_API_KEY
./sec-audit preflight           # java, adb, docker, apktool, jadx, frida, AVDs, MobSF, ZAP
./sec-audit setup doctor        # non-destructive dynamic-analysis prerequisite check
./sec-audit setup env           # check .env, API key env vars, and key config entries
./sec-audit setup services      # check MobSF container and ZAP daemon reachability
./sec-audit start mobsf         # create/start the MobSF container (all settings pre-defined)

# audit
cp /path/to/target.apk apks/    # or pass --apk /path/to/target.apk
./sec-audit all                 # inventory → static → apkid → sca → sbom → mobsf → report
                                   # (optional plugins run between sbom and mobsf when enabled)
./sec-audit report --fail-on high    # gate a pipeline on severity
```

Targets: every command defaults to **all** `apks/*.apk`, `apks/*.aab`, and `apks/*.ipa` (sorted; `--platform android` filters `*.apk` + `*.aab`, `--platform ios` filters `*.ipa`); `--apk X`
restricts it to one file. `dynamic` additionally prompts for a duration (30–60s
is a good start) and defaults to 60s when stdin is not a TTY. For `.aab` targets,
SecAudit uses `tools.bundletool` (`build-apks --mode=universal`) when configured or
on `PATH`, and falls back to bounded pure-Python `base/` extraction + protobuf
`AndroidManifest.xml` parsing (`dynamic` requires `bundletool` universal APK mode).

The analyzer toolchain (apktool, jadx, dependency-check, ZAP) is **not tracked
in git** — the repository stays small and `tools/` is materialised by
`python3 scripts/fetch_tools.py` from the release archive pinned in
`audit/toolchain.json` (SHA-256-verified before extraction, fail-closed; CI
fetches it automatically). A JDK, the Android SDK/emulator and Docker come from
the host and are auto-detected (`JAVA_HOME`, `ANDROID_HOME`/`ANDROID_SDK_ROOT`,
standard SDK paths, `PATH`).

## Repository layout

```
sec-audit                    CLI wrapper (exec .venv/bin/python audit/audit.py)
LICENSE / NOTICE             Apache-2.0 for SecAudit's own code; toolchain
                             licenses + attributions itemised in NOTICE
audit/
  audit.py         CLI entry point (argparse only; stage logic lives in lib/)
  config.json      tool paths, device policy, MobSF/ZAP settings, scan/report policy
  baseline.json    accepted risks excluded from the score (no secrets)
  tool_versions.json  expected tool versions preflight compares against
  lib/            stage modules (see "Stage reference")
  lib/common/      shared helpers package (config, paths, exec, tools, log,
                   redact, stage, cache, baseline, misc); `common/__init__.py`
                   is the compatibility facade imported as `lib.common`
  lib/dynamic/     Frida driver package (facade + hooks/events/exercise/
                   session/run/common submodules)
  lib/ios/         iOS ingestion package (ipa, macho, rules_ios, analyse,
                   events, dynamic_ios) + the `__init__.py` facade
  lib/catalog/     vendored OWASP MASVS v2.1.0 / MASTG / MASWE data + rule taxonomy
  lib/plugins/    subprocess plugin host (discovery, isolation, failure contract)
  plugins/<name>/  one dir per external analyzer (plugin.json + runner.py, plus
                   per-analyzer payloads: semgrep/rules/, exodus/trackers.json,
                   androguard/_inspect.py, mitmproxy/_passive_addon.py,
                   ghidra/scripts/; BENCHMARK.md only for the gated plugins
                   that were measured)
  schemas/         vendored JSON schemas: cyclonedx-1.5, spdx-2.3 (SBOM
                   validation) + finding-v1, finding-v1.1, baseline-v2,
                   analyst-review-v1, sarif-2.1.0
  frida/           Android hooks: _util.js + 01_crypto .. 16_analytics
  frida/ios/       iOS hooks: _util_ios.js + 01_keychain, 02_network_ios,
                   03_ssl_ios, 04_auth_ios, 05_webview_ios, 06_privacy_ios
  fixtures/        synthetic vulnerable APK sources + build_testapk.sh
  data/            curated analyzer specifications (flowspec.json for the taint plugin)
  README.md        this file
apks/              drop the target APKs here
work/<package>/    per-app intermediate artefacts (apktool, jadx, findings, run_manifest.json)
work/.cache/       content-addressed static artefact cache (LRU-capped, cleared by clean)
work/index.json    APK-path -> package-slug index for O(1) workdir lookup
reports/           rendered reports (SUMMARY.md + <slug>-report.md + <slug>-findings.json,
                   plus <slug>-compare.json when --compare was used)
.frida/            cached frida-server binaries
.dependency-check-data/   OWASP dependency-check CVE cache
.mobsf/            MobSF container data
.zap/              ZAP daemon session + generated api-key (0600)
.env               git-ignored credentials (template: .env.example)
tools/             apktool, dependency-check, jadx, zap (MobSF is Docker) -
                   fetched by scripts/fetch_tools.py, not tracked in git
tests/             unittest suite (also collected by pytest); golden/ holds the
                  4 fixtures x 4 formats golden reports + their inputs, precision/
                   holds BASELINE.md, the labelled fixture JSONs and the synthetic cases,
                   quality/ holds the occurrence-level quality corpus (labels, cases,
                   frozen holdout manifest)
docs/              maintainer docs: ONBOARDING.md (second-maintainer guide),
                   SECURITY-POSTURE.md (living risk register), adr/ (decision records)
scripts/           helper CLIs (rule corpus check, rule-regex safety lint, config-defaults
                   drift check, dependency-pin parity check, golden report regen,
                   precision harness/report, baseline migration, benchmark protocol
                   for gated plugins, run-to-run comparison for CI differential
                   regression, parser mutation campaign, operational/perf snapshot
                   capture, wheelhouse build, fetch_tools.py toolchain install,
                   setup_analyzers.sh)
Dockerfile        all-in-one container image (toolkit + tools; see RUNBOOK §12)
Dockerfile.analyzers  reproducible container image pre-installing optional CLI analyzers
.github/            dependabot.yml (monthly pip + github-actions update streams over
                    the pinned requirements files and the SHA-pinned actions),
                    CODEOWNERS (every review request routes to the owner),
                    SECURITY.md (disclosure scope + private channel; apps under
                    audit are out of scope), workflows/ — CI (ci.yml, seven jobs:
                    test (frida syntax, rule corpus, config-defaults drift, golden
                    reports, live canary, precision harness, fast suite; Python
                    3.11/3.12/3.13 matrix), lint
                    (ruff + mypy, blocking, needs: []), coverage, smoke (the four
                    fixture smoke tests), differential (needs: test;
                    compare_runs.py diff-tool integrity + regression gate,
                    render-only golden re-render reproducibility), and two
                    gitleaks secret-scanning jobs — a push/PR commit-range scan
                    plus a weekly scheduled full-history pass (.gitleaks.toml
                    allowlists the deliberate synthetic-secret content
                    paths-only; the core jobs guard themselves out of
                    scheduled runs)) plus
                    pip-audit.yml (weekly scheduled + manual-dispatch advisory scan
                    over the pins and the constraints.txt transitive lock; never
                    push-gated), device-smoke.yml (nightly scheduled +
                    manual-dispatch device smoke + bounded dynamic run on the
                    self-hosted emulator runner, RUNBOOK §9; provisions
                    nothing, reads no secrets, never push-gated),
                    mutation-campaign.yml (weekly scheduled + manual-dispatch
                    parser mutation campaign over tests/adversarial/; never
                    push-gated), and perf-snapshot.yml (scheduled +
                    manual-dispatch performance capture on the fixed
                    perf-labelled runner, RUNBOOK §11; never push-gated)
```

`work/`, `reports/`, `.frida/`, `.mobsf/`, `apks/*` are git-ignored output; the
four synthetic fixture APKs (`sec-fixture-vuln.apk`, `sec-fixture-clean.apk`,
`sec-fixture-v1only.apk`, `sec-fixture-obfuscated.apk`) are tracked, together
with the `.idsig` sidecars of three of them — `sec-fixture-v1only.apk` was
signed with the v1 (JAR) scheme only and carries no `.idsig` in the tree.
Agents must not commit regenerated reports.

Note the work directory is named after the **package**, not the APK file:
`static.analyse_apk()` moves `work/<apk-stem>/` to `work/<package-slug>/`, deleting
the stem dir, and maintains `work/index.json` (`resolved apk.path -> slug`) for
$O(1)$ resolution in `common.workdir_for()` with automatic fallback to on-disk
markers when the index is absent or stale. Always resolve via `common.workdir_for()`,
never by hand.

## Tools

| Tool | Version | Where | Used for |
|---|---|---|---|
| apktool | 3.0.3 | `tools/apktool/apktool.jar` | manifest + resources decode |
| jadx | 1.5.6 | `tools/jadx/bin/jadx` | Java decompilation |
| OWASP dependency-check | 13.0.0 | `tools/dependency-check` | CVE matching for bundled libs |
| MobSF | digest-pinned (`config.json: mobsf.image_digest`); a new engine is a deliberate digest bump — see below | Docker `127.0.0.1:8000` | second static engine + component inventory |
| Frida | 17.26.2 | `.venv` + `.frida/frida-server` | runtime instrumentation |
| ZAP | 2.17.0 | `tools/zap/zap.sh` | **passive** traffic inspection |
| Android SDK / emulator | host | auto-detected (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, standard SDK paths) | devices |
| Docker | host | `PATH` | MobSF container |

Only apktool, jadx, dependency-check and ZAP are version-pinned: their expected
versions live in `audit/tool_versions.json`, and `preflight` compares them
against what is actually installed. The binaries themselves are **not tracked
in git**: `scripts/fetch_tools.py` installs the release archive pinned in
`audit/toolchain.json` (version, URL, SHA-256 — verified before extraction,
fail-closed), and `preflight` reports those tools missing until it has run.
To upgrade a tool: rebuild the archive, attach it to a release, update
`audit/toolchain.json` (and `tool_versions.json`) — never hand-patch `tools/`
in place (the full procedure, including the gates that catch tool-induced
drift, is in *Upgrading the fetched toolchain (drift response)* below). MobSF is **digest-pinned**: `mobsf.image_digest` records the
`sha256:…` digest the upstream `latest` tag resolved to when the pin was
adopted, so the engine in service is exactly that build. Moving to a new
MobSF build is a deliberate digest bump — measure what the tag resolves to
now and set the result in both `audit/config.json` and `default_config()`:

```bash
docker pull opensecurity/mobile-security-framework-mobsf:latest
docker image inspect --format '{{index .RepoDigests 0}}' \
    opensecurity/mobile-security-framework-mobsf
```

(the first `mobsf start` after the change recreates the container from the
new reference). A config without a usable pin runs whatever the tag resolves
to; `mobsf start`/`status` and `preflight` say so explicitly with a *floating
image* warning. The pin shape is `sha256:<64 lowercase hex digits>` (a bare
hex is accepted and prefixed; only sha256 is supported): `start` then runs
`<repo>@<digest>` with the tag
dropped, and the mobsf stage records the engine facts it resolved — the
reference the container was **created from** and the container's image ID
(`docker inspect --format '{{.Image}}|{{.Config.Image}}'`) — into
`run_manifest.json`'s mobsf entry, so a report names the exact second static
engine that produced its findings. The recorded reference is container
truth, not config: scanning against a stale container (config changed, no
`mobsf start` since) records the engine that actually ran and warns about
the disagreement. MobSF exposes no version endpoint and the image carries no version
label, so the image ID is the version anchor. Every fact is best-effort: one
that cannot be resolved right now is simply absent. A malformed digest never
silently floats: `mobsf start` refuses to start with a clear reason, and
`status`/`preflight` name the problem. The pin is enforced on the container:
it is stamped `secaudit.image_ref=<ref>` at creation, and `mobsf start`
recreates an existing container whose stamp is missing or stale (setting or
changing the digest therefore recreates the container once).

Nothing else is vendored: the optional analyzer binaries driven by
`audit/plugins/<name>/` (APKiD, semgrep, rizin, capa, Ghidra, FlowDroid,
osv-scanner, androguard, syft, r2, mitmdump, objection) are resolved from the
per-analyzer config key — usually `analyzers.<name>.binary`, but
`analyzers.apkid.bin`, `analyzers.androguard.python_bin` and FlowDroid's
`analyzers.flowdroid.jar` (launched via `java -jar`) are the exceptions —
falling back to `PATH` (and `.venv-analyzers/bin` for the Python analyzer CLIs
bootstrapped via `./scripts/setup_analyzers.sh`, or built via
`Dockerfile.analyzers`), and report an honest `unavailable` status when absent.
`tools.bundletool` is also
optional for building universal APKs from `.aab` app bundles (`aab.py`).
The pipeline never downloads or installs one.

The optional **analyzer sidecar** (`secaudit-analyzers`, built from
`Dockerfile.analyzers`, used when rizin / osv-scanner / syft are absent from
PATH) is pinned on two layers. At build time the base image is digest-pinned
(`ARG BASE_IMAGE` + `ARG BASE_IMAGE_DIGEST`; every stage's `FROM` is
`tag@sha256:…`, so a rebuild resolves byte-exact base layers or fails). At
run time `plugins.container_image_digest` pins the image ID
(`docker image inspect --format '{{.Id}}' <image>`): a rebuilt or substituted
image that no longer matches the pin is **refused** with a loud warning, a
malformed pin refuses the route the same way (a typo can never degrade into a
floating image), and an unpinned sidecar works as before but warns once per
run whenever it is actually used — set the pin to the printed image ID to
silence it deliberately. Both pin surfaces must be bumped deliberately
(rebuild → read the new ID → update `plugins.container_image_digest` in both
`audit/config.json` and `default_config()`). Whichever plugins run through
the sidecar record its identity — the image reference and the immutable
image ID — in their artefact's `tool_versions`, which the run manifest
forwards: a report can name the exact image that executed the analyzer,
just as the MobSF stage names its engine.

### Offline hash-validated dependency install (wheelhouse)

Beside the normal pinned install (`pip install -r requirements.txt -r
requirements-dev.txt -c constraints.txt`, unchanged) the repository carries
a *high-assurance* surface for offline installs:
`requirements-hashes.txt` records, for every pin of the `constraints.txt`
closure, the SHA-256 of the exact artifact it resolved to, and
`scripts/build_wheelhouse.py` builds and verifies the wheelhouse those
hashes refer to:

```bash
# once, networked — regenerate monthly together with the lock (RUNBOOK):
python scripts/build_wheelhouse.py build --dest wheelhouse

# from then on, fully offline — every artifact digest-verified by pip:
pip install --no-index --find-links wheelhouse/ \
    --require-hashes -r requirements-hashes.txt

# verify an existing wheelhouse without installing anything (offline):
python scripts/build_wheelhouse.py verify --wheelhouse wheelhouse/
```

`--require-hashes` makes pip refuse any artifact whose digest is not the
recorded one — a same-version republish or a mirror swap that a
name==version lock still accepts cannot install. `verify` fails on a
tampered or missing artifact, an unknown file in the directory, a lying
manifest, a hash-less pin, and any version drift between the hashed lock
and `constraints.txt` (the parity is also pinned by
`tests/test_wheelhouse.py`). The wheelhouse directory is git-ignored and
platform/interpreter-specific; the hashed lock is tracked like every other
pin file.

### Toolchain mirrors (secondary restore copies)

`audit/toolchain.json` may list secondary copies of the SAME pinned archive
under `"mirrors"` (`[{"label": …, "url": "https://…"}]`). The digest stays
the single trust anchor: `scripts/fetch_tools.py --mirror LABEL` (or
`--url https://…` for an ad-hoc copy, or `--archive FILE` for a local one)
verifies against the same pinned `sha256` before anything is extracted, so
a mirror can *restore* the toolchain when the primary release is gone but
can never *redefine* it. A mirror URL that is not HTTPS is refused, an
unknown mirror label fails closed, and the source flags are mutually
exclusive. Record an off-host copy of a release asset as a mirror entry
after the fresh-clone drill (RUNBOOK §10) so the restore path is tested,
not just documented.

### Upgrading the fetched toolchain (drift response)

`tools/` is never hand-patched or partially re-vendored. The only source is
the release archive pinned in `audit/toolchain.json` (`version`, `url`,
`sha256` — the digest is verified before anything is extracted, and a
mismatched digest or a non-HTTPS URL is refused); the versions the tools are
expected to report live in `audit/tool_versions.json`. `./sec-audit preflight`
compares installed against expected for all four pinned tools:

```text
[!] tool version mismatch for jadx: expected 1.5.6, detected 1.5.7
```

A mismatch **warns — it does not fail** preflight, and the pipeline keeps
running, so a tool upgrade nobody reviewed can silently change every
decompilation and decoded manifest downstream. Four gates exist to catch that
drift. Run them from the repository root:

| Gate | What it actually pins |
|---|---|
| `.venv/bin/python scripts/regen_golden_reports.py --check` | the 16 committed golden reports re-render byte-identically from the committed normalized inputs (`tests/golden/inputs/`) — the *report layer*; no decoder runs |
| `--canary` (same script) | a **live** apktool + jadx pass on `sec-fixture-vuln` derives exactly the golden findings (rule ids, severities, confidences, evidence — `finding_id` hashes the evidence) |
| `--canary-all` (same script) | the same for all four fixtures: the obfuscated fixture exercises the apktool smali fallback, the v1-only fixture the native `.so` rules |
| `.venv/bin/python scripts/precision_harness.py --strict --check-baseline` | the committed `tests/precision/BASELINE.md` (per-rule TP/FP/FN over labelled expectations) reproduces exactly |

The canaries are the drift alarm: they re-run the decoders live, while
`--check` and the precision harness read committed inputs — they only move
after goldens are regenerated. Upgrade **one tool at a time**:

1. Install the new tool version into `tools/`, replacing only that tool's
   files (e.g. unpack the new jadx release over `tools/jadx/`). Run
   `./sec-audit preflight` and confirm the new version is detected cleanly —
   if the version string changed shape, fix `tool_versions.json` before
   running the gates, or every later step trips on the spelling.
2. Run `--canary-all` and triage **every** golden diff before touching
   anything else. Two species:
   - *Decoder drift* — the same rule ids with the same severities and
     confidences, but different evidence text, snippet formatting or paths
     (jadx re-indents a snippet, apktool re-orders a resource). Because
     `finding_id` hashes the evidence, even pure formatting drift is reported
     as modified findings. This is the expected outcome of most upgrades.
   - *Genuine detection change* — findings appear or disappear. Triage rule
     by rule: a new finding is either a real catch the old decoder missed
     (keep it; update the `tests/precision/` labels if needed) or a false
     positive the new decoder introduced (fix the rule, not the golden). A
     missing finding is a decoder regression — do not regenerate goldens to
     hide it.
3. Only after reviewing the diff, regenerate the golden corpus:
   `.venv/bin/python scripts/regen_golden_reports.py --regen-golden`. This
   rewrites `tests/golden/inputs/` and all 16 reports and then verifies them;
   on an unchanged toolchain it is a byte-identical no-op. Commit the
   regenerated goldens with the tool change so the canary is green on `main`.
4. Re-run the precision harness **after** regenerating goldens (it reads the
   regenerated inputs): `.venv/bin/python scripts/precision_harness.py
   --strict --check-baseline`. If the detection set legitimately changed,
   review the rendered report and refresh the committed baseline with
   `--write-baseline` in the same change.
5. Bump the tool's version in `audit/tool_versions.json`.
6. Rebuild the archive from a **cleanly fetched** tree — never `tar` the live
   `tools/`: running the pipeline drops runtime state into it (the
   dependency-check NVD cache under `tools/dependency-check/data/`,
   `odc.log`), and an archive built from the live tree ships that state and
   grows on every refresh:

   ```bash
   rm -rf /tmp/tcbuild && mkdir -p /tmp/tcbuild
   .venv/bin/python scripts/fetch_tools.py \
       --archive secaudit-toolchain-PREV.tar.gz --dest /tmp/tcbuild
   # overlay the upgraded tool's files into /tmp/tcbuild/tools/ ...
   tar -czf secaudit-toolchain-YYYY.MM.DD.tar.gz -C /tmp/tcbuild tools
   sha256sum secaudit-toolchain-YYYY.MM.DD.tar.gz
   ```

   Archive members must be rooted at `tools/` (fetch refuses anything else);
   sanity-check with `tar -tzf secaudit-toolchain-YYYY.MM.DD.tar.gz | head`.
7. Attach the new asset to a release and bump the pin in the same change:

   ```bash
   gh release create vYYYY.M.P --title "vYYYY.M.P" --notes "…"
   gh release upload vYYYY.M.P secaudit-toolchain-YYYY.MM.DD.tar.gz
   ```

   then update `audit/toolchain.json` (`version`, `url`, `sha256`) so the new
   digest and the new asset land together — CI installs exactly this asset.
   Downloading a release asset from a private repository needs
   `SECAUDIT_TOOLCHAIN_TOKEN` (CI sets it from `secrets.GITHUB_TOKEN`).
8. Run the full suite and the fixture smoke tests —
   `.venv/bin/python -m pytest -q` and
   `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke` — then commit,
   one commit per tool (goldens, version pins, digest together).

## Commands

Global options (accepted by every sub-command): `--config PATH` (extra
config file merged over `audit/config.json`), `--work-dir DIR`,
`--reports-dir DIR`, `--strict`, `--quiet`/`-q`, `--verbose`/`-v`,
`--log-format {text,json}` (env `SECAUDIT_LOG_FORMAT`), and `--version`.
Every command also accepts `--help` for
its own flag list. Machine-local overrides (such as enabling individual
optional analyzers) belong in a git-ignored overlay file — e.g.
`config.local.json`, passed as `--config config.local.json` — never in the
tracked `audit/config.json`, whose values must keep matching the in-code
defaults (`scripts/check_config_defaults.py`).

`--strict` exits with status `2` instead of `0` **when a stage cannot run at
all** — a missing tool/binary/docker raises `StageUnavailable` (recorded
`not_run`), and an *enabled optional plugin* whose status is anything other
than `ok` / `ran_no_findings` / `not_run` (`error`, `unavailable`, `timeout`,
`denied_network`) does the same. It deliberately does **not** convert an
ordinary stage failure into a hard error: an unreachable MobSF or a failed
scan is recorded with an `error` status in `run_manifest.json` and `all`
continues. What the standalone command returns on an ordinary failure depends
on the stage *kind* (`lib/pipeline.py:run_stage` for single-target stages,
`run_batch_stage` for the batch ones):

* single-target stages (`inventory`, `static`, `sbom`, `apkid`, `plugins`)
  record the failure and exit **`0`** — the failure lives in
  `run_manifest.json`, not in the exit code;
* batch stages (`sca`, `mobsf`, `dynamic`) propagate their module's exit
  code, so a failed batch stage exits **`1`**.

Either way, gate on the outcome with `report`/`all --fail-on-coverage`
(exit `4`), which fails when a stage's result is missing or stale. Commands
that are not stages (`preflight`, `clean`) accept the flag for CLI uniformity
but ignore it. Likewise, the
container-lifecycle service forms (`mobsf start|stop|status`, `zap start`)
accept `--work-dir`/`--reports-dir` for uniformity and ignore them — they read
only the `mobsf`/`zap` config sections; `--config` and `--strict` apply there,
`zap export` honours the path overrides, and every stage does too. The
globals may be given before or after the command at any nesting depth.

### Temporary files (`<repo>/.tmp`)

At startup the CLI points `tempfile` and `TMPDIR`/`TEMP`/`TMP` at
`<repo>/.tmp` (git-ignored, mode `0700`), so scratch files from the toolkit
and its child tools land inside the checkout instead of a shared `/tmp`. An
explicit non-`/tmp` `TMPDIR` set by the operator is honoured when it is an
existing writable directory and otherwise declined. `<repo>/.tmp` itself is
created with mode `0700`; an existing directory is adopted only when it is a
directory owned by the current user carrying no group/other permission bits —
a permissive directory owned by the current user is tightened to `0700`, and
anything foreign-owned, symlinked, or otherwise unsecurable is refused
(`chmod` cannot take access away from a foreign owner). Every refusal is
reported once as a warning (`not using … as the temporary directory …`), after
which temporary files use the default system location; a configured directory
that vanishes mid-run degrades the same way instead of aborting the stage. The
pre-toolchain scripts (`fetch_tools`, `build_wheelhouse`) share the same
semantics through `scripts/_project_tmp.py`, and the test suite configures its
session through the same `lib.common.paths` implementation.

| Command | Purpose |
|---|---|
| `preflight` | Checks every tool, device, MobSF and ZAP (and compares versions against tool_versions.json) |
| `setup {doctor,env,services}` | Non-destructive dynamic prerequisites: JDK 21/SDK/emulator/Docker/Frida/MobSF/ZAP (`doctor`), `.env` and key config (`env`), service reachability (`services`) |
| `inventory [--apk X] [--platform P]` | SHA-256, signer cert, aapt badging, SDK levels (supports `.apk`, `.aab`, and `.ipa` `Info.plist`) |
| `static [--apk X] [--platform P] [--no-decompile] [--no-cache] [--include-sdk-sources] [--ios-optional-tools]` | apktool + jadx + 181 MASVS rules (Java, native `.so`, smali fallback; plus 38 manifest/resource/graph rules — 219 entries across 165 distinct ids) + component/permission graph + focused component-to-sink flow evidence + WebView trust-boundary analysis + bounded cross-platform asset/snapshot scan (supports `.apk`, `.aab`, and `.ipa` `Info.plist`/entitlements/Mach-O scan). `--ios-optional-tools` lets the iOS Mach-O analysis call the optional `rizin`/`ipsw` helpers when installed (overrides `config.json: ios.enable_optional_tools`); Android-only stages ignore it |
| `sca [--apk X] [--platform P]` | dependency-check (needs internet for the NVD feed; Android JAR/DEX) |
| `apkid [--apk X] [--platform P]` | APKiD packer/obfuscator/anti-analysis/tracker triage (optional subprocess plugin; also runs inside `all` on Android targets) |
| `plugins [--apk X] [--platform P] [--list] [--name NAME] [--skip NAME]` | List discovered optional analyzer plugins, or run them (explicit `--name` overrides `enabled: false`; `--name` and `--skip` repeatable; `.ipa` runs compatible plugins such as `osv_scanner`/`syft`/`mitmproxy`) |
| `sbom [--apk X] [--platform P]` | Export CycloneDX 1.5 + SPDX 2.3 SBOM (DEX fingerprints on Android; `Frameworks/*.framework/Info.plist`, CocoaPods, SPM on `.ipa`; also run by `all`; skip with `--skip sbom`) |
| `patch-gadget --apk X --gadget-so SO [--arch {arm64-v8a\|armeabi-v7a\|x86\|x86_64}] [--host H] [--port N] [--on-load wait\|resume] [--no-inject-smali]` | Repackage and re-sign an APK with `libfrida-gadget.so`, config JSON, `INTERNET`/`extractNativeLibs`, and launcher `<clinit>` smali loader (`gadget.py`) for non-rooted `--attach` runs. `--apk` and `--gadget-so` are **required**; `--arch` defaults to `arm64-v8a`, `--host` to `127.0.0.1`, `--port` to `27042`, `--on-load` to `wait` |
| `verify --apk X --finding-id ID --state {verified,refuted,needs-review} [--exploitability {proven,likely,unknown,not-applicable}] [--reason TEXT] [--by NAME] [--entity TEXT] [--rule-id ID]` | Record a manual verification decision in `work/<slug>/verification.json` (merged at report load when `report.verification_enabled`) |
| `suppress {add,remove,list,validate} [--file PATH] …` | Manage accepted-risk suppressions in `baseline.json` (`add` requires `--reason`; optional `--rule-id`/`--finding-id`/`--entity`/`--package`/`--by`/`--expires`/`--date`) |
| `mobsf start\|stop\|status` | Manage the local MobSF container (create/stop/inspect) |
| `mobsf [--apk X] [--platform P]` | MobSF upload/scan/report via REST API (`.apk`/`.aab` and `.ipa`) |
| `start mobsf\|zap` | Alias for `<service> start` (same code path) |
| `dynamic [--apk X] [--pkg P] [--platform P] [--duration N] [--spoof] [--hide-root] [--unpin] [--proxy] [--proxy-engine zap\|mitmproxy] [--attach] [--no-clear] [--exercise [MODE]] [--hook PATH]` | Frida hooks on device (Android Java or iOS ObjC; `--attach` attaches to an already-running process or Frida-Gadget over USB/`adb forward`; `--proxy-engine mitmproxy` captures live traffic concurrently via `mitmdump`). `--hook` (repeatable) appends confined custom hook scripts after the built-ins — see *Custom Frida hooks* |
| `zap start` / `zap export [--out DIR] [--apk X]` | Start passive proxy / dump findings |
| `report [--apk X] [--platform P] [--format FMT] [--compact-json] [--fail-on SEV] [--fail-on-confidence CONF] [--fail-on-coverage] [--coverage-gate GATE] [--coverage-profile NAME] [--include-potential] [--compare PREV_JSON] [--fail-on-regression] [--explain-score] [--bundle OUT_ZIP] [--export-tracker {defectdojo,jira,github}]` | Render reports (markdown, json, sarif, html, opt-in pdf) per app, plus SUMMARY (`--compact-json` strips markdown blobs from JSON metadata; `--compare` and `--bundle` target a single `--apk`) |
| `clean [--apk X] [--yes\|-y]` | Reclaim work/ disk + `.cache/`; keeps every JSON result |
| `completion {bash\|zsh\|fish}` | Print a static shell completion script derived from the live argparse parser tree (every subcommand, option, choice, and nested `mobsf`/`zap` action). Pure parser introspection: no config load, no stage import, no `apks/` discovery. Install with `sec-audit completion bash > /etc/bash_completion.d/sec-audit`, `sec-audit completion zsh > .../_sec_audit` (in `fpath`), or `sec-audit completion fish > ~/.config/fish/completions/sec-audit.fish` |
| `all [--apk X] [--pkg P] [--platform P] [--jobs N\|-j] [--format FMT] [--compact-json] [--fail-on-coverage] [--coverage-gate GATE] [--coverage-profile NAME] [--skip X] [--no-decompile] [--no-cache] [--include-sdk-sources] [--ios-optional-tools] [--with-dynamic] [--duration N] [--proxy] [--proxy-engine zap\|mitmproxy] [--spoof] [--hide-root] [--unpin] [--attach] [--no-clear] [--exercise [MODE]] [--hook PATH] [--compare PREV_JSON] [--fail-on-regression] [--explain-score] [--bundle OUT_ZIP] [--export-tracker {defectdojo,jira,github}] [--fail-on SEV] [--fail-on-confidence CONF] [--include-potential] ...` | Full pipeline (`--platform auto` discovers `*.apk`, `*.aab`, and `*.ipa`; Android-only stages/plugins are skipped cleanly for `.ipa`). `--pkg` is accepted but requires exactly one target — otherwise re-run with `--apk` (exit `2`). `--hook` applies to `--with-dynamic` runs. `--format pdf` is opt-in and needs an installed PDF backend |

`--format` accepts `markdown` (default), `json`, `sarif`, `html`, or the
opt-in `pdf`. The `pdf` format re-renders the sanitized HTML report through an installed PDF
backend (see *Reports*); without one the report is refused with installation
guidance instead of writing an empty or placeholder file.
`--coverage-gate` (`stage`, `control` or `test`) selects which coverage
dimension `--fail-on-coverage` evaluates, and `--coverage-profile NAME`
narrows the stage gate (and the staleness pre-check) to an assessment
profile's required stages (see *Assessment profiles* under *Stage coverage*);
without a profile the fixed six-stage behaviour applies. Exit statuses:

| Code | Meaning |
|---|---|
| `0` | success — including a single-target stage that recorded an `error` (see `--strict` above: its failure is in `run_manifest.json`, not the exit code) |
| `1` | nothing to do (no `apks/` targets found, or `clean` with nothing to reclaim), a failed **batch** stage (`sca`, `mobsf`, `dynamic`), a report that could not be rendered for an app, or **stage-artefact integrity failure** — a core stage result that exists but is truncated, corrupt, the wrong shape, symlinked, oversized, or whose every finding failed validation (see *Artefact health* under *Stage coverage*); the report still renders what could be loaded and names the artefact, but never exits `0` on unusable evidence |
| `2` | any CLI validation failure — unreadable `--config`, missing/empty/directory `--apk`, empty `--pkg`, empty `--hook`, `--duration` below 1, `--jobs` below 1, a non-directory `--work-dir`/`--reports-dir`, `--apk` combined with a `mobsf start\|stop\|status` action, a missing or non-ELF `--gadget-so`, a blocked `--out`, a malformed `--compare`/`--bundle`, `--pkg` with more than one target, argparse usage errors — plus `--strict` (see above), an unknown `--name` in `plugins`, and an unknown `--coverage-profile` (a profile naming an unknown stage fails the same way) |
| `3` | `report`/`all` `--fail-on SEV` **or** `--fail-on-regression`. The regression gate is evaluated after the report stage returns, so a `--fail-on-regression` hit **replaces** the report's exit `1` (partial render, stage-artefact integrity failure, or a failed `--export-tracker` payload) and exit `4` (coverage gate) — exit `3` wins whenever a new or worsened finding is present; when the primary report itself could not be rendered the compare is skipped and exit `1` stands |
| `4` | `--fail-on-coverage` when the selected gate finds incomplete coverage — with `stage` that means a missing, stale, or **unusable (integrity-failed)** result, with `control`/`test` a control or surface whose status is `not_tested`/`error`/`timeout`/`unavailable`/`not_run`, or an `artefact_health` integrity failure in `coverage.json` in every mode (evaluated before `--fail-on`). With `--coverage-profile`, the stage gate (and the staleness pre-check) judge only the profile's required stages, resolved per target platform — see *Assessment profiles* under *Stage coverage*. A **stale** stage result (older than `report.stale_after_days`, default 30) fails *every* gate mode, because staleness is a property of the artefacts rather than of the gate's granularity — `--coverage-gate control` cannot pass on month-old results while `--coverage-gate stage` refuses them. The stale stages are also listed in `SUMMARY.md`'s "Stage coverage notes", so the report records the reason the gate failed. MASWE weaknesses with no implementing rule in the taxonomy read `not_automated` instead of `not_tested` — a known automation gap, not a run deficiency — so a control that is simply not automatable never fails the `control` gate (the gap is still disclosed per control by the `weaknesses_automated`/`weaknesses_total` ratio in §1.2, annotated `(+N gaps)`); the `test` gate mirrors this: an *active* MASTG test with no mapped rule reads `not_automated` and never fails it, while catalogue placeholders stay `not_tested` |

`--spoof` / `--hide-root` / `--unpin` are **only** for apps that refuse to run
in the emulator; they are recorded in the report as environment controls so the
reader can judge the result. `--proxy` mirrors the emulator's traffic through
the local passive proxy (`dynamic --proxy`, or `all --with-dynamic --proxy`),
using ZAP by default (`--proxy-engine zap`) or an isolated loopback `mitmdump`
session (`--proxy-engine mitmproxy`).
`--no-clear` preserves existing app data on the device (skipping both `pm clear`
before spawn and post-run uninstall) so authenticated sessions survive across
interactive and automated runs. `--exercise [MODE]` (`none|components|ui|full`,
bare flag defaults to `full`) runs the bounded component and UI exerciser during
the observation window. Both `--no-clear` and `--exercise` are Android-only
(logged and ignored on `--platform ios` / `.ipa` targets), while `--attach`
works on both Android (attaching to a running process or Frida-Gadget over USB
or loopback `adb forward tcp:<port>` without `frida-server`) and iOS.

`zap start` launches ZAP in `safe` mode (ZAP has no `passive` mode; passive
scanning is enabled separately and active scanners are disabled). `zap export`
auto-attributes alerts to the single target with a dynamic run under
`work/<package>/dynamic/zap/` (or explicitly via `zap export --apk <apk>` or `--out <dir>`),
so `report` merges them; ambiguous or unattributed exports exit with an error.

## Local services (MobSF container, ZAP daemon)

MobSF runs as a Docker container on the host and this toolkit drives it purely
over its REST API. Everything it needs is pre-defined, so a fresh checkout
needs no hand-written `docker run`:

```bash
./sec-audit start mobsf        # == ./sec-audit mobsf start
./sec-audit mobsf status       # container state, API status, key origin
./sec-audit mobsf stop         # stop, but keep the container for reuse
./sec-audit start zap          # == ./sec-audit zap start
```

`mobsf start` resolves in this order: if the API already answers, it reuses
what is running; if the container exists but is stopped, `docker start`; only
if it does not exist does it `docker run -d` with the settings below.

| `config.json: mobsf` key | Meaning | Default |
|---|---|---|
| `container` | container name (also what `stop`/`status` target) | `mobsf-audit` |
| `image` | image pulled/created from | `opensecurity/mobile-security-framework-mobsf:latest` |
| `image_digest` | pin: run `<repo>@<digest>` instead of the floating tag — `sha256:<64 lowercase hex digits>`, bare hex accepted; empty = unchanged behaviour (`status`/`preflight` warn while empty; a malformed value makes `mobsf start` refuse; setting/changing it recreates the container) | `sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0` |
| `api_url` | where the stage sends requests (host side of the published port); config validation warns when it points off loopback — the REST API key and scan traffic cross that hop and the toolkit offers no TLS for MobSF | `http://127.0.0.1:8000` |
| `api_key_env` | env var holding the REST API key | `MOBSF_API_KEY` |
| `data_dir` | git-ignored dir for the generated key | `.mobsf` |
| `mount_data_dir` | also bind-mount `data_dir` into `/home/mobsf/.MobSF` | `false` |
| `startup_timeout_sec` | how long to wait for the API after starting | `180` |
| `enabled` | gates the `mobsf` scan stage only — `start`/`stop`/`status` always work (missing key: `common.load_config()` default) | `false` |

The tracked `audit/config.json` sets `"enabled": true`, so a fresh checkout runs
the stage; the `false` default above is what applies when the key is missing.

The container is published on **loopback only** (`127.0.0.1:<api_url port>:8000` —
the host side comes from `api_url`, the MobSF image listens on 8000 inside the
container) and
receives the API key via a `--env-file` (a single `MOBSF_API_KEY=…` line in a
0600 temporary file, deleted once `docker run` returns) — never as `-e` on the
command line, where the process table would expose it. MobSF reads the env var
ahead of any key it may generate itself.

**API key resolution** (`mobsf._api_key()`), first match wins:

1. environment variable `MOBSF_API_KEY` (so `.env` counts — load_env fills it);
2. `.mobsf/api-key` — generated by `mobsf start` when nothing is configured,
   chmod `0600`, inside the git-ignored `data_dir`.

The generated key exists because the stage runs in a *separate process* from
`start`, so it must be remembered across processes. ZAP follows the same pattern,
persisting its session key to `.zap/api-key` (`0600`).

A container that was created by hand **without** the `MOBSF_API_KEY`
environment authenticates
against a key this toolkit cannot know, so `start`/`status`/the stage report
HTTP 401 and tell you to recreate it:

```bash
docker rm -f mobsf-audit && ./sec-audit mobsf start
```

`preflight` reports the same state as a PASS/FAIL line and points at
`./sec-audit mobsf start` when the API is down, so the pipeline never silently
skips the MobSF stage.


`report --fail-on high` exits with status 3 when any surviving finding at or
above that severity (after cross-engine dedupe and baseline suppression) meets
the minimum confidence threshold (`--fail-on-confidence`, defaulting to `likely`).
Heuristic `potential` findings alone cannot fail the build unless
`--fail-on-confidence potential` is selected (or `--include-potential` is used
without an explicit `--fail-on-confidence` threshold; an explicit `--fail-on-confidence`
always takes precedence).
The gate reads the same primary population §1 and the SUMMARY severity columns
count — see *One population per number* under Reports; third-party SDK findings
never gate `--fail-on SEV`.
`all` also accepts `--fail-on`, `--fail-on-confidence`, and `--include-potential`.
`all` runs the pipeline through reporting (`--skip report` skips report rendering).

`report --compare PREV.json --fail-on-regression` exits `3` when any finding is
new or worsened versus the previous report. That exit `3` is decided after the
report stage itself has returned, so it takes precedence over the report's
own exit `1` (a partial render, a stage-artefact integrity failure, or a
failed `--export-tracker` payload) and exit `4` (the `--fail-on-coverage`
gate): a regression always surfaces as exit `3`, never hidden behind `1` or
`4`. The compare targets a single app, so when that app's report could not be
rendered at all the compare is skipped instead and the exit `1` stands.
`all` never runs `dynamic` by itself because it needs a device;
`all --with-dynamic [--duration 30] [--proxy]` opts in.

`--explain-score` (on `report` and `all`) prints the score derivation beside the
report: score and rating, the raw score before clamping, the per-severity
count/weight/cap/penalty breakdown, and any severity clamp that was applied — so
a "why is this 42 and not 80?" question is answered without reading
`report_score.py`.  Exit statuses come from the gating flags only; an explanation
never changes one.

`clean` requires `--yes` (or `-y`) when **stdin** is not a TTY — that is the
stream the confirmation prompt reads.

## Configuration reference

`audit/config.json` is tracked configuration only — **never** API keys or
machine-specific absolute paths.

```jsonc
{
  "project": { "name": "", "engagement": "", "authorization_ref": "" },  // identity is opt-in: an empty name renders no engagement line at all

  "paths": { "apks": "apks", "work": "work", "reports": "reports" },

  "tools": {
    "java_jdk21": "",            // "" = resolve from JAVA_HOME / PATH
    "apktool": "tools/apktool/apktool.jar",
    "jadx": "tools/jadx/bin/jadx",
    "dependency_check": "tools/dependency-check/bin/dependency-check.sh",
    "zap_sh": "tools/zap/zap.sh",
    "apksigner": "", "bundletool": "", "aapt2": "", "android_sdk": ""
  },

  "device": {
    "preference": "emulator",     // physical device only as a fallback
    "emulator_default": "Root",   // userdebug: adb root works
    "install_flags": "-r -t",
    "boot_timeout_sec": 300,      // boot window before recovery/teardown (clamped to 30–900 s; an emulator that never reaches adb within it is killed by design)
    "emulator_headless": false,   // true = boot without a display (-gpu host enforced)
    "emulator_gpu": ""            // optional -gpu renderer override (e.g. "swiftshader")
  },

  "mobsf":  { "container": "mobsf-audit",
              "image": "opensecurity/mobile-security-framework-mobsf:latest",
              // image_digest pins the engine; "" runs the floating tag
              "image_digest": "sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0",
              "api_url": "http://127.0.0.1:8000",
              "api_key_env": "MOBSF_API_KEY", "data_dir": ".mobsf",
              "mount_data_dir": false, "startup_timeout_sec": 180,
              "enabled": true },

  "zap":    { "port": 8090, "proxy_port": 8090, "host": "127.0.0.1", "mode": "safe",
              "scope": "observed", "api_key_env": "ZAP_API_KEY" },

  "sca":    { "include_dex_fingerprints": true,
              "osv": { "enabled": false,          // opt-in OSV API queries (offline-first)
                       "url": "https://api.osv.dev/v1/querybatch",
                       "timeout_sec": 10, "max_response_bytes": 5242880,
                       "max_details": 50,
                       "offline_db_path": "" } }, // optional local OSV .zip/.json/dir database (zero network)

  "frida":  { "checksums": {},    // optional pinned frida-server SHA-256s
              "hooks": ["01_crypto", "02_storage", "03_network", "04_ssl",
                        "05_root", "06_webview", "07_ipc", "08_logs",
                        "09_emulator", "10_privacy", "11_deviceprivacy",
                        "12_sqlite", "13_provider_file", "14_ui_capture",
                        "15_native_load", "16_analytics"],
              // trusted roots --hook scripts may resolve inside (relative
              // entries resolve against the toolkit root; an empty list
              // disables custom hooks entirely)
              "custom_hook_dirs": ["audit/frida"],
              "max_custom_hook_bytes": 262144,   // per-script read cap
              "max_custom_hooks": 16 },          // per-run script count cap
  "analyzers": { "apkid": { "enabled": true, "timeout_sec": 60 },
                 "osv_scanner": { "enabled": false, "binary": "osv-scanner",
                                  "offline_db_dir": "", "max_db_bytes": 2147483648,
                                  "db_digest_max_bytes": 134217728,
                                  "timeout_sec": 120 },
                 "semgrep": { "enabled": false, "binary": "semgrep",
                              "rules_dir": "audit/plugins/semgrep/rules",
                              "max_output_bytes": 16777216,
                              "timeout_sec": 180 },
                 "androguard": { "enabled": false, "python_bin": "",
                                 "max_output_bytes": 16777216,
                                 "max_findings": 500,
                                 "skip_thirdparty": true,
                                 "timeout_sec": 180 },
                 "rizin": { "enabled": false, "binary": "rizin",
                            "skip_thirdparty": true, "max_so_bytes": 100663296,
                            "max_total_bytes": 268435456, "max_libraries": 40,
                            "max_output_bytes": 16777216, "max_findings": 500,
                            "timeout_sec": 180 },
                 "exodus": { "enabled": false, "trackers_file": "",
                             "match_network_signatures": false,
                             "scan_workdir_sources": "auto",
                             "max_db_bytes": 16777216,
                             "max_dex_entry_bytes": 67108864,
                             "max_dex_total_bytes": 268435456,
                             "max_dex_entries": 40,
                             "max_source_files": 50000,
                             "max_findings": 500,
                             "timeout_sec": 120 },
                 "syft": { "enabled": false, "binary": "syft",
                           "export_cyclonedx": true, "max_apk_bytes": 536870912,
                           "max_output_bytes": 33554432, "max_findings": 500,
                           "timeout_sec": 180 },
                 "r2frida": { "enabled": false, "binary": "r2",
                              "package": "", "serial": "", "mode": "spawn",
                              "include_system_libs": false,
                              "max_output_bytes": 16777216,
                              "max_findings": 500, "timeout_sec": 180 },
                 "mitmproxy": { "enabled": false, "binary": "mitmdump",
                                "mode": "passive", "capture_file": "",
                                "listen_host": "127.0.0.1", "listen_port": 8081,
                                "duration_sec": 30, "serial": "", "package": "",
                                "max_file_bytes": 67108864,
                                "max_output_bytes": 16777216,
                                "max_findings": 500, "timeout_sec": 180 },
                 "objection": { "enabled": false, "binary": "objection",
                                "mode": "attach", "prepare_target": false,
                                "session_file": "",
                                "serial": "", "package": "",
                                "commands": ["env", "android keystore list",
                                             "android hooking list activities",
                                             "android hooking list services",
                                             "android hooking list receivers",
                                             "memory list modules"],
                                "command_timeout_sec": 25,
                                "max_file_bytes": 16777216,
                                "max_output_bytes": 16777216,
                                "max_findings": 500, "timeout_sec": 180 },
                                // all three below are experimental and additionally
                                // need SECAUDIT_EXPERIMENTAL=1 in the environment;
                                // capa/ghidra additionally need analyst_mode: true
                                "flowdroid": { "enabled": false,
                                               "binary": "", "jar": "",
                                               "flowspec": "audit/data/flowspec.json",
                                               "max_output_bytes": 33554432,
                                               "max_findings": 200, "timeout_sec": 300 },
                                "capa": { "enabled": false, "analyst_mode": false,
                                          "binary": "capa", "max_libraries": 10,
                                          "max_output_bytes": 16777216,
                                          "max_findings": 300, "timeout_sec": 600 },
                                "ghidra": { "enabled": false, "analyst_mode": false,
                                            "binary": "analyzeHeadless", "ghidra_home": "",
                                            "max_libraries": 5,
                                            "max_output_bytes": 33554432,
                                            "max_findings": 300, "timeout_sec": 600 } },

  "sbom":  { "enabled": true, "spdx": true, "include_dex_fingerprints": true,
             "dex_max_entry_bytes": 67108864, "dex_max_total_bytes": 134217728,
             "dex_max_entries": 40,
             "deterministic": false, "source_date_epoch": 0 },

  "plugins": { "allow_network": false, "inherit_env": false,
               "network_isolation": "auto",
               // "auto" = launch denied-network plugin children inside a fresh
               // network namespace (plain `--net`, or the rootless
               // `--user --map-root-user --net` form) where the host allows it;
               // "off" = the manifest's network: denied stays convention-only.
               // A manifest may itself declare "network_isolation": false to
               // opt out (loopback-attached analyzers: objection, r2frida).
               "container_image": "secaudit-analyzers:latest",
               // container fallback for the optional analyzer CLIs (see Tools);
               // built from Dockerfile.analyzers, used when a binary is absent
               "container_image_digest": "",
               // image-ID pin (sha256:<64 hex>, as `docker image inspect
               // --format {{.Id}} <image>` prints) for the analyzer sidecar:
               // a rebuilt or substituted image that no longer matches is
               // refused loudly instead of run silently; empty = floating
               // tag (allowed, but warned about whenever the sidecar is used)
               "ai": { "allow_remote": false } },   // AI triage remote-endpoint gate

  "ai":     { "enabled": false,        // experimental: also needs SECAUDIT_EXPERIMENTAL=1
             "provider": "ollama", "binary": "ollama", "model": "",
             "endpoint": "http://127.0.0.1:11434",
             "timeout_sec": 120, "max_leads": 10,
             "max_prompt_chars": 4000 },   // semantics: "Optional AI triage"

  "scan":   { "skip_thirdparty_paths": ["com/google/", "com/android/", "androidx/",
              "kotlin/", "okhttp3/", "com/squareup/okhttp/", "retrofit2/",
              "com/google/gson/", "io/realm/", "com/facebook/react/",
              "com/airbnb/", "dagger/", "butterknife/"],
              "thirdparty_weight": 0.5, "include_sdk_scan": false,
              "sdk_findings_cap": 20,
              "max_source_file_bytes": 2097152, // per-file read cap for decompiled Java/Kotlin/smali
              "max_apk_bytes": 104857600,      // archive-level size cap at the inventory/static entry points
              "max_apk_bytes_strict": false,   // refuse (not_run) instead of warn when the cap is exceeded
              "graph_enabled": true,   // build the component/permission graph
              "graph_max_nodes": 500,  // component-graph node cap (truncated notice in §4)
              "graph_max_edges": 2000, // component-graph edge cap
              "crossplatform": { "max_file_bytes": 67108864,    // 64 MiB per bundle
                                 "max_total_bytes": 134217728,  // 128 MiB per app
                                 "chunk_bytes": 1048576,       // 1 MiB streaming chunks
                                 "dotnet_semantic": true },    // managed-IL recovery for .NET assemblies
              "taint_analysis": { "enabled": false,  // opt-in intra-procedural taint engine (rules opt in per rule entry)
                                  "max_hops": 5,     // assignment hops a taint may cross within one method
                                  "max_statements": 200 }, // statements scanned for assignment extraction
              "suppression": { "enabled": true,      // context-aware suppression for test paths, placeholders, and public keys (secrets.classify still hard-drops its own exact filler list)
                               "test_source_patterns": [...],
                               "placeholder_value_patterns": [...],
                               "public_key_allowlist": [] },
              "secrets": { "min_entropy": 3.5, "min_length": 16,
                           "resource_file_max_bytes": 2097152,
                           "resource_total_max_bytes": 20971520 } },

  "native": { "enabled": true },        // pure-Python ELF hardening/JNI .so rules

  "ios":    { "enable_optional_tools": false },
           // let the iOS Mach-O analysis call the optional rizin/ipsw helpers
           // when they are installed (overridden by --ios-optional-tools);
           // their binary names are read from analyzers.ipsw.binary (default
           // "ipsw") and analyzers.rizin.binary, and both degrade to unavailable

  "dynamic": { "surface_unmatched_events": false, "uninstall_after": true,
               "enable_child_gating": false, "clear_data": true,
               "max_events": 20000, "max_events_per_hook": 5000,
               "exercise": "none", "exercise_max_components": 25,
               "exercise_ui_steps": 15, "exercise_monkey_events": 25 },

  "cache": { "enabled": true, "incremental_enabled": false, "max_entries": 20, "max_bytes": 2147483648 },

  "budgets": {
    "inventory": 120,
    "static": 1800,
    "apkid": 60,
    "semgrep": 180,
    "androguard": 180,
    "rizin": 180,
    "exodus": 120,
    "syft": 180,
    "r2frida": 180,
    "mitmproxy": 180,
    "objection": 180,
    "flowdroid": 300,
    "capa": 600,
    "ghidra": 600,
    "sca": 3600,
    "sbom": 300,
    "mobsf": 900,
    "dynamic": 600,
    "report": 300
  },

  "report": {
    "stale_after_days": 30,
    "confidence_weights": { "confirmed": 1.0, "likely": 0.75, "potential": 0.35 },
    "dynamic_arbitration": true,
    "correlation": true,
    "evidence_locations": 15,
    "baseline_v2": true,              // accept baseline.json schema v2
    "history_enabled": false,         // opt-in finding history (never default-on)
    "explain_score_in_report": true,  // render the score breakdown section in reports
    "include_comment_only": false,    // include comment-only matches in findings
    "trust_legacy_artefacts": false,  // opt-in: loader accepts identity-less legacy artefacts (input gates stay strict)
    "analyst_review": false,          // opt-in: render work/<slug>/analyst_review.json verdicts (additive, never scored)
    "bundle_max_artefact_bytes": 67108864, // per-artefact evidence-bundle cap (oversized artefacts are skipped and named)
    "deterministic": false,           // opt-in: pin the report's own timestamps (SOURCE_DATE_EPOCH / source_date_epoch)
    "source_date_epoch": 0,           // pinned UTC POSIX timestamp for deterministic mode; 0 = unset
    "cvss_enabled": false,            // opt-in heuristic CVSS v3.1 base-score fallback (not authoritative CVSS; marked heuristic, never overwrites upstream CVSS)
    "owasp_top10_enabled": false,     // opt-in OWASP Mobile Top 10 (M1-M10) overlay in Markdown/HTML and JSON reports
    "verification_enabled": false,    // opt-in manual verification sidecar merge (work/<slug>/verification.json)
    "compliance_frameworks": [],      // opt-in compliance overlay tables in Markdown/HTML and JSON reports: pci_dss, gdpr, soc2
    "branding": {                     // opt-in assessor branding; every field empty = a neutral, client-safe report
      "organization_name": "",        // byline ("Prepared by:") in the MD/HTML/PDF header
      "footer_text": "",              // footer at the end of MD/HTML/PDF
      "logo_path": ""                 // PNG/JPEG file ≤512 KiB, embedded as a data: URI in HTML/PDF; relative paths resolve against the project root
    }
  },

  "coverage_profiles": {
    // Assessment profiles for --coverage-profile (see "Assessment profiles"
    // under Stage coverage). The shipped entries mirror the code built-ins;
    // an entry of the same name overrides the built-in. Every entry needs a
    // non-empty "required" stage list; "optional" and "description" are
    // declared-intent metadata.
    "android_static": { "required": ["inventory", "static", "sbom"], "optional": ["sca"] },
    "ios_static":     { "required": ["inventory", "static", "sbom"] },
    "full_local":     { "required": ["inventory", "static", "sca", "sbom", "mobsf", "dynamic", "zap"] },
    "mitmproxy_dynamic": { "required": ["inventory", "static", "sbom", "dynamic", "mitmproxy"] }
  }
}
```

Report identity is **opt-in by default**: `project.name`, `project.engagement`
and `project.authorization_ref` ship empty, and every report header line they
feed (`Engagement:`, `Reference:`, `Authorization:`) is omitted when its value
is empty — a fresh adoption renders no engagement metadata at all instead of
someone else's engagement name. The optional `report.branding` block lets an
assessor put their own identity on reports without touching the renderers:
`organization_name` renders as a `Prepared by:` byline in the MD/HTML/PDF
header, `footer_text` renders as a footer at the end of MD/HTML/PDF, and
`logo_path` points at a local PNG or JPEG (sniffed from the file's magic
bytes, at most 512 KiB) that is embedded as a `data:` URI in the HTML report
— the only image source the report's strict CSP allows — and flows through
the offline PDF conversion unchanged. A missing, unreadable, oversized, or
non-PNG/JPEG logo is refused with a warning and the report renders unbranded;
branding never fails a report and never relaxes the CSP.

Five additional keys are accepted by the config validator but are
deliberately inert: `tools.jadx_gui`, `tools.sdkmanager`,
`device.emulator_noroot`, `frida.spawn_timeout_sec` and `zap.use_system_ca`.
They are kept for backward compatibility with pre-existing configuration
files — an operator who sets one gets a warning
(`'<section>.<key>' is documented but inert (has no effect)`) and no effect
on any stage. Neither `audit/config.json` nor `default_config()` carries
them, so they are not part of the drift-checked mirror. Removing one is a
deliberate, separately documented migration (the key would start warning as
unknown), never a silent drop.

Two mirror-relationships must be kept in sync when editing:

* `frida.hooks` above and `DEFAULT_HOOKS` inside `dynamic/hooks.py`, re-exported by
  the `dynamic/__init__.py` facade (there is exactly one such list).
* A new code rule id in a domain module under `audit/lib/rules/` (assembled
  by `audit/lib/rules/__init__.py`; `rules_code.py` is the re-export facade)
  with its `_RULE_ORDER` and `RULE_META` entries (remediation + `verify`; a
  test fails otherwise), or a new manifest/resource id in `rules_manifest.py`
  (remediation inline, no `RULE_META` entry); both kinds need taxonomy and
  corpus registrations, plus `REDACT_RULES` when matches can contain a
  secret. See [`docs/RULE-AUTHORING.md`](../docs/RULE-AUTHORING.md).

### Defaults and the file must not drift

`load_config()` merges the file above over the in-code defaults returned by
`lib/common/config.py:default_config()`. The two are therefore two copies of one
setting surface: the file is the documented one, the defaults are what a
*missing* or unreadable file falls back to. `scripts/check_config_defaults.py`
(run by CI) keeps them from drifting silently, asserting that

* every key in the file has an in-code default with the same JSON type, and
  every default is documented in the file — a key present in only one of the
  two is drift, because losing the file loses the key;
* values match, except where the checker's `INTENTIONAL_DIVERGENCES` table
  records a deliberate difference with its reason — the entry for a divergence
  that stops differing is itself an error, so the table cannot rot;
* every key in the file is declared by `KNOWN_CONFIG_SCHEMA` (which
  `validate_config` only *warns* about).

Two divergences are deliberate and recorded: `mobsf.enabled` (the shipped file
turns the local container on, the default keeps the offline-first posture when
no file exists) and `scan.skip_thirdparty_paths` (the shipped file carries the
curated suppression list; the default suppresses nothing). `_secrets` is
documentation, not a setting, so it is exempt from having a default.

`zap.mode` is clamped: anything other than a real ZAP mode falls back to
`safe`, and a mode that permits active actions is refused — the toolkit is
passive-only by policy.

`zap.scope` records the passive proxy's observation boundary. The supported
`observed` value means passive capture covers every host the app contacts on
the authorised device/emulator; it is not a pre-declared target list, and the
key is report-only — it cannot restrict ZAP capture. The declared scope is
rendered in the report methodology so collected hosts are not mistaken for an
approved scope list.

Set `SECAUDIT_LOG_TS=1` (accepts `1`, `true`, `yes`, `on`) to prepend an
`HH:MM:SS` timestamp to every structured log line (`[+]`, `[ok]`, `[!]`, `[x]`,
`[i]`).

## Secrets, .env and redaction

`config.json` intentionally contains no API keys and no machine-specific
absolute paths. All credentials are read from `.env` (git-ignored) or the
process environment at startup; the tracked `.env.example` carries only
placeholders:

```bash
cp .env.example .env
$EDITOR .env        # add MOBSF_API_KEY, ZAP_API_KEY, NVD_API_KEY, ...
```

Loaded keys: `MOBSF_API_KEY`, `ZAP_API_KEY`, `NVD_API_KEY`, and the optional
`SECAUDIT_FRIDA_SHA256`. Existing environment variables take precedence over
`.env`. Tool paths are project-relative or resolved from `PATH`, `JAVA_HOME`,
`ANDROID_HOME`/`ANDROID_SDK_ROOT` and the standard SDK locations.

Every text that reaches a report passes through `common.redact()` (and
`redact_finding()` deep-redacts finding fields regardless of rule ID), whose
patterns live in `audit/lib/common/redact.py` (`_redact_patterns`) and cover
assignment-style secrets, key specs, Stripe/AWS/Google/GitHub/Slack tokens and
JWTs. Prefix-bearing token shapes keep their prefix so the reader can tell
*which* kind of credential leaked, never the secret itself — so a new
detection rule whose matches can carry a secret must add its shape there
**and** list the rule id in `REDACT_RULES`
(`audit/lib/rules/secrets_rules.py`, re-exported by the `rules_code`
facade). Unit tests keep
`*SECRET*`-named rules registered in `REDACT_RULES` and verify
rule-representative value masking across rendered finding fields for every
entry in `REDACT_RULES`. Reports and `work/` JSON artefacts generated before a
redaction pattern update are not retroactively scrubbed; re-run `report` (or
re-scan/rotate exposed credentials) for previously generated outputs.

## Stage reference

`audit.py` is argparse only; stage logic is in `audit/lib/`. Modules are
imported **lazily** so `preflight` keeps working even when another module is
broken — keep that property.

| Stage | Module | Reads | Writes to `work/<package>/` |
|---|---|---|---|
| `preflight` | `preflight.py` | tools, adb, docker, frida, AVDs, MobSF/ZAP reachability | — |
| `setup` | `audit.py` (`_run_setup`) | JDK 21, Android SDK, emulator, Docker, Frida, `.env`, service reachability | — (read-only checks) |
| `inventory` | `inventory.py`, `aab.py` | APK / `.aab` bytes (`bundletool` or pure-Python `base/` + proto manifest), apksigner, aapt badging | `inventory.json`, `aab_extract/` (for `.aab`) |
| `static` | `static.py` (facade) + `static_common.py`, `static_decode.py`, `static_manifest.py`, `static_scan_code.py`, `static_scan_smali.py`, `static_scan_native.py`, `static_scan_resources.py`, `static_crossplatform.py`, `static_graph.py`, `static_flows.py`, `static_webview.py`, `static_analyse.py`, `aab.py`, `ios/{ipa,macho,rules_ios,analyse}.py`, `rules_code.py`, `rules_manifest.py`, `secrets.py` | apktool tree, jadx sources, res/assets, cross-platform bundles/snapshots, `lib/<abi>/*.so` (or `.aab` / `.ipa` zip) | `static.json`, `component_graph.json` + `apktool/`, `jadx/`, `apk.path` |
| `sca` | `sca.py` | APK / extracted jars & resources | `sca.json` + `dc-apk/`, `jars/`, `dc-jars/` |
| `sbom` | `sbom.py` | `sca.json` + APK DEX string tables (Android) or `.ipa` `Frameworks/*.framework/Info.plist` / `Podfile.lock` / `Package.resolved` (iOS) | `sbom.cdx.json`, `sbom.spdx.json` |
| `apkid` | `plugins/runner.py` + `plugins/apkid/runner.py` + `apkid.py` | APK bytes via the `apkid` subprocess (GPL, external only) | `findings.apkid.json` + `.status.json`, `run_manifest.json` |
| `plugins` | `plugins/runner.py` (host) + per-analyzer modules in `audit/lib/` (`semgrep_plugin.py`, `androguard_plugin.py`, `rizin_plugin.py`, `exodus_plugin.py`, `syft_plugin.py`, `r2frida_plugin.py`, `mitmproxy_plugin.py`, `objection_plugin.py`, `osv_scanner.py`, `flowdroid_plugin.py`, `deep_native.py`) | APK / workdir / device, per plugin, always subprocess-isolated | `findings.<name>.json` + `.status.json`, `run_manifest.json` |
| `mobsf` | `mobsf.py` | `.apk` or `.ipa` upload via REST API (+ `mobsf start/stop/status` manage the container) | `mobsf.json` |
| `patch-gadget` | `gadget.py` | APK + `libfrida-gadget.so` | `gadget/gadget.json` + `<slug>-gadget-signed.apk` |
| `dynamic` | `dynamic/__init__.py` (facade) + `dynamic/hooks.py`, `dynamic/events.py`, `dynamic/exercise.py`, `dynamic/session.py`, `dynamic/run.py`, `dynamic/common.py`, `ios/events.py`, `ios/dynamic_ios.py`, `frida_setup.py`, `device.py`, `zap.py`, `mitmproxy_plugin.py` | device/Simulator/Gadget + injected hooks | `dynamic/findings.json`, `dynamic/events.json`, `dynamic/observations.json`, `dynamic/zap/`, `findings.mitmproxy.json` |
| `report` | `report.py` (facade) + `report_common.py`, `report_baseline.py`, `report_arbitrate.py`, `report_load.py`, `report_score.py`, `report_diff.py`, `report_render.py`, `correlate.py`, `coverage.py`, `coverage_engine.py`, `catalog/mastg_v2_{android,ios}.json` | every result JSON above | `reports/<slug>-report.{md,json,sarif,html}` (opt-in `pdf`), `reports/<slug>-findings.json`, `findings.all.json`, `coverage.json` |
| `verify` | `audit.py` (`_run_verify`) + `report_common.py` | finding id + operator decision | `verification.json` (`verification-v1` sidecar) |
| `suppress` | `audit.py` (`_run_suppress`) + `report_baseline.py` | `baseline.json` entries | `baseline.json` |
| `clean` | `clean.py` | `work/<package>/` | deletes reclaimables, keeps every JSON |

`audit/lib/common/` provides config/env loading, paths, subprocess, logging
and `redact()` — everything goes through its `common/__init__.py` facade
(`from . import common as C`). If `work/` or `reports/` is
unwritable, fallback directories are created with `mkdtemp` (mode `0700`, owner only)
under the system temporary directory and a warning is logged with the resolved path.

`audit/lib/pipeline.py` is the stage contract every stage above shares, so a new
stage is a `StageSpec` (name, platforms, `--skip` key, batch/service-lock/device
flags) plus a thin `_run_<name>_stage` wrapper in `audit.py` rather than another
copy of the error handling. It holds:

- `run_stage()` — the one place a stage outcome becomes a `run_manifest.json`
  entry and a `--strict` exit code: `StageUnavailable` → `not_run`, any other
  failure → `error` (reason redacted), both `2` under `--strict`; the success
  entry stays the stage's own because only it knows which artefacts it wrote.
  The work directory is resolved *after* the stage ran, because a stage is what
  discovers the target's package.
- `run_plugin_stage()` — the same contract over the plugin host's status
  vocabulary (`ok`, `ran_no_findings`, `not_run`, `unavailable`, `error`,
  `timeout`, `denied_network`).
- `run_batch_stage()` + `SCA_RULE` / `MOBSF_RULE` / `DYNAMIC_RULE` — the
  per-target recording for the stages that scan several targets in one call. A
  failed run is taken from an explicit `lib.common.StageFailure` (raised with
  the targets it names) when a module can declare it: the Android and iOS
  dynamic, MobSF, and SCA drivers raise it for every per-target failure they
  know about, so the named targets are recorded `error` with the driver's own
  reason and the targets it does *not* name may still read `ok` on a fresh
  artefact. A declaration is matched against each entry's effective path,
  its original `--apk` path, and its work directory (so a `--pkg`-only run can
  be named by the package it audited); a key matching **no** scanned target is
  a driver bug that is warned about and vouches for nothing. A stage-level
  non-zero exit code that names no scanned target means "at least one target
  failed and none was named": the driver cannot vouch for any target, so
  every scanned target is recorded `error` — a fresh artefact alone never
  proves success on a failed run (the dynamic drivers persist
  `dynamic/findings.json` even when instrumentation crashed), and the fallback
  is announced with a warning.  Otherwise the artefact
  cross-check decides, and a module that both declares a failure and leaves a
  fresh artefact is warned about instead of being silently believed.
  For a mixed Android/iOS dynamic batch the wrapper merges each half's
  declared failures (translating a `--pkg`-only run's bundle-id keys onto the
  entry's work directory) and records an iOS device unavailability as a
  per-target declared failure rather than a stage-wide `not_run`, so one
  platform's crash or missing device cannot erase the other's results.

The `all` handler reads the registry for ordering, `--skip`, platform support,
the service lock and the `--with-dynamic` gate; optional analyzers are spliced
in from the plugin manifests, whose optional `platforms` list declares iOS
support instead of a hardcoded list in the orchestrator.

`preflight` reports PASS/FAIL per check — java (JDK 21), apktool, aapt,
apksigner, adb, docker, the `apks/` directory and APKs present, emulator AVDs,
connected adb devices, the frida venv binary and python module, the MobSF API
and the ZAP API.

## Static analysis

`static` scans three surfaces: jadx-decompiled Java/Kotlin (the 110-rule code
set — a `*.java` glob also matches `.kt` — including SDK-gated rules such as
`IPC-RECEIVER-UNEXPORTED` / `IPC-PENDING-UNSAFE-IMPLICIT` on targetSdk 34+ and `IPC-UNTYPED-PARCELABLE` on targetSdk 33+, whose regexes cross statement
boundaries and are gated by `min_target_sdk` against the decoded manifest's
`targetSdkVersion` rather than by guesswork; an unknown SDK means the rule
applies), bundled `lib/<abi>/*.so` (18 native rules: 9 ASCII string literal rules
plus 9 bounded pure-Python ELF hardening and JNI export rules controlled by
`config.json: native.enabled`), and — when jadx yields no sources or fails
to decompile specific classes — apktool smali (53 rules, reusing canonical ids
so they dedupe with jadx findings) so code coverage is never silently lost.
The native scan also records a `native_scan` coverage block in `static.json`
even when the APK bundles no libraries: the block states how many `.so` files
were seen, read, skipped by the size cap, failed to parse, or had unresolved
ELF symbols, so "no native libraries" is a statement rather than a silent gap.
The block always reflects the real configuration (`elf_enabled` mirrors
`native.enabled`), never reports a library as scanned whose bytes could not be
read (bytes are read before ELF analysis, so an unreadable library can neither
be counted nor produce findings), and when apktool decode failed the library
count is flagged `libraries_unknown` rather than claimed as zero, because a
failed decode cannot prove the APK ships no native code. Error lists name the
full in-tree path (`lib/<abi>/name.so`) so libraries from different ABIs stay
distinguishable.

Plus 38 manifest/resource/graph rules over the decoded `AndroidManifest.xml` and
resource XML — 219 rule entries in total, 165 distinct rule ids. The OWASP
catalogue taxonomy (`audit/lib/catalog/rule_taxonomy.json`) maps 247 Android
rules (static, manifest, SCA, and dynamic) covering 62 / 78 (79.5%) MASWE v1.0.0
weaknesses and 100 / 100 (100.0%) active Android MASTG v2.0.0 tests (`MASVS` §1.2
control coverage).

§1.2 control statuses roll up pessimistically from their MASWE weaknesses and
the weaknesses from their evidence rules, over the vocabulary
`covered < tested_no_finding < partial < not_automated < not_run < unavailable
< timeout < error < not_tested`. Two statuses are honesty statements rather
than run results: `not_automated` marks a MASWE weakness the taxonomy maps no
rule to — a permanent catalogue gap, counted in §1.2's
`weaknesses_automated`/`weaknesses_total` ratio but never failing
`--fail-on-coverage`. A control left with only such gaps reads
`not_automated`; a control mixing gaps with automatable weaknesses takes the
worst of its weaknesses' statuses — `partial` when its automatable weaknesses
ran, or the run deficiency (`not_run`/`error`/…) when one did not — so a
catalogue gap never *causes* the worst status (and never the gate failure); and
on a pure smali fallback run (`coverage.code_engine == "smali"`,
i.e. jadx produced no sources) code rules without a smali implementation never
executed, so their weaknesses read `partial` instead of the false
"tested, nothing found" — the artefact counter
`coverage.code_rules_skipped_fallback` records how many of the code rules the
fallback does not implement. A weakness counts toward `weaknesses_automated`
only when its roll-up status indicates automation *and* at least one of its
evidence rules actually executed — an engine-forced `partial` weakness ran
nothing and is never credited, so the ratio cannot be inflated by a run that
could not reach the rule; the number of unautomatable weaknesses is exposed
separately as `weaknesses_not_automated` (and §1.2 annotates the ratio with
`(+N gaps)`). MASTG tests follow the same honesty rule: a catalogue
placeholder stays `not_tested` (the hole is surfaced, and fails the `test`
gate), while an active test no platform rule maps to reads `not_automated` and
never fails the gate (iOS's `MASTG-TEST-0273` is the live instance).

Note on comment-level regexes: code rules match regex patterns over decompiled
source text, so commented-out examples can still trigger regex-only heuristics
(for instance `PRIV-DEVICE-ID`, pinned at `potential` confidence); occurrences
whose entire match lies inside `//` or `/* ... */` comments are marked with
`comment_only: true` for triage, while `_has_code_pinning()` and
`_has_flag_secure()` strip comments before matching so comments cannot suppress
negative-control findings.

Library noise is suppressed at segment boundaries: `SKIP_PACKAGES`
(`audit/lib/rules/metadata.py`, re-exported by the `rules_code` facade; 22
known library package prefixes ending in `/`), `THIRDPARTY_PREFIXES`, and
`config.json: scan.skip_thirdparty_paths`. By default third-party sources are skipped;
`--include-sdk-sources` (or `scan.include_sdk_scan: true`) enables scanning of SDK sources
with findings partitioned into a dedicated report section, weighted (`scan.thirdparty_weight`,
default 0.5), and capped (`scan.sdk_findings_cap`, default 20/sdk).

Each decompiled source file is size-checked before it is read: a Java/Kotlin
source or smali class above `scan.max_source_file_bytes` (default 2 MiB) is
skipped and recorded in the stage coverage block (`source_files_skipped_cap`,
`source_max_file_bytes`, and a bounded `skipped_oversized_files` path list plus
a §6 note naming the files) instead of being read whole, so a single
machine-generated file cannot consume the stage budget and starve the
remaining scan. The static stage's §6 Limitations section surfaces the skip
note, and a configured cap change invalidates the artefact cache's findings
reuse (the scan-config digest includes the cap).

Before any decode/decompile (and before workdir resolution), the whole archive
is size-checked: an APK above `scan.max_apk_bytes` (default 100 MiB) is warned
about and processed anyway, or — with `scan.max_apk_bytes_strict: true` —
refused before apktool/jadx run, which the pipeline records as `not_run` (a
pre-flight refusal, not a stage fault). The inventory stage applies the same
cap and records the warning in `inventory.json` (`size_warnings`); `.aab`
inputs are not gated here (their extraction has its own bounded caps), and
this archive-level cap is distinct from the plugin-scoped
`analyzers.syft.max_apk_bytes`.

`static --no-decompile` reuses an existing jadx tree (useful inside an active
work directory); it still re-decodes the manifest with apktool. Warm re-runs of
the same APK automatically consult the content-addressed artefact cache under
`work/.cache/<key>/` (keyed by APK SHA-256 + `apktool`/`jadx` versions + static
analyzer version, integrity-checked via SHA-256 hashes and LRU-evicted under
`cache.max_entries` / `cache.max_bytes`), skipping `decode` and `decompile`
(and reusing cached findings when scan config and inventory are unchanged; pass
`--no-cache` or set `cache.enabled: false` to bypass). Each stage also records
elapsed runtime, configured `budgets.<stage>` limits, tool versions, and
artefact hashes into `work/<package>/<stage>.status.json` and
`work/<package>/run_manifest.json`. jadx exits non-zero even on success —
`static.decompile()` judges success by whether `sources/**/*.java` exist, so
do not "fix" the exit-code handling.

`analyse_apk()` also emits `MANIFEST-FRAMEWORK` from `detect_framework()`, and
writes the fingerprint to both `static.json` and `inventory.json` so it
survives `clean` and `--no-decompile` re-runs (report reads inventory first,
then falls back to static.json).

### Component graph and WebView trust boundaries

`static_graph.build_component_graph()` builds a bounded component/permission
graph (declared permissions, `<application android:permission>` inheritance,
`<path-permission>` coverage, FileProvider `<paths>` roots, `openFile()`
canonicalization, deep links including Android 15 `<uri-relative-filter-group>`, bounded multi-hop intra-package helper resolution up to depth 3, Smali/Java `PendingIntent` mutability/`FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT`, and local Digital Asset Links) and
`static_webview.analyze_webview_surfaces()` builds a per-class WebView
trust-boundary model (URL/`loadData` origin class × `addJavascriptInterface` bridge / `evaluateJavascript` XSS sink / default `allowContentAccess` / origin-scoped `WebViewCompat.addWebMessageListener` / file-access surface). The graph
and the WebView model are both written into `static.json` (plus the standalone
`component_graph.json`); the report reads the graph from `static.json` first and
falls back to the standalone file, and §4 lists a truncated-at-cap notice when
`graph_max_nodes`/`graph_max_edges` was reached.

Both analyses are built **once** per APK in `_analyse_apk_impl` and the WebView
model is handed to `scan_code(..., webview_model=...)`, because each of them
otherwise walks and re-reads the whole decompiled tree.

The highest-impact window-limited code checks — `NET-TRUST-ALL` (whole
`checkServerTrusted` body throw/delegation analysis), `NET-HOSTNAME`
(`HostnameVerifier` body/expression analysis) and `CRYPTO-STATICIV`
(method/class-scope `byte[]` literal resolution for `IvParameterSpec` and
`Arrays.copyOf` call sites) — validate their candidates structurally through
the bounded iterative parser in `audit/lib/static_ast.py` instead of fixed
character-window regexes, so arbitrarily long or deeply nested bodies are
analysed accurately. Validation runs only on rule-candidate matches and is
amortized per file (shared comment/string view, per-file scope index, and
scope-keyed assignment extraction caches), with hard depth/statement caps; on
a synthetic file saturated with those APIs the structural validation costs
roughly +30% scan time over the old windowed regexes and is unmeasurable on
files that do not call them, while real decompiled call sites (`.verify(…)`,
`.checkServerTrusted(…)`) are excluded by the anchors before validation runs.

### Focused component-to-sink flow evidence

`static_flows.build_focused_flows()` joins the component graph's externally
reachable components (every verdict except `internal`, `same_signer` and
`privileged`) with a **method-scoped** scan of their decompiled classes: an
untrusted input read (intent extra, deep-link URI/`getDataString()`,
`getQueryParameter`) whose value reaches a dangerous sink call in the *same
method* is recorded as a flow occurrence with the source read, the sink call,
the entity (component class + method) and both file/line locations preserved.
One bounded level of same-class indirection is added: per-class method
summaries are computed in a pre-pass from intra-procedural facts only (which
parameters reach a sink catalog call, which reach a straight-line `return`,
and which are blocked by the validation guard below), and a tainted caller
argument passed to a same-class helper matched by name and arity emits an
occurrence anchored at the callee's sink site with the caller → callee → sink
helper chain recorded on the occurrence, in the finding evidence and in
`code_flows`. Summaries are capped at 64 methods per innermost class and 512
summary facts per model (counts and truncation are reported in the model's
`summary` block), are consumed at depth 1 only — a summary never feeds
another summary, so a two-helper chain stays silent — and stay silent for
cross-class or receiver calls, ambiguous same-arity overloads and vararg
parameters. The model is persisted in `static.json` under `focused_flows`; occurrences are
grouped per (component, sink kind) into two `potential`-confidence chain rules:

* `CHAIN-EXPORTED-INPUT-SINK` — untrusted input reaching WebView loads/`loadData`,
  dynamic `evaluateJavascript`, SQL execution (`rawQuery`/`execSQL`), command
  execution (`Runtime.exec`/`ProcessBuilder`) or `Intent.parseUri`;
* `CHAIN-UNTRUSTED-KEY-MATERIAL` — untrusted input used as key/IV material
  (`SecretKeySpec`/`IvParameterSpec`/`GCMParameterSpec`/`PBEKeySpec`).

Each finding carries `code_flows` (source read step → sink call step per
occurrence) that the SARIF renderer emits as `codeFlows`. Deliberate
boundaries — this is flow *evidence*, not a taint engine:

* one method body at a time, plus the one-level same-class summaries above:
  no cross-class, reflection, callback-resolution or file-wide inference, and
  no file-scoped suppression between sibling classes — a value
  is followed across bounded multi-hop intra-procedural copy/transform
  assignments (default up to 4 hops, cycle-safe), each occurrence recording
  its `hops` count and `chain` steps; an assignment whose value is a lambda
  never mints a hop (a variable only captured inside a deferred lambda body
  is not a value copy). A param→return summary fact needs no separate
  emission: the returned value re-enters the caller as an ordinary
  expression, so caller-local propagation already carries it to a
  caller-local sink. Brace-less (expression-body) methods are not
  summarized, because the span machinery only sees braced bodies;
* for SQL execution only the first (query-text) argument is inspected, so a
  parameterized query that binds the tainted value via `selectionArgs` stays
  silent;
* a scheme/host inspection of the value between read and sink — or, for a
  summary handoff, between the caller's read and its helper call, or inside
  the helper between its parameter and its sink
  (`u.getScheme()`, `Uri.parse(u).getHost()`, `u.startsWith("https://")`)
  suppresses the occurrence when the inspection sits in the sink's own
  anonymous-class nesting context — a check inside a callback body executes
  later, on a different invocation, and does not guard a straight-line sink;
  string literals never carry the taint (a tainted variable whose name
  appears inside a SQL literal is not provenance);
* only manifest components are sources: a helper class with the same pattern
  but no component declaration produces no flow evidence;
* the pass runs on jadx sources only — a smali-fallback tree (jadx produced no
  sources) yields an empty flow model (`components_analyzed: 0`), and a
  disabled component graph (`scan.graph_enabled=false`) disables the pass
  with it.

Because the provenance is heuristic, the findings are always `potential` —
they corroborate the surrounding evidence (and give reviewers a concrete
source/sink pair to validate) without promoting confidence or severity on
their own; `modulate_reachability_severity()` still applies to them when the
component's reachability is constrained. They complement — and deliberately do
not fold into — the broader single-surface rules (`STORE-SQLI`,
`WEB-INTENT-SCHEME`, `IPC-EXEC`, `PLAT-DEEPLINK-UNVALIDATED`, …), which keep
reporting call sites that lack a component-boundary source.

Notes on the two judgement calls:

* `_collect_handler_facts()` attributes every match to the class that
  physically contains it (via `_extract_java_kotlin_context`, stripping the
  inner-class chain so manifest components match). A source file may declare
  several classes, so keying on the file's *first* declaration would move one
  class's IPC surface onto its sibling.
* Digital Asset Links verdicts are `verified_local` only when the statement
  names the app's package **and** carries a `handle_all_urls` relation covering
  the deeplink's host; the narrower statuses are
  `local_assetlinks_mismatch` (package not named),
  `local_assetlinks_no_url_relation` (package named, URL handling not granted)
  and `invalid_local_assetlinks`. A matching package name alone is not
  verification — an app can bundle its own `assetlinks.json`.

### Opt-in intra-procedural taint engine

The focused flow model above is component-boundary flow *evidence*. A second,
separately gated consumer of the same bounded primitives
(`audit/lib/static_flows.py`) answers a narrower question for individual
rules: **does untrusted input reach the call (or statement) a rule match sits
in, within the enclosing method, without an intervening scheme/host
validation?** It is off by default and changes nothing until a rule opts in:

```json
"scan": { "taint_analysis": { "enabled": false, "max_hops": 5, "max_statements": 200 } }
```

* `enabled` — the master switch; `false` keeps every scan pure regex, and no
  shipped rule reads taint evidence without opting in, so the default state is
  behaviourally identical to a build without the engine.
* `max_hops` — assignment hops a taint may cross within one method (default 5;
  propagation stops at the limit the same way the focused-flow model does,
  cycle-safe).
* `max_statements` — how many statements of a method body are scanned for
  assignment extraction (default 200; 0 leaves only the seed reads).

A rule opts in with a `"taint": true` key on its rule-table entry. Opted-in
rules receive, per surviving match, an `is_tainted` verdict plus a
step-by-step `taint_path` (the untrusted read and every propagation
assignment) and the identified sink kind, recorded in the finding's
`locations` entries and summarized under `extra.taint`. The evidence is
strictly additive: it never suppresses a regex finding, never promotes
severity or confidence, and is absent entirely when the engine has no context
(no enclosing method, no untrusted read in the method). Sources are the
focused-flow untrusted reads plus `getParameter` and file-input reads; sinks
reuse the focused-flow sink catalog (same calls, same first-argument-only
inspection for SQL text, so a parameterized query stays silent) plus log
output and key/IV material constructors. Any engine failure is fail-open: the
scan logs one warning and continues with the regex-only result.

## Rule catalogue

Every rule ships with `cwe`, `description`, `impact`, `remediation` and `verify`
metadata in JSON and Markdown reports. Severity is the rule's default; the
report keeps the strongest severity/confidence when engines merge. The
highest-value rule families additionally carry before/after secure-coding
snippets in the vendored remediation-example catalog
(`audit/lib/catalog/remediation_examples.json`, see *Reports → Remediation
examples*); a rule without an entry simply renders guidance without snippets.

A rule lives on the surface where its defect is actually expressed. TLS cipher
suites are one such case: neither `AndroidManifest.xml` nor
`network_security_config.xml` can declare them — an app enables suites only at
runtime through code such as `SSLSocket.setEnabledCipherSuites(...)` or an
OkHttp `ConnectionSpec` — so `NET-WEAK-CIPHER-SUITE` is evaluated on the
Java/Kotlin, native `.so` and smali surfaces and intentionally has no entry in
the manifest rule set below.

### Native `.so` rules (18)

| Rule | Title | Severity | MASVS | CWE | Confidence |
|---|---|---|---|---|---|
| `NATIVE-CLEARTEXT` | Cleartext HTTP endpoint in native code | medium | MASVS-NETWORK-1 | CWE-319 | likely |
| `NATIVE-SECRET` | Secret-shaped literal in native code | high | MASVS-STORAGE-2 | CWE-798 | potential |
| `NATIVE-CRYPTO-ECB` | ECB cipher mode pattern in native library | medium | MASVS-CRYPTO-1 | CWE-327 | potential |
| `NATIVE-CRYPTO-WEAK` | Weak or legacy cryptographic primitive in native library | medium | MASVS-CRYPTO-2 | CWE-327 | potential |
| `NATIVE-CRYPTO-STATIC-IV` | Hardcoded initialization vector pattern in native library | medium | MASVS-CRYPTO-2 | CWE-1204 | potential |
| `NATIVE-CLEARTEXT-IP` | Cleartext IP address endpoint in native library | medium | MASVS-NETWORK-1 | CWE-319 | potential |
| `NATIVE-CERT-PINNING` | Certificate pinning indicator in native library | info | MASVS-NETWORK-2 | CWE-295 | confirmed |
| `NATIVE-KEYSTORE` | Hardware keystore integration indicator in native library | info | MASVS-CRYPTO-1 | CWE-922 | confirmed |
| `NATIVE-HARDENING-NO-PIE` | Native binary lacks position-independent execution (PIE/PIC) | medium | MASVS-CODE-4 | CWE-119 | likely |
| `NATIVE-HARDENING-EXEC-STACK` | Native binary marks the stack executable (NX disabled) | high | MASVS-CODE-4 | CWE-119 | confirmed |
| `NATIVE-HARDENING-NO-RELRO` | Native binary lacks RELRO (RELocation Read-Only) | medium | MASVS-CODE-4 | CWE-119 | confirmed |
| `NATIVE-HARDENING-NO-BIND-NOW` | Native binary uses lazy binding (Full RELRO / BIND_NOW absent) | low | MASVS-CODE-4 | CWE-119 | likely |
| `NATIVE-HARDENING-NO-CANARY` | Native binary references no stack smash canary symbol | medium | MASVS-CODE-4 | CWE-120 | potential |
| `NATIVE-HARDENING-NO-FORTIFY` | Native binary imports unfortified libc functions without _FORTIFY_SOURCE checks | low | MASVS-CODE-4 | CWE-120 | potential |
| `NATIVE-HARDENING-RPATH` | Native binary embeds DT_RPATH or DT_RUNPATH search paths | medium | MASVS-CODE-4 | CWE-426 | confirmed |
| `NATIVE-HARDENING-NOT-STRIPPED` | Native binary ships unstripped debug or static symbol tables | low | MASVS-RESILIENCE-3 | CWE-693 | confirmed |
| `NATIVE-JNI-EXPORT` | Exported JNI native entry points detected | info | MASVS-RESILIENCE-2 | CWE-749 | confirmed |
| `NET-WEAK-CIPHER-SUITE` | Weak TLS cipher suite named in native library | high | MASVS-NETWORK-2 | CWE-327 | likely |

### Smali fallback rules (53)

Applied when jadx produces no sources or omits specific classes (partial
fallback); ids are canonical so they dedupe with the equivalent Java findings
in this catalogue.  Seven rules carry a different default confidence per
surface — all seven are `likely` in jadx but `potential` in smali; in a
partial-merge run the jadx value wins for a shared call site and smali-only
findings keep the smali value.

| Rule | Severity | MASVS | CWE | Confidence |
|---|---|---|---|---|
| `NET-CLEARTEXT` | high | MASVS-NETWORK-1 | CWE-319 | likely |
| `CRYPTO-ECB` | high | MASVS-CRYPTO-1 | CWE-327 | likely |
| `CRYPTO-LEGACY` | medium | MASVS-CRYPTO-2 | CWE-327 | likely |
| `CRYPTO-WEAK-CIPHER` | high | MASVS-CRYPTO-2 | CWE-327 | likely |
| `IPC-EXEC` | high | MASVS-PLATFORM-1 | CWE-78 | potential |
| `STORE-EXTERNAL` | medium | MASVS-STORAGE-1 | CWE-312 | likely |
| `CODE-DESERIALIZE` | high | MASVS-CODE-4 | CWE-502 | potential |
| `PRIV-DEVICE-ID` | medium | MASVS-PRIVACY-2 | CWE-200 | potential |
| `PRIV-SMS` | high | MASVS-PRIVACY-2 | CWE-200 | likely |
| `PRIV-LOCATION` | medium | MASVS-PRIVACY-2 | CWE-200 | likely |
| `PLAT-OVERLAY-WINDOW` | medium | MASVS-PLATFORM-3 | CWE-1021 | likely |
| `NET-CERT-PINNING` | info | MASVS-NETWORK-2 | CWE-295 | confirmed |
| `PRIV-BROADCAST` | medium | MASVS-PRIVACY-1 | CWE-927 | potential |
| `NET-WEAK-CIPHER-SUITE` | high | MASVS-NETWORK-2 | CWE-327 | likely |
| `WEB-SSL-ERROR` | critical | MASVS-NETWORK-2 | CWE-295 | likely |
| `NET-TRUST-ALL` | critical | MASVS-NETWORK-2 | CWE-295 | likely |
| `NET-HOSTNAME` | critical | MASVS-NETWORK-2 | CWE-297 | likely |
| `NET-SSLSOCKET-NO-HOSTNAME` | high | MASVS-NETWORK-1 | CWE-297 | potential |
| `WEB-JS-BRIDGE` | high | MASVS-PLATFORM-2 | CWE-749 | likely |
| `WEB-JS-ENABLED` | low | MASVS-PLATFORM-2 | CWE-749 | potential |
| `WEB-FILE-ACCESS` | high | MASVS-PLATFORM-2 | CWE-79 | likely |
| `WEB-UNIVERSAL-FILE-ACCESS` | high | MASVS-PLATFORM-2 | CWE-79 | likely |
| `WEB-MIXED-CONTENT` | high | MASVS-NETWORK-1 | CWE-319 | likely |
| `WEB-HTTPAUTH-PROCEED` | high | MASVS-NETWORK-2 | CWE-287 | potential |
| `WEB-INTENT-SCHEME` | high | MASVS-PLATFORM-2 | CWE-926 | potential |
| `WEB-INTENT-REDIRECT` | high | MASVS-PLATFORM-2 | CWE-926 | potential |
| `WEB-EVALUATE-JS` | high | MASVS-PLATFORM-2 | CWE-79 | potential |
| `CRYPTO-HARDCODED-KEY` | critical | MASVS-CRYPTO-1 | CWE-321 | confirmed |
| `CRYPTO-KEYSTORE` | high | MASVS-CRYPTO-1 | CWE-922 | potential |
| `CRYPTO-STATICIV` | high | MASVS-CRYPTO-2 | CWE-1204 | potential |
| `CRYPTO-RSA-PKCS1` | high | MASVS-CRYPTO-2 | CWE-327 | likely |
| `CRYPTO-WEAK-RSA-KEY` | high | MASVS-CRYPTO-2 | CWE-326 | likely |
| `CRYPTO-INSECURE-PRNG` | high | MASVS-CRYPTO-1 | CWE-338 | potential |
| `CRYPTO-PRNG-STATIC-SEED` | high | MASVS-CRYPTO-1 | CWE-337 | likely |
| `CRYPTO-SIGNATURE-WEAK` | high | MASVS-CRYPTO-1 | CWE-347 | potential |
| `CRYPTO-GCM-IV-REUSE` | high | MASVS-CRYPTO-2 | CWE-323 | potential |
| `IPC-DYNAMIC-LOAD` | high | MASVS-RESILIENCE-2 | CWE-470 | likely |
| `IPC-EXPLICIT-INTENT` | medium | MASVS-PLATFORM-3 | CWE-20 | potential |
| `IPC-INTENT-REDIRECT` | high | MASVS-PLATFORM-3 | CWE-926 | potential |
| `IPC-IMPLICIT-SERVICE-INTENT` | high | MASVS-PLATFORM-1 | CWE-927 | potential |
| `IPC-PENDING-UNSAFE-IMPLICIT` | high | MASVS-PLATFORM-3 | CWE-1022 | likely |
| `IPC-PENDING-MUTABLE` | medium | MASVS-PLATFORM-3 | CWE-1022 | potential |
| `STORE-MODE` | high | MASVS-STORAGE-1 | CWE-732 | likely |
| `STORE-SQLI` | high | MASVS-CODE-4 | CWE-89 | likely |
| `STORE-PLAINTEXT` | medium | MASVS-STORAGE-1 | CWE-312 | likely |
| `CODE-ZIP-SLIP` | high | MASVS-CODE-4 | CWE-22 | potential |
| `LOG-SENSITIVE` | medium | MASVS-PRIVACY-1 | CWE-532 | potential |
| `SECRET-STRIPE-KEY` | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-AWS-KEY` | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-PRIVATEKEY` | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-JWT-TOKEN` | high | MASVS-STORAGE-2 | CWE-798 | likely |
| `SECRET-SLACK-WEBHOOK` | high | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-ASSIGN` | high | MASVS-STORAGE-2 | CWE-798 | potential |

### Code rules — Java/Kotlin (110)

`RULES` assembled from the domain modules under `audit/lib/rules/` (see
`docs/RULE-AUTHORING.md`; `audit/lib/rules_code.py` re-exports the assembled
list). Informational rows describing defensive
controls or public configuration (such as certificate pinning, encrypted storage,
modern signature schemes, or tapjacking protection) are marked positive (`POSITIVE`)
and do not reduce the score.

| Rule | Title | Severity | MASVS | CWE | Confidence |
|---|---|---|---|---|---|
| `CRYPTO-ECB` | Weak cipher mode (ECB / no IV) | high | MASVS-CRYPTO-1 | CWE-327 | likely |
| `CRYPTO-NOIV` | Symmetric cipher used without an IV | info | MASVS-CRYPTO-1 | CWE-329 | potential |
| `CRYPTO-LEGACY` | Legacy/deprecated cipher or hash | medium | MASVS-CRYPTO-2 | CWE-327 | likely |
| `CRYPTO-STATICIV` | Hardcoded IV / salt in crypto setup | high | MASVS-CRYPTO-2 | CWE-1204 | potential |
| `CRYPTO-KEYSTORE` | Key material stored outside Android Keystore | high | MASVS-CRYPTO-1 | CWE-922 | potential |
| `CRYPTO-HARDCODED-KEY` | Hardcoded symmetric key in code | critical | MASVS-CRYPTO-1 | CWE-321 | confirmed |
| `CRYPTO-INSECURE-PRNG` | Insecure PRNG used for security-sensitive operation | high | MASVS-CRYPTO-1 | CWE-338 | likely |
| `CRYPTO-LOW-ITERATIONS` | Low PBKDF2 iteration count or weak key derivation | medium | MASVS-CRYPTO-2 | CWE-916 | likely |
| `CRYPTO-RSA-PKCS1` | RSA used with PKCS#1 v1.5 padding | high | MASVS-CRYPTO-2 | CWE-327 | likely |
| `CRYPTO-WEAK-CIPHER` | Broken cipher requested by bare name ("DES"/"RC4"/...) | high | MASVS-CRYPTO-2 | CWE-327 | likely |
| `CRYPTO-TIMING-COMPARE` | Timing attack vulnerability in signature or digest comparison | medium | MASVS-CRYPTO-2 | CWE-208 | potential |
| `CRYPTO-ATTESTATION-CHALLENGE` | Keystore key attestation with static or missing challenge | medium | MASVS-CRYPTO-1 | CWE-326 | potential |
| `CRYPTO-KEY-PROTECTION` | KeyProtection imported key without user-authentication binding | medium | MASVS-CRYPTO-1 | CWE-326 | potential |
| `CRYPTO-BIOMETRIC-INVALIDATION` | Biometric enrollment invalidation disabled on Keystore key | medium | MASVS-AUTH-2 | CWE-287 | potential |
| `CRYPTO-WEAK-RSA-KEY` | RSA key size below 2048 bits | high | MASVS-CRYPTO-2 | CWE-326 | likely |
| `CRYPTO-WEAK-EC-CURVE` | Weak or deprecated elliptic curve parameter | medium | MASVS-CRYPTO-2 | CWE-326 | likely |
| `CRYPTO-PRNG-STATIC-SEED` | SecureRandom seeded with static or caller-supplied seed | high | MASVS-CRYPTO-1 | CWE-337 | likely |
| `CRYPTO-GCM-IV-REUSE` | Static or reused GCM nonce / initialization vector | high | MASVS-CRYPTO-2 | CWE-323 | potential |
| `KT-STATIC-IV` | Hardcoded initialization vector in Kotlin (byteArrayOf) | medium | MASVS-CRYPTO-2 | CWE-1204 | potential |
| `NET-CLEARTEXT` | Cleartext HTTP endpoint in code | high | MASVS-NETWORK-1 | CWE-319 | likely |
| `KT-CLEARTEXT` | Cleartext HTTP endpoint in Kotlin coroutine / suspending call | high | MASVS-NETWORK-1 | CWE-319 | likely |
| `NET-TRUST-ALL` | TLS trust manager accepts any certificate | critical | MASVS-NETWORK-2 | CWE-295 | likely |
| `NET-HOSTNAME` | Hostname verifier unconditionally returns true | critical | MASVS-NETWORK-2 | CWE-297 | likely |
| `NET-TLS-VERSION` | Legacy TLS/SSL protocol version enabled | medium | MASVS-NETWORK-2 | CWE-327 | potential |
| `NET-WEAK-CIPHER-SUITE` | Weak TLS cipher suite selected | high | MASVS-NETWORK-2 | CWE-327 | likely |
| `KT-WEBVIEW-CLIENT` | Insecure WebViewClient object expression in Kotlin | high | MASVS-NETWORK-2 | CWE-295 | likely |
| `NET-CERT-PINNING` | Certificate pinning in code (CertificatePinner) | info | MASVS-NETWORK-2 | CWE-295 | confirmed |
| `STORE-PLAINTEXT` | Sensitive value written to SharedPreferences, DataStore, or private file without encryption | medium | MASVS-STORAGE-1 | CWE-312 | likely |
| `STORE-ENCRYPTED-DATASTORE` | Encrypted Jetpack DataStore (Tink AEAD / Keystore-backed) | info | MASVS-STORAGE-1 | CWE-312 | confirmed |
| `STORE-EXTERNAL` | Data written to world-readable external storage | medium | MASVS-STORAGE-1 | CWE-312 | likely |
| `STORE-EXTERNAL-APPSCOPED` | App-scoped external storage API used | info | MASVS-STORAGE-1 | CWE-312 | potential |
| `STORE-MODE` | World-readable/writable SharedPreferences mode | high | MASVS-STORAGE-1 | CWE-732 | likely |
| `STORE-SQLI` | SQL query constructed via string concatenation (SQLi risk) | high | MASVS-CODE-4 | CWE-89 | likely |
| `STORE-TEMP-FILE` | Insecure temporary file creation in shared directory | medium | MASVS-STORAGE-1 | CWE-377 | potential |
| `STORE-ENCRYPTED-DB` | Encrypted database in use (SQLCipher) | info | MASVS-STORAGE-1 | CWE-312 | confirmed |
| `STORE-PLAINTEXT-DB` | Plaintext SQLite database used for credential or sensitive storage | medium | MASVS-STORAGE-1 | CWE-312 | potential |
| `STORE-UNENCRYPTED-REALM` | Realm database configured without encryptionKey | medium | MASVS-STORAGE-1 | CWE-312 | potential |
| `STORE-UNENCRYPTED-ROOM` | Room database created without SQLCipher openHelperFactory | medium | MASVS-STORAGE-1 | CWE-312 | potential |
| `STORE-UNENCRYPTED-MMKV` | MMKV store initialized without encryption cryptKey | medium | MASVS-STORAGE-1 | CWE-312 | potential |
| `PLAT-ENCRYPTED-SP` | Deprecated EncryptedSharedPreferences / MasterKey used | info | MASVS-STORAGE-1 | CWE-312 | confirmed |
| `LOG-SENSITIVE` | Possibly sensitive data written to logcat | medium | MASVS-PRIVACY-1 | CWE-532 | potential |
| `LOG-TOKEN-DUMP` | Credential-bearing variable dumped to log | low | MASVS-PRIVACY-1 | CWE-532 | potential |
| `PRIV-BROADCAST` | Sensitive data broadcast without permission | medium | MASVS-PRIVACY-1 | CWE-927 | potential |
| `IPC-CLIPBOARD-LEAK` | Sensitive data copied to system clipboard | medium | MASVS-PRIVACY-1 | CWE-200 | likely |
| `PRIV-CLIPBOARD-SENSITIVE` | Clipboard write without Android 13+ EXTRA_IS_SENSITIVE flag | medium | MASVS-PRIVACY-1 | CWE-200 | potential |
| `PRIV-APP-VISIBILITY` | Installed-application enumeration | medium | MASVS-PRIVACY-2 | CWE-200 | potential |
| `PRIV-DEVICE-ID` | Persistent device identifier read (IMEI / phone number / SIM) | medium | MASVS-PRIVACY-2 | CWE-200 | potential |
| `PRIV-SMS` | SMS send or inbox access | high | MASVS-PRIVACY-2 | CWE-200 | likely |
| `PRIV-LOCATION` | Location tracking requested | medium | MASVS-PRIVACY-2 | CWE-200 | likely |
| `WEB-JS-BRIDGE` | JavaScript bridge exposed to WebView | high | MASVS-PLATFORM-2 | CWE-749 | likely |
| `WEB-JS-ENABLED` | JavaScript enabled in WebView | low | MASVS-PLATFORM-2 | CWE-749 | potential |
| `WEB-FILE-ACCESS` | WebView file/universal access from file URLs enabled | high | MASVS-PLATFORM-2 | CWE-79 | likely |
| `WEB-UNIVERSAL-FILE-ACCESS` | WebView universal file access enabled | high | MASVS-PLATFORM-2 | CWE-79 | likely |
| `WEB-CONTENT-ACCESS` | WebView content:// provider access enabled with untrusted content | medium | MASVS-PLATFORM-2 | CWE-200 | potential |
| `WEB-EVALUATE-JS` | WebView evaluateJavascript with dynamic script expression | high | MASVS-PLATFORM-2 | CWE-79 | potential |
| `WEB-SSL-ERROR` | WebView proceeds through TLS errors | critical | MASVS-NETWORK-2 | CWE-295 | likely |
| `WEB-INTENT-SCHEME` | Unsanitized intent:// scheme handling in WebView | high | MASVS-PLATFORM-2 | CWE-926 | likely |
| `WEB-INTENT-REDIRECT` | Arbitrary intent redirection or URL load in shouldOverrideUrlLoading | high | MASVS-PLATFORM-2 | CWE-926 | potential |
| `WEB-MIXED-CONTENT` | WebView permits mixed HTTP/HTTPS content | high | MASVS-NETWORK-1 | CWE-319 | likely |
| `WEB-SAFEBROWSING-DISABLED` | WebView Safe Browsing explicitly disabled | low | MASVS-RESILIENCE-2 | CWE-16 | confirmed |
| `WEB-HTTPAUTH-PROCEED` | WebView HTTP authentication credentials supplied | high | MASVS-NETWORK-2 | CWE-287 | likely |
| `WEB-SAVE-PASSWORD` | WebView password saving enabled (setSavePassword) | low | MASVS-STORAGE-1 | CWE-312 | potential |
| `WEB-ASSET-LOADER` | Secure local asset loading via WebViewAssetLoader | info | MASVS-PLATFORM-2 | CWE-926 | confirmed |
| `WEB-RENDER-CRASH` | WebView renderer process termination handler (onRenderProcessGone) | info | MASVS-RESILIENCE-1 | CWE-755 | confirmed |
| `IPC-EXEC` | Runtime command execution | high | MASVS-PLATFORM-1 | CWE-78 | potential |
| `IPC-EXPLICIT-INTENT` | Untrusted Intent extra consumed without validation | medium | MASVS-PLATFORM-3 | CWE-20 | potential |
| `IPC-PENDING-MUTABLE` | Mutable PendingIntent created | medium | MASVS-PLATFORM-3 | CWE-1022 | potential |
| `IPC-PENDING-BUILDER` | PendingIntent created with variable flags (potential mutability) | medium | MASVS-PLATFORM-3 | CWE-1022 | potential |
| `IPC-INTENT-REDIRECT` | Intent redirection / reflection vulnerability | high | MASVS-PLATFORM-3 | CWE-926 | likely |
| `IPC-DYNAMIC-LOAD` | Dynamic code loading (DexClassLoader) | high | MASVS-RESILIENCE-2 | CWE-470 | likely |
| `IPC-RECEIVER-UNEXPORTED` | registerReceiver without RECEIVER_NOT_EXPORTED | medium | MASVS-PLATFORM-2 | CWE-925 | potential |
| `IPC-PENDING-UNSAFE-IMPLICIT` | PendingIntent opts into FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (Android 14+) | high | MASVS-PLATFORM-3 | CWE-1022 | likely |
| `IPC-UNTYPED-PARCELABLE` | Legacy untyped getParcelableExtra/getSerializableExtra used on Android 13+ | medium | MASVS-PLATFORM-1 | CWE-502 | potential |
| `IPC-PROVIDER-OPENFILE` | ContentProvider openFile path traversal exposure | medium | MASVS-CODE-4 | CWE-22 | potential |
| `CODE-ZIP-SLIP` | Arbitrary file overwrite via Zip Slip traversal | high | MASVS-CODE-4 | CWE-22 | potential |
| `PLAT-OVERLAY-WINDOW` | System overlay window type used | medium | MASVS-PLATFORM-3 | CWE-1021 | likely |
| `PLAT-NOTIFICATION-VISIBILITY` | Notification exposes sensitive or lock-screen-visible content | medium | MASVS-PLATFORM-3 | CWE-200 | potential |
| `PLAT-TAPJACKING-PROTECTED` | Touch filtering enabled (tapjacking protection) | info | MASVS-PLATFORM-3 | CWE-1021 | confirmed |
| `CODE-DESERIALIZE` | Java native deserialization (ObjectInputStream.readObject) | high | MASVS-CODE-4 | CWE-502 | potential |
| `AUTH-BIOMETRIC-NO-CRYPTO` | BiometricPrompt used without a CryptoObject | medium | MASVS-AUTH-2 | CWE-307 | potential |
| `CRYPTO-KEYSTORE-NO-AUTH` | Keystore key created without user-authentication binding | medium | MASVS-AUTH-2 | CWE-326 | potential |
| `SECRET-ASSIGN` | Hardcoded credential-shaped literal | high | MASVS-STORAGE-2 | CWE-798 | potential |
| `SECRET-PRIVATEKEY` | PEM private key literal | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-GOOGLE-API` | Hardcoded Google API key | info | MASVS-STORAGE-2 | CWE-798 | likely |
| `SECRET-AWS-KEY` | Hardcoded AWS Access Key ID | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-FIREBASE-URL` | Hardcoded Firebase Realtime Database URL | medium | MASVS-STORAGE-2 | CWE-798 | likely |
| `SECRET-SLACK-WEBHOOK` | Hardcoded Slack Incoming Webhook URL | high | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `SECRET-JWT-TOKEN` | Hardcoded JSON Web Token (JWT) | high | MASVS-STORAGE-2 | CWE-798 | likely |
| `SECRET-STRIPE-KEY` | Hardcoded Stripe live secret key | critical | MASVS-STORAGE-2 | CWE-798 | confirmed |
| `KT-COMPANION-SECRET` | Hardcoded credential in Kotlin companion object | high | MASVS-STORAGE-2 | CWE-798 | potential |
| `PLAT-SCREEN-PROTECTION` | Screen capture and recents snapshot protection enabled | info | MASVS-PRIVACY-1 | CWE-200 | confirmed |
| `PLAT-SCREEN-CAPTURE-DISABLED` | Screen capture or recents snapshot protection explicitly disabled | low | MASVS-PRIVACY-1 | CWE-200 | likely |
| `PLAT-TAPJACKING-DISABLED` | Tapjacking / obscured-touch filtering explicitly disabled or bypassed | low | MASVS-PLATFORM-3 | CWE-1021 | likely |
| `PLAT-KEYBOARD-CACHE` | Sensitive UI input lacks keyboard cache suppression | medium | MASVS-PLATFORM-3 | CWE-200 | likely |
| `PLAT-KEYBOARD-CACHE-DISABLED` | Keyboard dictionary caching suppressed on sensitive input | info | MASVS-PLATFORM-3 | CWE-200 | confirmed |
| `AUTH-AUTOFILL-BLOCKED` | Autofill explicitly disabled on credential input field | low | MASVS-AUTH-1 | CWE-287 | likely |
| `AUTH-CREDENTIAL-AUTOFILL` | Credential-provider autofill hints configured | info | MASVS-AUTH-1 | CWE-287 | confirmed |
| `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK` | Biometric authentication allows non-biometric device credential fallback | medium | MASVS-AUTH-2 | CWE-287 | confirmed |
| `CRYPTO-DEVICE-LOCK-CHECK` | Device secure lock-screen verification performed | info | MASVS-CRYPTO-2 | CWE-287 | confirmed |
| `CRYPTO-SIGNATURE-WEAK` | Weak signature algorithm or unchecked cryptographic verification | high | MASVS-CRYPTO-1 | CWE-347 | likely |
| `NET-SSLSOCKET-NO-HOSTNAME` | SSLSocket connection without explicit hostname verification | high | MASVS-NETWORK-1 | CWE-297 | likely |
| `NET-GMS-PROVIDER-UPDATED` | GMS dynamic security provider updater invoked | info | MASVS-NETWORK-1 | CWE-327 | confirmed |
| `IPC-IMPLICIT-SERVICE-INTENT` | Implicit Intent used to start or bind a Service | high | MASVS-PLATFORM-1 | CWE-927 | likely |
| `PLAT-DEEPLINK-UNVALIDATED` | Deep-link URI routed to dangerous sink without scheme or host validation | medium | MASVS-PLATFORM-3 | CWE-939 | likely |
| `CODE-ENFORCED-UPDATE` | Play In-App Update enforcement configured | info | MASVS-CODE-2 | CWE-1104 | confirmed |
| `CODE-STRICTMODE-LEAK` | StrictMode policy left active in non-debug build | low | MASVS-RESILIENCE-3 | CWE-215 | likely |
| `RES-APP-INTEGRITY-CHECK` | APK signature or storage integrity check implemented | info | MASVS-RESILIENCE-2 | CWE-353 | confirmed |
| `RES-DEVICE-ATTESTATION` | Device hardware or Play Integrity attestation invoked | info | MASVS-RESILIENCE-1 | CWE-345 | confirmed |
| `RES-DEBUGGER-DETECTION` | Runtime debugger detection implemented | info | MASVS-RESILIENCE-4 | CWE-489 | confirmed |
| `RES-EMULATOR-DETECTION` | Runtime emulator / virtual-device detection implemented | info | MASVS-RESILIENCE-1 | CWE-693 | likely |

### Manifest / resource / graph rules (38)

`MANIFEST_RULES` in `audit/lib/rules_manifest.py` is pure data; payload
extraction and the decision live in `static_manifest.manifest_findings()`
(re-exported on `static.manifest_findings()`). Every id passed to `_mk()` must
exist here — a missing id raises `KeyError` (`MANIFEST-PINNING` was missing for
a long time and crashed the whole stage).

| Rule | Title | Severity | MASVS | CWE |
|---|---|---|---|---|
| `MANIFEST-DEBUGGABLE` | Application declares `android:debuggable=true` | high | MASVS-RESILIENCE-1 | CWE-489 |
| `MANIFEST-ALLOWBACKUP` | `android:allowBackup=true` (data extractable via backup transport) | medium | MASVS-STORAGE-1 | CWE-530 |
| `MANIFEST-CLEARTEXT` | `android:usesCleartextTraffic=true` | high | MASVS-NETWORK-1 | CWE-319 |
| `MANIFEST-NETSEC-CFG` | `network_security_config` weaknesses | medium | MASVS-NETWORK-1 | CWE-16 |
| `MANIFEST-EXPORTED-NO-PERM` | Exported component without permission guard | high | MASVS-PLATFORM-2 | CWE-926 |
| `MANIFEST-WEAK-PERM-GUARD` | Exported component guarded only by a normal protectionLevel platform permission | medium | MASVS-PLATFORM-2 | CWE-926 |
| `MANIFEST-EXPORTED-COMPONENTS` | Exported component inventory | info | MASVS-PLATFORM-2 | CWE-926 |
| `MANIFEST-EXPLICIT-EXPORT` | Component with intent-filter lacks explicit `android:exported` | info | MASVS-PLATFORM-2 | CWE-926 |
| `MANIFEST-DEEPLINK` | Deep link / App Link handler on exported component | medium | MASVS-PLATFORM-3 | CWE-939 |
| `MANIFEST-TASKAFFINITY` | Task hijacking exposure (taskAffinity/launchMode/reparenting) | medium | MASVS-PLATFORM-3 | CWE-1021 |
| `MANIFEST-CUSTOM-PERM` | Custom permission with weak protection level | medium | MASVS-PLATFORM-1 | CWE-732 |
| `MANIFEST-EXPORTED-PROVIDER-PATH` | Exported ContentProvider allows unrestricted URI permission grants | high | MASVS-PLATFORM-1 | CWE-732 |
| `MANIFEST-FILEPROVIDER-PATHS` | FileProvider configuration grants broad filesystem or external-storage access | high | MASVS-PLATFORM-1 | CWE-22 |
| `MANIFEST-DANGEROUS-PERMS` | High-risk dangerous permission requested | medium | MASVS-PRIVACY-1 | CWE-250 |
| `MANIFEST-APP-VISIBILITY` | App requests visibility into all installed packages | low | MASVS-PRIVACY-2 | CWE-200 |
| `MANIFEST-FLAG-SECURE` | No `FLAG_SECURE` protection on activity | info | MASVS-PRIVACY-1 | CWE-200 |
| `MANIFEST-ACCESSIBILITY-SERVICE` | App declares an AccessibilityService | high | MASVS-PLATFORM-3 | CWE-200 |
| `MANIFEST-PRIVILEGED-SERVICE` | App binds a highly privileged platform service | high | MASVS-PLATFORM-3 | CWE-250 |
| `PLAT-MEDIA-PROJECTION` | App declares screen-capture capability (MediaProjection) | high | MASVS-PLATFORM-3 | CWE-200 |
| `PRIV-USAGE-STATS` | App requests usage-access / running-task visibility | medium | MASVS-PRIVACY-2 | CWE-359 |
| `MANIFEST-LEGACY-STORAGE` | `android:requestLegacyExternalStorage=true` (Scoped Storage opt-out) | medium | MASVS-STORAGE-1 | CWE-530 |
| `MANIFEST-SDK` | Weak SDK levels or missing latest-platform protections | low | MASVS-CODE-1 | CWE-1104 |
| `MANIFEST-FRAMEWORK` | Cross-platform runtime framework detected | info | MASVS-RESILIENCE-1 | CWE-1107 |
| `MANIFEST-NO-PINNING` | No certificate pinning declared | info | MASVS-NETWORK-2 | CWE-295 |
| `MANIFEST-PINNING` | Certificate pinning configured in `network_security_config` | info | MASVS-NETWORK-2 | CWE-295 |
| `MANIFEST-V1-ONLY-SIGNING` | APK signed with legacy v1 JAR scheme only | medium | MASVS-RESILIENCE-1 | CWE-345 |
| `MANIFEST-SIGNING-MODERN` | APK signed with modern signature schemes (v2/v3+) | info | MASVS-RESILIENCE-1 | CWE-345 |
| `MANIFEST-AUTOVERIFY` | App Link intent-filter without autoVerify | info | MASVS-PLATFORM-3 | CWE-939 |
| `MANIFEST-BACKUP-RULES` | Backup / data extraction configuration rules | info | MASVS-STORAGE-1 | CWE-530 |
| `MANIFEST-SHARED-USER-ID` | Application declares android:sharedUserId | medium | MASVS-PLATFORM-1 | CWE-732 |
| `NET-PIN-STRENGTH` | Certificate pinning configuration strength analysis | low | MASVS-NETWORK-2 | CWE-295 |
| `MANIFEST-INSTALL-PACKAGES` | App requests package install permission (REQUEST_INSTALL_PACKAGES) | medium | MASVS-PLATFORM-1 | CWE-250 |
| `CHAIN-EXPORTED-PROVIDER-TRAVERSAL` | Reachable exported ContentProvider exposes broad paths or uncanonicalized openFile() | high | MASVS-PLATFORM-1 | CWE-22 |
| `CHAIN-PENDINGINTENT-HIJACK` | Mutable PendingIntent with implicit base Intent and no creator validation | high | MASVS-PLATFORM-3 | CWE-1022 |
| `CHAIN-EXPORTED-INPUT-SINK` | Untrusted input from an externally reachable component reaches a dangerous sink | high | MASVS-PLATFORM-3 | CWE-20 |
| `CHAIN-UNTRUSTED-KEY-MATERIAL` | Untrusted input used as key or IV material | medium | MASVS-CRYPTO-1 | CWE-320 |
| `MANIFEST-APPLINK-MISMATCH` | App Link autoVerify configuration or assetlinks mismatch | medium | MASVS-PLATFORM-3 | CWE-939 |
| `MANIFEST-USER-CA-LEGACY-SDK` | Legacy targetSdkVersion (< 24) trusts user-installed CAs by default | medium | MASVS-NETWORK-1 | CWE-295 |

Notable recent additions:

* `NET-TLS-VERSION` — legacy protocol strings left negotiable by
  `setEnabledProtocols(...)` or `SSLContext.getInstance(...)` (SSL, SSLv2/v3,
  TLSv1, TLSv1.1). Modern protocols (`"TLS"`, `TLSv1.2`, `TLSv1.3`) never
  match, and the lookahead rejects `TLSv1.0`-style variants.
* `MANIFEST-FILEPROVIDER-PATHS` — FileProvider `<paths>` resources
  (matched by their root element, not the `*_paths.xml` filename) that grant
  `root-path`/`external-path` access or a path that escapes its directory,
  cross-referenced against the provider that declares
  `FILE_PROVIDER_PATHS`. This is about the granted directory tree and is
  distinct from `MANIFEST-EXPORTED-PROVIDER-PATH`, which is about the
  component declaration itself.
* `NATIVE-SECRET` now recognises full GitHub (`ghp_`/`gho_`/`ghs_`/`ghu_`,
  `github_pat_`), Slack (`xox[baprs]-`) and Google `AIza` token shapes in
  addition to AWS/Stripe; every shape carries its full suffix length so a bare
  prefix in documentation text cannot match. These shapes also became
  `common.redact()` patterns, so a detected token never reaches a report.
* `MANIFEST-EXPORTED-NO-PERM` / `MANIFEST-EXPORTED-PROVIDER-PATH` — disabled
  components (`android:enabled="false"`) are excluded, and paired provider
  `readPermission` + `writePermission` guards follow reachability semantics
  (per Android specification, a `<permission>` omitting
  `android:protectionLevel` defaults to `normal` and does not qualify as a
  strong provider guard).
* Platform permission protection levels resolve through the reviewed,
  versioned evaluator in `audit/lib/android_permissions.py`, shared by the
  component reachability graph and the manifest guard decisions. Normal
  platform permissions (`android.permission.INTERNET` and peers) never imply
  privileged reachability: an exported component guarded only by one stays
  visible as `weak_permission_guarded` in the graph and emits
  `MANIFEST-WEAK-PERM-GUARD`. Dangerous permissions and special app access
  (`SYSTEM_ALERT_WINDOW`, `WRITE_SETTINGS`, …) are user-grantable
  permission gates, not signer-equivalent guards, and `BIND_*` service
  permissions keep their system-bound strong classification. Platform
  permission names absent from the reviewed data report an unknown
  protection level instead of an assumed one; declared custom permissions
  keep their declared level.
* `CHAIN-EXPORTED-PROVIDER-TRAVERSAL` / `CHAIN-PENDINGINTENT-HIJACK` — reachability
  chains composed by `static_graph.build_component_graph()` over the decoded
  manifest plus decompiled sources. Each is a *chain* rule and is deliberately not
  folded into the narrower rule that reported part of the same defect
  (`MANIFEST-EXPORTED-PROVIDER-PATH`, `MANIFEST-FILEPROVIDER-PATHS`,
  `IPC-PROVIDER-OPENFILE` for providers). The one pair that describes the *same*
  call site is `CHAIN-PENDINGINTENT-HIJACK` over `IPC-PENDING-MUTABLE`
  (`static._fold_chain_overlaps()`): the chain's conditions are a strict
  refinement, so the base rule's chained occurrences are dropped and only its
  uncovered locations survive, which keeps one mutable PendingIntent from being
  listed and scored twice.
* `CHAIN-EXPORTED-INPUT-SINK` / `CHAIN-UNTRUSTED-KEY-MATERIAL` — focused
  source→sink flow evidence composed by `static_flows.build_focused_flows()`
  (see *Focused component-to-sink flow evidence* above). They are emitted at
  `potential` confidence only and are additive to the broad single-surface
  rules: no folding removes the base rule's report.

## Framework fingerprinting

`static.detect_framework()` fingerprints the decoded tree for the runtimes
whose application logic is **not Java** — Flutter, React Native, Unity,
Xamarin, Cordova/Ionic and Capacitor — from markers such as
`assets/flutter_assets/`, `assets/index.android.bundle`,
`assets/capacitor.config.json` and `lib/<abi>/libflutter.so` (checked in
specificity order, so an incidental JNI library never masquerades as a
framework). When a runtime is found, the report header names it together with
the markers it was derived from, §6 Limitations states that code-level rules
covered the Android platform layer only, and an informational
`MANIFEST-FRAMEWORK` finding (MASVS-RESILIENCE-1, severity `info`) records the
same statement in JSON — which keeps it out of the risk score. A plain Java app
that merely bundles a JNI library is reported as `native`, which the native
`.so` rule surface already covers. The fingerprint is persisted in
`static.json` and `inventory.json`, so it survives `clean` and
`--no-decompile` re-runs, and `report` falls back to whichever file survives.

It is a coverage statement, not a control — deliberately not a positive control
(`POSITIVE_IDS`).

### Cross-platform asset & binary scanners (`audit/lib/static_crossplatform.py`)

When an APK bundles cross-platform assets or binaries, `static_crossplatform.py`
runs bounded offline extractors without duplicating Java AST rules:

* **React Native** — `assets/index.android.bundle` (plus raw `.hbc` bundles) and
  plain JS assets: parses Hermes bytecode headers and extracts printable strings
  for cleartext HTTP, redacted secrets, and unencrypted `AsyncStorage` keys.
* **Flutter** — `lib/<abi>/libapp.so`, `lib/<abi>/libflutter.so`, and
  `flutter_assets/`: checks BoringSSL/Dart VM runtime markers and extracts
  printable strings for cleartext endpoints and secrets.
* **Unity IL2CPP** — `assets/bin/Data/Managed/Metadata/global-metadata.dat` and
  `lib/<abi>/libil2cpp.so`: parses IL2CPP metadata header versions and scans
  bounded printable string pools.
* **Xamarin / .NET MAUI** — `assemblies/*.dll`, `assemblies.manifest`, and
  `assemblies.blob` / `assemblies.*.blob`: parses `XABA` directories, skips BCL
  assemblies using `assemblies.manifest` / ECMA-335 `Module` names, safely
  decompresses `XALZ` LZ4 payloads with a bounded pure-Python LZ4 block decoder
  (`XPLAT_MAX_DECOMPRESSED_BYTES`, 64 MiB default), and scans ASCII, UTF-16LE,
  and `.NET` `BSJB` `#US` user-string heap literals while masking credentials.
  When `scan.crossplatform.dotnet_semantic` is enabled (default), a bounded
  pure-Python ECMA-335 semantic extractor additionally recovers managed
  methods and calls with instruction-level provenance: PE32/PE32+ headers,
  the CLR directory, `BSJB` streams, the `#~`/`#-` table layout for the
  `Module`/`TypeRef`/`TypeDef`/`MethodDef`/`MemberRef` tables, and the IL
  instruction stream (full ECMA-335 operand-size table). Two evidence-backed
  signals fire at `potential` confidence only: a trust-all TLS certificate
  validation callback (a delegate body provably `ldc.i4.1; ret`) and a
  cleartext `http`/`ws` literal paired with a known network-send call in one
  method body. Every semantic finding carries an `il_provenance` block
  (extractor, assembly, declaring type, method, IL offset, metadata token)
  that renders in JSON and as SARIF `semanticProvenance` properties; this is
  method/call recovery, never decompilation, and it never replaces the
  string-level extractors. Metadata that cannot be parsed (portable-PDB
  tables, absurd row counts, truncated streams, non-CLI PE images) is refused
  with an explicit per-assembly `unsupported`/`not_managed` state and reason
  recorded in `coverage.crossplatform_scan.semantic_recovery` — unsupported
  versions fail visibly instead of silently claiming semantic coverage, and
  row/IL caps truncate honestly (`truncated` flags plus coverage notes).
* **Cordova** — `res/xml/config.xml` (only when root is `<widget>`) for
  insecure `<access>`, `<allow-navigation>`, `<allow-intent>`, `<content>`, and
  cleartext/WebView `<preference>`/`<feature>` directives, plus bounded JS/HTML
  assets under `assets/www/` (skipping `node_modules/`, vendor minified bundles,
  and `.map` source maps).
* **Capacitor** — `assets/capacitor.config.json` (`server.url`, `server.cleartext`,
  `server.androidScheme`/`iosScheme`, `server.allowNavigation`,
  `android.allowMixedContent`, `android.webContentsDebuggingEnabled`), plus
  bounded JS/HTML assets under `assets/public/`.

**Attribution is corroborated, never name-only.** A generic artifact — a
`.bundle` data file, an unrelated `assets/www` or `assets/public` directory, a
loose root-level `*.dll`, an `assemblies*.blob` without a store header — is
collected only when a framework-specific marker corroborates it: a well-known
path or file name (`assets/index.android.bundle`, a `<widget>` config.xml,
`cordova_plugins.js`, a parseable `capacitor.config.json`), a format magic
(Hermes bytecode, `XABA`/`XALZ`, a PE with CLI `BSJB` metadata), a sibling
`assemblies.manifest`, or the manifest fingerprint
(`MANIFEST-FRAMEWORK`) naming that runtime. Application-owned artifacts are
scanned before engine/runtime artifacts — Flutter's `libapp.so` and the iOS
`App` framework ahead of `libflutter.so`/`Flutter.framework`, user assemblies
ahead of BCL DLLs, app web assets ahead of vendor/minified bundles — so engine
bytes can never starve app logic; when the shared budget truncates the tail,
that truncation is recorded in the coverage counters, never silently dropped.

Large bundles and native snapshots are processed with **chunked bounded streaming**
configured via `config.json: scan.crossplatform` (`max_file_bytes` default
64 MiB, `max_total_bytes` default 128 MiB, `chunk_bytes` default 1 MiB) using
overlap buffers across chunk boundaries so secrets/URLs straddling chunk edges
are never missed. `static.json` (`coverage.crossplatform_scan`) and
`coverage.json` record `scanned_bytes` (`text_scanned_bytes + binary_strings_scanned_bytes`),
`opaque_bytes`, `skipped_cap_bytes`, and the active chunk/budget limits.
Expanded XALZ output is additionally bounded in aggregate
(`max_total_decompressed_bytes`, default 256 MiB) across every XABA entry and
standalone XALZ assembly: when the aggregate budget is spent, further entries
are skipped and the truncation is recorded (`decompressed_bytes`,
`decompression_truncated`, plus a coverage note), while the per-entry
decompression cap and LZ4-bomb guards stay unchanged.

Every artifact kind also publishes its **extraction depth** in
`coverage.crossplatform_scan.extraction_depth` (`max` plus `by_kind`) on a
fixed vocabulary — `fingerprint` (markers only), `strings/config` (string and
configuration recovery, e.g. Flutter/Unity/Xamarin snapshots and the WebView
configs), `api-usage` (known-API call arguments, e.g. storage keys extracted
from JS/Hermes), `il-methods` (managed method/call recovery with instruction
provenance — claimed for `xamarin_dll` only when the ECMA-335 semantic
extractor actually succeeded on at least one assembly in the scan) — and
states `control_data_flow: not_performed` explicitly.
Binary snapshots never claim more than string-level recovery, and no
control-flow or data-flow conclusion is drawn from strings alone.

JS/HTML asset text is scanned through a conservative, string-aware comment
stripper: `//` and `/* */` comments outside string literals are blanked
(newlines preserved so line numbers stay stable), a `://` sequence is never a
comment opener, and ambiguous input passes through unmodified — so
commented-out endpoints and storage calls do not fire while live code is
untouched. Web-storage key extraction distinguishes writes
(`setItem`/`multiSet`/bracket-or-property assignment/`Preferences.set`) from
reads (`getItem`/`get`): a sensitive key that is **written** to unencrypted
storage reports at medium severity, while a read-only reference reports as
informational (`storage_operation: "read"`) because a read alone persists
nothing. Cleartext endpoint matching is case-insensitive for the scheme,
covers cleartext `ws://` alongside `http://` (never `wss://`), and accepts
single-label intranet hosts only when they carry a port, path, or query and
are not placeholder words — so real intranet endpoints are not silently
dropped and template text does not flood the report.

| Rule | Title | Severity | MASVS | CWE |
|---|---|---|---|---|
| `XPLAT-RN-HERMES` | React Native Hermes bytecode bundle | info | MASVS-RESILIENCE-1 | — |
| `XPLAT-RN-CLEARTEXT` | Cleartext HTTP endpoint in React Native bundle | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-RN-SECRET` | Credential or API token in React Native bundle | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-RN-ASYNCSTORAGE` | React Native AsyncStorage key usage | medium | MASVS-STORAGE-1 | CWE-922 |
| `XPLAT-FLUTTER-METADATA` | Flutter Dart snapshot & BoringSSL engine metadata | info | MASVS-RESILIENCE-1 | — |
| `XPLAT-FLUTTER-CLEARTEXT` | Cleartext HTTP endpoint in Flutter snapshot or assets | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-FLUTTER-SECRET` | Credential or API token in Flutter snapshot or assets | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-UNITY-IL2CPP` | Unity IL2CPP compiled metadata detected | info | MASVS-RESILIENCE-1 | — |
| `XPLAT-UNITY-CLEARTEXT` | Cleartext HTTP endpoint in Unity IL2CPP metadata | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-UNITY-SECRET` | Credential or API token in Unity IL2CPP assets | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-XAMARIN-ASSEMBLIES` | Xamarin / .NET assembly bundle detected | info | MASVS-RESILIENCE-1 | — |
| `XPLAT-XAMARIN-CLEARTEXT` | Cleartext HTTP endpoint in Xamarin/.NET assemblies | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-XAMARIN-SECRET` | Credential or API token in Xamarin/.NET assemblies | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-XAMARIN-TLS-BYPASS` | Managed TLS certificate validation override in .NET assembly | medium | MASVS-NETWORK-2 | CWE-295 |
| `XPLAT-XAMARIN-CLEARTEXT-CALL` | Cleartext URL used in managed network call | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-CORDOVA-CONFIG` | Insecure Cordova WebView or origin configuration | medium | MASVS-PLATFORM-2 | CWE-749 |
| `XPLAT-CORDOVA-CLEARTEXT` | Cleartext HTTP endpoint in Cordova web assets | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-CORDOVA-SECRET` | Credential or API token in Cordova web assets | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-CORDOVA-STORAGE` | Sensitive key stored in unencrypted Cordova WebView storage | medium | MASVS-STORAGE-1 | CWE-922 |
| `XPLAT-CAPACITOR-CONFIG` | Insecure Capacitor server or WebView configuration | medium | MASVS-PLATFORM-2 | CWE-749 |
| `XPLAT-CAPACITOR-CLEARTEXT` | Cleartext HTTP endpoint in Capacitor web assets | medium | MASVS-NETWORK-1 | CWE-319 |
| `XPLAT-CAPACITOR-SECRET` | Credential or API token in Capacitor web assets | high | MASVS-STORAGE-2 | CWE-798 |
| `XPLAT-CAPACITOR-STORAGE` | Sensitive key stored in unencrypted Capacitor storage | medium | MASVS-STORAGE-1 | CWE-922 |

## iOS support (`.ipa`)

`.ipa` bundles are first-class targets: `--platform ios` forces the iOS routing
and `--platform auto` (the default) sends every `.ipa` to the iOS path and every
`.apk`/`.aab` to the Android one. An `.ipa` is read as a ZIP (`Payload/<App>.app/`,
main and sub-bundles) and flows through the same work-directory, report,
scoring and gating machinery as an APK — only the stage *implementations*
differ. Nothing is executed; the bundle is parsed, never installed.

| Stage | Runs for `.ipa`? | Notes |
|---|---|---|
| `inventory` | yes | `lib/ios/analyse.py:inventory_ipa()` — bundle id, display name, short/build version, `MinimumOSVersion`, executable name, framework fingerprint, ZIP entry count, SHA-256 → `inventory.json` |
| `static` | yes | `lib/ios/{ipa,macho,rules_ios,analyse}.py` — Info.plist, entitlements, `PrivacyInfo.xcprivacy`, bounded Mach-O parsing, the 57-rule iOS catalogue below + cross-platform bundle extraction |
| `apkid`, `sca` | **no** | Android-only (DEX/YARA). Skipped cleanly and recorded as not applicable, never as a failure |
| `sbom` | yes | `Frameworks/*.framework/Info.plist` (+ framework binary SHA-1), CocoaPods (`Podfile.lock` / `Manifest.lock`), SwiftPM (`Package.resolved`) |
| optional plugins | some | the three analyzers that declare `"platforms": ["android", "ios"]` (`osv_scanner`, `syft`, `mitmproxy`); the Android-only ones are skipped, not run against an iOS target |
| `mobsf` | yes | uploaded with `scan_type=ipa` |
| `dynamic` | yes | `lib/ios/dynamic_ios.py` + `audit/frida/ios/*.js` (below) |
| `report` | yes | iOS methodology section, SARIF `"ios"` rule tags, and `mastg_v2_ios.json` (24 tests) coverage |

`static --ios-optional-tools` (or `config.json: ios.enable_optional_tools`,
default `false`) lets the Mach-O analysis call the optional `rizin` and `ipsw`
helpers: the binary is resolved from `analyzers.rizin.binary` /
`analyzers.ipsw.binary` (code default `ipsw`), then from `PATH`, then from the
`plugins.container_image` analyzer container — and it records an honest
`unavailable` when none is present. `--exercise` and `--no-clear` are
Android-only and are logged and ignored on iOS.

### What the iOS static stage looks at

* **Info.plist** — App Transport Security (`NSAllowsArbitraryLoads`, weak TLS
  minimums, forward-secrecy exceptions), `UIFileSharingEnabled`, background
  UI snapshotting, registered custom URL schemes, `LSApplicationQueriesSchemes`,
  document types / open-in-place handlers, privacy usage descriptions, and
  embedded `.appex` extensions.
* **Entitlements** — read from `embedded.mobileprovision` and, independently,
  from the binary's `LC_CODE_SIGNATURE` blob: `get-task-allow` (debuggable),
  App Groups, Keychain access groups, iCloud containers, associated domains,
  development `aps-environment`, and privileged-sandbox / code-signing
  bypasses; when both sources are present, a profile/signature divergence
  (keys granted in only one source, or shared keys with different values) is
  reported explicitly.
* **`PrivacyInfo.xcprivacy`** — Required Reason API declarations, tracking and
  linked-data declarations, and a *missing* privacy manifest.
* **Mach-O** (main binary, embedded frameworks, app extensions) — bounded
  pure-Python parsing of headers, load commands and segments: PIE, stack-canary
  symbols, ARC, FairPlay `cryptid`, `__cstring` literals, and imported symbols
  (banned C string functions, `_dlopen`/`_dlsym`, `CCCrypt`, command execution;
  only undefined symbol-table and dyld-bind imports count — exports and
  locally defined symbols do not). A main binary that is missing, over the
  size cap, or unparseable is recorded as an explicit coverage gap rather than
  silently skipped.
* **Cross-platform assets** — `Frameworks/App.framework/App`,
  Unity `global-metadata.dat`, `*.jsbundle`, and bundled Capacitor/Cordova
  native bridge plugins.

Coverage counters are recorded per input: how many app extensions, frameworks
and privacy manifests were *seen* versus *inspected*, so a capped or truncated
bundle reads as "not inspected" rather than "nothing found". Hardening markers
(`IOS-MACHO-ENCRYPTED`, `IOS-MACHO-ANTIDEBUG`, biometric Keychain ACLs) are
informational or positive controls, never defects.

### iOS dynamic analysis

`lib/ios/dynamic_ios.py` instruments an authorized USB device, the Simulator,
or a Frida-Gadget-attached app (`--attach`, with a spawn → attach fallback for
non-jailbroken builds), loading `audit/frida/ios/` (custom operator hooks
follow the same confined `--hook` policy as Android — see *Custom Frida
hooks*):

| Hook | Observes |
|---|---|
| `_util_ios.js` | ObjC/Swift bootstrap primitives; never emits secret values |
| `01_keychain.js` | Keychain item classes, `kSecAttrAccessible` and `SecAccessControl` ACL flags, and each call's OSStatus outcome (never `kSecValueData`) |
| `02_network_ios.js` | `NSURLSession` / `NSURLConnection` / `Network.framework` endpoints with lifecycle phases: constructed (intent), attempt (task resumed / send started), outcome (completion/error) |
| `03_ssl_ios.js` | `SecTrust`, URLSession challenge delegates, Network.framework, BoringSSL — plus `--unpin` |
| `04_auth_ios.js` | `LAContext` biometric policy evaluation and the asynchronous reply outcome (success/failure/cancel/passcode fallback) |
| `05_webview_ios.js` | `WKWebView` / `WKUserContentController` script bridges and `UIWebView`, with per-navigation host/cleartext metadata |
| `06_privacy_ios.js` | `UIPasteboard` and `NSLog` (flags and lengths only) |

The order comes from `IOS_DEFAULT_HOOKS` (`lib/ios/dynamic_ios.py`), **not**
from `config.json: frida.hooks` — that key and `DEFAULT_HOOKS` are the Android
list, and nothing merges the two. Runtime events become `DYN-IOS-*` findings
through the platform-provider seam (`dynamic/common.py` + `lib/ios/events.py`),
which is what keeps the Android driver free of any `lib.ios` import.

iOS persistence deliberately differs from Android: the iOS driver does not
instrument child processes and does not run the exerciser, so
`dynamic/findings.json` carries **no** `process_coverage` and **no**
`exercise_coverage` keys. An empty dict would read as "measured, nothing
found"; the absent keys say "not measured".

Both drivers stamp a `runtime` block onto `dynamic/findings.json` with the
instrumentation lifecycle: whether the session attached, the agent loaded,
the hooks actually installed and fired (derived from the agent's own
bootstrap heartbeats — `unknown` when no heartbeat was retained), and the
passive-proxy lifecycle when one was requested (`requested`/`applied`/
`exported` plus the first error). A session that attached but never loaded
its agent cannot read as a measured run: the main pid stays out of
`instrumented_pids` (surfacing as an uninstrumented-process gap) and the
exported proxy state names the failure instead of "no traffic". iOS teardown
is guaranteed after a successful script load or any later failure: the
session is detached and a suspended spawn resumed in a `finally`.

There is no iOS passive-proxy implementation yet: `dynamic --proxy` /
`--proxy-engine` on an `.ipa` target is warned about and recorded as
requested-but-not-applied in the runtime block, never silently discarded.
Likewise the live mitmproxy capture path is ADB/Monkey-based and refuses an
iOS target (an `.ipa` workdir reaches `dynamic/mitmproxy/` analysis only
through an offline capture file — `.har`/`.jsonl`/`.json`/`.mitm`). iOS
bootstrap failures surface as `DYN-COVERAGE-GAP`: a missing ObjC bridge, a
native TLS module that could not be hooked, and absent `Security.framework`
exports are named rather than silently dropped.

Runtime findings claim only what the observed lifecycle proves: Keychain
accessibility/ACL claims require a successful `SecItemAdd`/`SecItemUpdate`
(`errSecSuccess`) — failed operations and `SecItemCopyMatching` queries are
attempts and never corroborate stored state or positive controls; network
events are tagged constructed/attempt/outcome, so a built URL or port-80
endpoint is informational intent while a resumed task or synchronous send
proves the cleartext attempt even when the exchange later fails; a cleartext
WebView navigation raises `DYN-IOS-NET-CLEARTEXT` directly; biometric events
carry the invoked policy and the reply outcome (success, failure, user/system
cancel, passcode fallback) so an invocation alone never reads as successful
authentication; and a cancelled server-trust challenge is recorded as the
rejection that was observed, without claiming a pinned certificate.

### Live-device smoke test (opt-in, manual)

`tests/test_ios_device.py` drives the real iOS dynamic stage against
connected hardware; it is skipped unless both variables are set — build the
`.ipa` with the Frida Gadget embedded and launch it on the device first (the
driver's spawn → attach fallback then attaches to the running `Gadget`
process):

```bash
SECAUDIT_IOS_DEVICE=1 SECAUDIT_IOS_IPA=/path/to/gadget.ipa \
  .venv/bin/python -m pytest -q tests/test_ios_device.py
```

The 10 s run asserts `dynamic/findings.json` is written and complete,
`run_manifest.json` records the dynamic stage, the `runtime` record shows a
real attach and a loaded agent (and that the injected script actually
executed, via a non-empty event capture), and event collection stayed inside
`dynamic.max_events`. Manual by design — no CI wiring, and only for apps you
are authorized to test.

### iOS rule catalogue (57)

`IOS_RULE_META` in `audit/lib/ios/rules_ios.py`. 44 are static (Info.plist,
entitlements, privacy manifest, Mach-O, cross-platform) and 13 are runtime
(`DYN-IOS-*`, emitted by the hooks above). Severity split: 10 `high`,
18 `medium`, 7 `low`, 22 `info`; 2 are positive controls
(`IOS_POSITIVE_IDS`) and 1 is redaction-registered (`IOS_REDACT_RULES`).
`DYN-IOS-*` rows are contract rows — their confidence is set per event in
`lib/ios/events.py`, not by a rule default.

| Rule | Title | Severity | MASVS | CWE |
|---|---|---|---|---|
| `IOS-ENT-APP-GROUPS` | App Groups shared container entitlement declared | info | MASVS-STORAGE-1 | CWE-922 |
| `IOS-ENT-ASSOCIATED-DOMAINS` | Associated Domains entitlement declared | info | MASVS-PLATFORM-1 | — |
| `IOS-ENT-DEBUGGABLE` | Debuggable entitlement (`get-task-allow=true`) | high | MASVS-RESILIENCE-1 | CWE-489 |
| `IOS-ENT-DEV-APS` | Development push notification entitlement (`aps-environment=development`) | low | MASVS-RESILIENCE-1 | CWE-489 |
| `IOS-ENT-ICLOUD` | iCloud container / key-value storage entitlement declared | low | MASVS-STORAGE-2 | CWE-312 |
| `IOS-ENT-KEYCHAIN-GROUPS` | Shared Keychain access groups declared | info | MASVS-STORAGE-1 | — |
| `IOS-ENT-PRIVILEGED-SANDBOX` | Privileged sandbox or code-signing bypass entitlement present | high | MASVS-RESILIENCE-1 | CWE-250 |
| `IOS-ENT-PROFILE-MISMATCH` | Code-signature entitlements diverge from provisioning profile | medium | MASVS-RESILIENCE-1 | CWE-347 |
| `IOS-PLIST-ATS-ARBITRARY-LOADS` | App Transport Security allows arbitrary cleartext loads | high | MASVS-NETWORK-1 | CWE-319 |
| `IOS-PLIST-ATS-WEAK-TLS` | App Transport Security weakens TLS version or forward secrecy | medium | MASVS-NETWORK-1 | CWE-326 |
| `IOS-PLIST-BACKGROUND-SNAPSHOT` | iOS background UI snapshotting not disabled in Info.plist | low | MASVS-PLATFORM-3 | CWE-200 |
| `IOS-PLIST-DOCUMENT-TYPES` | Document types / external file handlers declared in Info.plist | low | MASVS-PLATFORM-1 | CWE-20 |
| `IOS-PLIST-FILE-SHARING` | iTunes / Files document sharing enabled in Info.plist | medium | MASVS-STORAGE-1 | CWE-922 |
| `IOS-PLIST-KEYBOARD-OPEN-ACCESS` | Custom keyboard extension requests full Open Access | high | MASVS-PRIVACY-1 | CWE-200 |
| `IOS-PLIST-PRIVACY-PERMISSIONS` | Sensitive device privacy usage descriptions declared in Info.plist | info | MASVS-PRIVACY-1 | CWE-250 |
| `IOS-PLIST-QUERY-SCHEMES` | `LSApplicationQueriesSchemes` app enumeration list | info | MASVS-PRIVACY-1 | CWE-200 |
| `IOS-PLIST-URL-SCHEMES` | Custom URL schemes registered in Info.plist | info | MASVS-PLATFORM-1 | CWE-926 |
| `IOS-PLIST-APP-EXTENSION` | Embedded iOS app extension (`.appex`) surface declared | info | MASVS-PLATFORM-1 | — |
| `IOS-PRIVACY-MANIFEST-API` | `PrivacyInfo.xcprivacy` Required Reasons API declaration | info | MASVS-PRIVACY-1 | CWE-200 |
| `IOS-PRIVACY-MANIFEST-MISSING` | Main app bundle omits `PrivacyInfo.xcprivacy` manifest | info | MASVS-PRIVACY-3 | — |
| `IOS-PRIVACY-MANIFEST-TRACKING` | `PrivacyInfo.xcprivacy` declares tracking or linked data collection | low | MASVS-PRIVACY-3 | CWE-359 |
| `IOS-XPLAT-CAPACITOR-PLUGINS` | Capacitor/Cordova native JS bridge plugins bundled in IPA | info | MASVS-PLATFORM-2 | — |
| `IOS-MACHO-ALLOW-ANY-HTTPS` | Deprecated `allowsAnyHTTPSCertificate` selector in Mach-O | high | MASVS-NETWORK-2 | CWE-295 |
| `IOS-MACHO-ANTIDEBUG` | Anti-debugging APIs or indicators referenced in Mach-O | info | MASVS-RESILIENCE-4 | — |
| `IOS-MACHO-BANNED-STRING-IMPORT` | Mach-O binary imports unsafe C string function | medium | MASVS-CODE-4 | CWE-120 |
| `IOS-MACHO-CLEARTEXT` | Cleartext HTTP/WS endpoint in Mach-O `__cstring` literals | medium | MASVS-NETWORK-1 | CWE-319 |
| `IOS-MACHO-COMMAND-EXEC-IMPORT` | Mach-O binary imports shell/command execution symbol | medium | MASVS-CODE-4 | CWE-78 |
| `IOS-MACHO-CRYPTO-CCRYPT` | CommonCrypto symmetric cipher API (`CCCrypt`) imported | info | MASVS-CRYPTO-1 | — |
| `IOS-MACHO-CRYPTO-ECB` | ECB cipher mode indicator in Mach-O strings or symbols | high | MASVS-CRYPTO-1 | CWE-327 |
| `IOS-MACHO-CUSTOM-KEYBOARD` | Custom keyboard / extension point policy API referenced in Mach-O | info | MASVS-PRIVACY-1 | — |
| `IOS-MACHO-DOCUMENT-PICKER` | `UIDocumentPickerViewController` file import surface in Mach-O | info | MASVS-PLATFORM-1 | CWE-20 |
| `IOS-MACHO-DYNAMIC-LOADER-IMPORT` | Mach-O binary imports dynamic code loader (`_dlopen`/`_dlsym`) | low | MASVS-CODE-4 | CWE-426 |
| `IOS-MACHO-ENCRYPTED` | Mach-O binary carries FairPlay encryption (`cryptid!=0`) | info | MASVS-RESILIENCE-1 | — |
| `IOS-MACHO-NO-ARC` | Mach-O Objective-C binary appears compiled without ARC | medium | MASVS-CODE-4 | CWE-401 |
| `IOS-MACHO-NO-CANARY` | Mach-O binary references no stack smash canary symbols | medium | MASVS-CODE-4 | CWE-120 |
| `IOS-MACHO-NO-PIE` | Mach-O binary lacks Position Independent Executable (`MH_PIE`) | medium | MASVS-CODE-4 | CWE-119 |
| `IOS-MACHO-NSUSERDEFAULTS` | `NSUserDefaults` storage API referenced in Mach-O metadata | info | MASVS-STORAGE-1 | CWE-922 |
| `IOS-MACHO-PASTEBOARD` | `UIPasteboard` clipboard access in Mach-O metadata | low | MASVS-PRIVACY-1 | CWE-200 |
| `IOS-MACHO-SECRET` | Credential or secret-shaped literal in Mach-O strings | high | MASVS-STORAGE-2 | CWE-798 |
| `IOS-MACHO-SQL-INJECTION` | Unparameterized SQL format string in Mach-O literals | medium | MASVS-CODE-4 | CWE-89 |
| `IOS-MACHO-TLS-VALIDATION` | Custom TLS trust / URLSession challenge handling in Mach-O | info | MASVS-NETWORK-2 | — |
| `IOS-MACHO-UIWEBVIEW` | Deprecated `UIWebView` referenced in Mach-O metadata or symbols | medium | MASVS-PLATFORM-2 | CWE-749 |
| `IOS-MACHO-UNENCRYPTED` | Mach-O binary lacks FairPlay encryption (`cryptid=0`) | info | MASVS-RESILIENCE-1 | — |
| `IOS-MACHO-WEAK-CRYPTO-IMPORT` | Mach-O binary imports legacy CommonCrypto hash (MD5/SHA1) | medium | MASVS-CRYPTO-2 | CWE-327 |
| `DYN-IOS-KEYCHAIN` | iOS Keychain API operation observed at runtime | medium | MASVS-STORAGE-1 | CWE-922 |
| `DYN-IOS-LOG-SENSITIVE` | Potentially sensitive payload logged via `NSLog` | medium | MASVS-PRIVACY-1 | CWE-532 |
| `DYN-IOS-NET-CLEARTEXT` | iOS runtime cleartext HTTP request or WebView navigation | high | MASVS-NETWORK-1 | CWE-319 |
| `DYN-IOS-NET-OBS` | iOS runtime network request observed | info | MASVS-NETWORK-1 | — |
| `DYN-IOS-PRIV-CLIPBOARD` | iOS `UIPasteboard` read or write observed at runtime | medium | MASVS-PRIVACY-1 | CWE-200 |
| `DYN-IOS-SSL-OBS` | iOS TLS trust check observed at runtime | info | MASVS-NETWORK-2 | — |
| `DYN-IOS-SSL-PINNING-ACTIVE` | iOS TLS server-trust challenge rejected by app at runtime | info | MASVS-NETWORK-2 | — |
| `DYN-IOS-SSL-TRUST-DISABLED` | iOS Network.framework TLS peer authentication disabled at runtime | high | MASVS-NETWORK-2 | CWE-295 |
| `DYN-IOS-SSL-UNPIN` | iOS TLS validation bypassed by unpin mode | high | MASVS-NETWORK-2 | — |
| `DYN-IOS-SSL-WEAK-TLS` | iOS Network.framework configured with deprecated minimum TLS version | medium | MASVS-NETWORK-2 | CWE-327 |
| `DYN-IOS-WEBVIEW` | iOS WebView navigation or script bridge observed at runtime | medium | MASVS-PLATFORM-2 | CWE-749 |
| `DYN-IOS-AUTH-BIOMETRIC` | iOS LocalAuthentication biometric prompt invoked | medium | MASVS-AUTH-2 | CWE-287 |
| `DYN-IOS-AUTH-BIOMETRIC-BOUND` | iOS Keychain biometric ACL configured | info | MASVS-AUTH-2 | — |

### iOS coverage and honesty

Scoring, confidence weighting, baseline suppression, cross-engine dedupe and
`--fail-on` gating are platform-neutral: an `IOS-*` finding scores exactly like
an Android one. Control coverage rolls up from the 57 iOS taxonomy entries in
`audit/lib/catalog/rule_taxonomy.json` (`ios_rules`) against the 24 active
`mastg_v2_ios.json` tests, and report §6 states the iOS limits plainly:
client-side only, bounded Mach-O inspection without full ARM64 decompilation,
partial coverage of non-native frameworks (Flutter/React Native/Unity bundles),
and runtime testing performed with operator-owned test accounts.

## Dynamic analysis

Frida hooks run in a *suspended spawn*: the app is installed (when a sibling
directory matching the APK stem exists, e.g. `apks/com.example.app/` alongside
`apks/com.example.app.apk`, and contains split `.apk` files, `device.install()`
uses `adb install-multiple` with the base and split APKs), its process is
spawned and frozen, the script is loaded, then the process is resumed. The driver
then verifies the resumed activity (`dumpsys activity activities`) and delivers
the launch intent (`am start -n <pkg>/<launchActivity>`, from the inventory, with
a `monkey` fallback) if the process did not resume into it directly. Nothing is
ever sent to a third party beyond what the app itself sends.

### Session preservation (`--no-clear`) & automated exerciser (`--exercise`)

* By default, `dynamic.run()` clears app data (`pm clear`) before spawning and
  uninstalls the app afterwards (`dynamic.uninstall_after: true`). Passing
  `--no-clear` (or setting `dynamic.clear_data: false`) skips both `pm clear`
  and post-run uninstall so an analyst can authenticate once on the device or
  emulator and keep session state across repeated runs.
* Opting into `--exercise [none|components|ui|full]` (or setting
  `dynamic.exercise` in `config.json`; Android-only, ignored on `--platform ios`)
  runs a bounded, package-confined exerciser after `07_ipc.js`'s 2.5s
  component hook installer settles (interactive `duration=0` TTY runs with
  exercising enabled enforce a 120s deadline on the exerciser before prompting):
  * `components`: reads extracted `static.json` / `inventory.json` (or
    `apktool/AndroidManifest.xml`), filters fallback `manifest.deeplinks`
    through exported and permission checks, allocates targets round-robin across
    exported activities, `<intent-filter>` `<data>` deep-link URIs, and custom
    (non-protected) broadcast receiver actions up to
    `dynamic.exercise_max_components` (default 25, hard cap 200), and drives
    validated `am start` / `am broadcast` calls. Disabled, non-exported,
    targetSdk 31+ blocked, signature-protected, unsafe, and protected system
    actions are skipped and recorded with explicit reasons.
  * `ui`: runs bounded `uiautomator dump` + `input tap` traversal (up to
    `dynamic.exercise_ui_steps`, default 15, hard cap 100) strictly restricted to
    nodes belonging to `<package>` (ignoring SystemUI/Settings and destructive
    labels such as logout/delete-account, and never logging password input
    text), followed by a bounded package-constrained `monkey -p <package>` burst
    (up to `dynamic.exercise_monkey_events`, default 25, hard cap 500) with
    `--pct-touch 100 --pct-appswitch 0 --pct-motion 0 --pct-syskeys 0 --pct-anyevent 0 --pct-majornav 0`.
    Foreground package checks (`dumpsys activity activities`) recover back to
    `<package>` if a tap redirects externally.
  * `full` (also selected by a bare `--exercise` flag): runs `components` then `ui`.
* Exercised vs. skipped targets and UI metrics are recorded under
  `exercise_coverage` in `dynamic/findings.json` and surfaced via `coverage.py`,
  `coverage.json`, and §1.1 / JSON report (`metadata.dynamic_coverage`, or
  `coverage.dynamic` under `--compact-json`).

### Java bridge realities

* Frida 17 no longer injects the `Java` bridge into scripts. `dynamic.load_scripts()`
  concatenates, in order: `_util.js` → `globalThis.__SEC = <opts>` →
  `frida_tools/bridges/java.js` → hook scripts → `__boot()`. Options must come
  before the hooks (they read `__SEC` at load time) and `__boot()` must run last;
  reordering silently disables `--spoof`/`--hide-root`/`--unpin`. If you
  reinstall Frida and hooks stop firing, check that this file still resolves.
* **`__safe(fn)` calls `fn()` with no receiver.** A callback that reads `this`
  (for example `self.getPrimaryClip()`) throws and is swallowed as `null`, so
  those hooks capture `var self = this` first (`10_privacy.js` does).
  Hooks that only read parameters (02_storage.js) never hit this.
* **Java *field* reads return a `Java.Field` proxy**, so `String()` on them
  prints `Java.Field{holder: …}` rather than the value; unwrap with `.value`.
* **Classes load later than the installer runs.** A plain `Java.use()` fails
  silently, so hooks go through the shared `__install(name, attempts, apply)`
  from `_util.js` (240 × 50 ms) and report `hook_unavailable` instead of
  failing quietly. `09_emulator.js` is a documented exception (it hooks only
  process-loaded framework classes), and `10_privacy.js` / `11_deviceprivacy.js`
  maintain their own local retry loops to avoid bridge contention.
* **An *app* class must only be hooked once the app itself has loaded it.**
  Issuing the hook while the process is still suspended makes the bridge
  force-load a duplicate `Class` object, so the replacement never runs and
  nothing reports the gap — measured on a device. 07_ipc.js hooks each
  activity class from the deferred enumeration of loaded classes instead; the
  first activity a process creates is therefore usually already past when its
  hook attaches.

### Process naming and multi-process coverage

On Android 15, `frida` enumerates processes by app *label* (e.g. "Vuln
Fixture"), not package name. The toolkit spawns the package directly, attaches
to that spawned PID, and polls `adb shell pidof <package>` plus `adb shell ps`
to detect child/companion processes (`:remote`, WebView `sandboxed_process*`) or
re-spawned PIDs. `dynamic.enable_child_gating` defaults to `false`: on
Android 15 emulators the `child-added` attach wedges frida-server's one-device
dispatcher — for the WebView's isolated sandboxed renderers *and* for plain
app-uid forks — freezing the target for the rest of the window (the resumed
renderer never answers, and once one call wedges even the cleanup `resume`
cannot go through). Enable it only where the host+image pair is proven. When
enabled, `dynamic.run()` attaches forked child PIDs; WebView/Chromium
sandboxed renderers (resolved via a bounded `ps` identity check) are resumed
uninstrumented and recorded as a coverage gap instead of attached, because
attaching to the isolated process is the wedge itself. When the Frida
device/session lacks child-gating support, `dynamic.run()` cleans up any
registered listener, falls back gracefully to discrete process-discovery
checkpoints (post-launch, post-exercise, pre-detach — recording
`child_gating_fallback_reason`), and always resumes failed child-attach PIDs so
the target never deadlocks (short-lived children that exit strictly between
checkpoints may not be observed when child gating is unavailable). Any
uninstrumented child or Zygote-forked process is recorded in
`dynamic/findings.json` (`process_coverage`) and emitted as a
`DYN-COVERAGE-GAP` (`uninstrumented_child_process`) rather than omitted
silently.

### Bounded event collection

Every hook event — Frida callbacks on the main agent, the child-gating
scripts, the iOS driver, and the driver's own synthetic events — is collected
under a hard cap: `dynamic.max_events` (default 20000) in total and
`dynamic.max_events_per_hook` (default 5000) per hook family, so one chatty
hook (a busy logging callback, a polling `getInstalledPackages`) cannot starve
the other families or exhaust host memory on a long session. Retention is
first-N per family, so the launch window — where the interesting
crypto/storage calls happen — survives. A session that hits the cap is never
reported as a clean one: the dropped counts are persisted as
`event_truncation` in `dynamic/findings.json` (with a per-hook breakdown),
warned at persist time, and surfaced in the report's §1.1 "Dynamic Runtime &
Exercise Coverage" table ("Hook events dropped by the collection cap") and its
SUMMARY line (`events_dropped=N (retained=M)`). Raise the caps for a
known-chatty target; values outside 1..1000000 are rejected by config
validation, and a per-hook cap above the total is clamped (with a warning).
Separately from cap truncation, events the classifier could not represent
(malformed payloads, unrecognised hooks, an unresolvable iOS event
classifier) are counted in `skipped_events`/`skipped`, and the log-tag
filter's engagements — drops as well as the sensitive lines it kept and
reported — in `filtered_events`/`filtered`; both surface in the same
coverage table ("Hook events skipped by the classifier", "Log-tag filter
engagements (drops and sensitive lines reported)") and the SUMMARY line
(`events_skipped=N`, `tag_filter_engaged=N`).  When the findings derivation
itself fails, the events the artefact fails to represent are recorded under
`unrepresented_events` (never as classifier skips).

With `--unpin`, `04_ssl.js` also covers Android Network Security Config
(`NetworkSecurityTrustManager.checkPins` / `checkServerTrusted`), Conscrypt
`TrustManagerImpl.checkTrustedRecursive`, and Kotlin OkHttp 4 pinning
(`CertificatePinner['check$okhttp']` and `OkHostnameVerifier`). For `--platform
ios` (or `.ipa` targets), `audit/lib/ios/dynamic_ios.py` loads `audit/frida/ios/*.js` with the
Objective-C bridge, supports `--attach` (and automatic attach fallback to a running PID or
Frida-Gadget when `spawn()` is unsupported on non-jailbroken builds), and feeds
`dynamic.collect_observations()` for `observations.json` arbitration.

### frida-server

Server binaries are fetched over HTTPS only and verified against the SHA-256
digest published by the GitHub release API (or `frida.checksums` /
`SECAUDIT_FRIDA_SHA256`) before decompression. A missing checksum aborts the
download: an unverified root-level binary is worse than no dynamic analysis.
For high-assurance deployments, pin the SHA-256 checksums in `config.json`
under `frida.checksums` (mapping asset names to hex digests) or via the
`SECAUDIT_FRIDA_SHA256` environment variable; if unpinned, the digest is fetched
over the network and a warning is logged. A long-lived server can go stale —
`ensure_running()` re-pushes it, but if the app disappears from frida's process
list, kill and re-push manually.

### Custom Frida hooks (`--hook`)

`--hook PATH` (repeatable, on `dynamic` and on `all --with-dynamic`) appends
operator-written Frida hook scripts after the built-ins, on both platforms
(Android `load_scripts()`, iOS `load_ios_scripts()`). They are a manual-tester
escape hatch, with a deliberate confinement policy:

- **Trusted roots.** Every path must resolve inside a directory declared under
  `frida.custom_hook_dirs` (relative config entries resolve against the
  toolkit root; a relative `--hook` argument resolves against the process
  working directory; the shipped default root is the built-in hook directory).
  An explicit empty list disables custom hooks entirely. Traversal out of the
  declared roots and symlinked hook paths are rejected, as are missing files,
  non-`.js` payloads, empty scripts, scripts above
  `frida.max_custom_hook_bytes` (default
  256 KiB) and requests above `frida.max_custom_hooks` (default 16). Any
  rejection fails the stage (`StageUnavailable` → `not_run`, exit `2` under
  `--strict`) *before* any device work: an operator who asked for
  instrumentation must never get a silently reduced session.
- **Device-only.** The scripts are read as UTF-8 text and concatenated into
  the Frida agent bundle — they are never executed, evaluated, or spawned on
  the host. Each script is read exactly once at resolution time and its
  SHA-256 recorded from those bytes, so a file rewritten after resolution can
  never change what the device executes, and the recorded hash always
  describes the delivered payload.
- **Ordering.** The bootstrap order is unchanged: `_util(.js)` first, then the
  `__SEC` options, then the Java/ObjC bridge, then the built-in hooks from
  `frida.hooks` (or the iOS list), then the custom scripts in `--hook` order,
  and the `__boot()` bootstrap always last — a custom script cannot reorder
  itself ahead of the bridge or the bootstrap.
- **Provenance.** The loaded scripts are stamped into
  `work/<slug>/dynamic/findings.json` under `runtime.custom_hooks` (name,
  confined path, SHA-256, size) and carried onto the run manifest's `dynamic`
  entry as `custom_hooks`, so a session that ran custom instrumentation is
  auditable from the manifest alone. Runs without `--hook` record nothing —
  their manifests stay byte-identical to earlier output.

### Timing

APIs called within the first ~50 ms of process start can still be missed, so
the app must be re-exercised after the hooks settle (`--duration` should exceed
that window; an app that only calls an API during a cold start needs a second
run). `09_emulator.js` reports every spoof as an event so the report can show
exactly which environment control was active.

### DYN rules

`dynamic._collect_keys()` (implemented in `dynamic/events.py`) turns raw hook
events into findings. Repeated
runtime events of the same rule collapse into one finding with an `occurrences`
count, so a polled location API does not flood the score. Collapse keys on the
call site *and* the payload's name-like subject (a preference/DataStore key, a
log tag, a JS bridge name, a SQL table, an iOS keychain class — names the
finding's evidence already reports, never values), so distinct subjects
written from one call site stay distinct findings (info-level observations
keep the coarse call-site roll-up, and app-controlled subjects are capped per
call site — beyond twenty the remainder folds into one finding that says how
many subjects were omitted, while a single overflowing subject is retained as
an ordinary named finding — so report size stays bounded).

| Rule | Title | Severity | MASVS | Confidence | Event |
|---|---|---|---|---|---|
| `DYN-CRYPTO-ECB` | ECB cipher mode used at runtime | high | MASVS-CRYPTO-1 | confirmed | `Cipher.getInstance("…/ECB/…")` |
| `DYN-CRYPTO-LEGACY` | Legacy cryptographic algorithm (MD5/SHA-1/HmacMD5/…) used at runtime | medium | MASVS-CRYPTO-2 | confirmed | `MessageDigest`, `Mac`, `Signature` |
| `DYN-CRYPTO-KEYSTORE` | Key material not held in Android Keystore | high | MASVS-CRYPTO-1 | potential | `Cipher.init` with non-Keystore key |
| `DYN-CRYPTO-LOW-ITERATIONS` | Low PBKDF2 iteration count (< 10000) used at runtime | medium | MASVS-CRYPTO-2 | confirmed | `SecretKeyFactory.generateSecret(PBEKeySpec)` |
| `DYN-CRYPTO-PRNG-STATIC-SEED` | Static or caller-supplied seed into `SecureRandom` at runtime | high | MASVS-CRYPTO-1 | likely | `SecureRandom` `$init`/`setSeed` |
| `DYN-CRYPTO-KEY-BINDING` | KeyGenParameterSpec authentication binding configured | info | MASVS-CRYPTO-1 | confirmed | `KeyGenParameterSpec.Builder` |
| `DYN-STORE-SENSITIVE` | Sensitive value stored at runtime | medium | MASVS-STORAGE-1 | likely | SharedPreferences / MMKV writes |
| `DYN-STORE-EXTERNAL` | Data written to external storage at runtime | medium | MASVS-STORAGE-1 | confirmed | `FileOutputStream` on external path |
| `DYN-NET-CLEARTEXT` | Cleartext HTTP request at runtime | high | MASVS-NETWORK-1 | confirmed | URL/OkHttp with `http://` |
| `DYN-NET-OBS` | Network: cleartext to allowlisted host (…) | info | MASVS-NETWORK-1 | confirmed | Allowlisted cleartext endpoint |
| `DYN-SSL-UNPIN` | TLS validation or hostname verification bypassed by unpin mode | high | MASVS-NETWORK-2 | confirmed | `unpin_accept`, `unpin_hostname`, `unpin_okhttp` |
| `DYN-SSL-CUSTOM-TM` | Custom TrustManager accepted a certificate | medium | MASVS-NETWORK-2 | potential | `checkServerTrusted` accepted |
| `DYN-SSL-OBS` | TLS trust check / hostname verdict observed | info | MASVS-NETWORK-2 | confirmed | trust checks, hostname verifier, WebView SSL errors |
| `DYN-SSL-PINNING-ACTIVE` | Certificate pinning validated at runtime | info | MASVS-NETWORK-2 | confirmed | `pinning_active` |
| `DYN-WEB-SSL` | WebView proceeds through SSL error | critical | MASVS-NETWORK-2 | confirmed | `SslErrorHandler.proceed()` |
| `DYN-WEBVIEW` | WebView setting enabled at runtime | high | MASVS-PLATFORM-2 | confirmed | file access / universal access flags |
| `DYN-WEBVIEW-BRIDGE` | JS bridge attached at runtime | high | MASVS-PLATFORM-2 | confirmed | `addJavascriptInterface` |
| `DYN-WEBVIEW-HTTP` | WebView loads cleartext URL | high | MASVS-NETWORK-1 | confirmed | `loadUrl` with `http://` |
| `DYN-WEB-OBS` | WebView: cleartext to allowlisted host (…) | info | MASVS-NETWORK-1 | confirmed | `loadUrl` to allowlisted host |
| `DYN-WEB-INTENT-REDIRECT` | WebView handles `intent:` scheme redirect | medium | MASVS-PLATFORM-2 | confirmed | `shouldOverrideUrlLoading` with `intent:` |
| `DYN-WEBVIEW-SETTINGS` | WebView setting observed at runtime | info | MASVS-PLATFORM-2 | confirmed | `WebSettings.*` (`surface_unmatched_events`) |
| `DYN-WEBVIEW-LOAD` | WebView loaded URL at runtime | info | MASVS-PLATFORM-2 | confirmed | `loadUrl` (`surface_unmatched_events`) |
| `DYN-EXEC` | Native command executed at runtime | high | MASVS-PLATFORM-1 | confirmed | `Runtime.exec`, `ProcessBuilder.start` |
| `DYN-DETECTOR` | Integrity detector present | info | MASVS-RESILIENCE-1 | confirmed | RootBeer / native detector class loaded |
| `DYN-DETECTOR-VERDICT` | Integrity detector verdict observed | info | MASVS-RESILIENCE-1 | confirmed | RootBeer verdicts (`surface_unmatched_events`) |
| `DYN-IPC-EXTRAS` | Activity consumes Intent extras | medium | MASVS-PLATFORM-3 | likely | `Activity.onCreate` with extras |
| `DYN-IPC-COMPONENTS` | Discovered app components | info | MASVS-PLATFORM-1 | confirmed | `enumerateLoadedClasses` |
| `DYN-IPC-PENDING` | PendingIntent created at runtime | info | MASVS-PLATFORM-3 | confirmed | `PendingIntent.getActivity` (`surface_unmatched_events`) |
| `DYN-CONTENT-RESOLVER` | ContentResolver query executed at runtime | info | MASVS-PLATFORM-1 | confirmed | `ContentResolver.query` (`surface_unmatched_events`) |
| `DYN-LOG-SENSITIVE` | Sensitive data in log | medium | MASVS-PRIVACY-1 | likely | `android.util.Log` with sensitive pattern |
| `DYN-CRYPTO-DEVICE-LOCK` | Secure screen lock checked at runtime | info | MASVS-CRYPTO-2 | confirmed | `KeyguardManager.isDeviceSecure/isKeyguardSecure` |
| `DYN-RES-DEBUGGER-DETECT` | Runtime debugger check observed | info | MASVS-RESILIENCE-4 | confirmed | `android.os.Debug.isDebuggerConnected/waitingForDebugger` |
| `DYN-RES-EMULATOR-DETECT` | Emulator-detection probe observed | info | MASVS-RESILIENCE-1 | confirmed | `libc.so` QEMU / `ro.kernel.qemu` probes |
| `DYN-RES-STRICTMODE` | StrictMode policy configured at runtime | low | MASVS-RESILIENCE-3 | confirmed | `StrictMode.setThreadPolicy/setVmPolicy/enableDefaults` |
| `DYN-CODE-ENFORCED-UPDATE` | Play In-App Update API invoked at runtime | info | MASVS-CODE-2 | confirmed | `AppUpdateManagerFactory.create` |
| `DYN-COVERAGE-GAP` | Hook unavailable (class never loaded) | info | — | confirmed | `hook_unavailable` |
| `DYN-HOOK-ERROR` | Hook installer error | low | — | confirmed | installer/perform/boot errors |

The privacy (`10_privacy.js`: `DYN-PRIV-CLIPBOARD`, `DYN-AUTH-BIOMETRIC`,
`DYN-AUTH-BIOMETRIC-BOUND`, `DYN-AUTH-TOKEN`, `DYN-PRIV-PACKAGE-QUERY`) and
device-privacy (`11_deviceprivacy.js`: `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-SMS`,
`DYN-PRIV-LOCATION`) rules are tabled in their sections below.

Noisy logcat tags (`cr_`, `chromium`, `egl`, `opengl`, `chatty`,
`inputdispatcher`, `libc`, `art`, `zygote`, `system`) are filtered only after
the sensitivity check: a sensitive line under a noisy tag is still reported as
`DYN-LOG-SENSITIVE` — as a `potential` lead, since the framework-chatter tag
makes app attribution uncertain — and never silently dropped, a non-sensitive
noisy line is dropped, and a non-sensitive normal line is dropped entirely
rather than reported as noise. Every filter engagement — drops and rescued
sensitive lines alike — is counted in `filtered_events` (per-hook in
`filtered`); `skipped_events` (per-hook in `skipped`) is reserved for events
the classifier could not represent (malformed payloads, unrecognised hooks,
an unresolvable iOS event classifier). Both surface as coverage notes
(§1.1 / Dynamic Runtime & Exercise Coverage) rather than affecting the score.

## Frida hook catalogue

Order comes from `config.json: frida.hooks`, mirrored by the `DEFAULT_HOOKS`
fallback list in `dynamic/hooks.py` (consumed by `dynamic/run.py`). Hooks
communicate only through `_util.js`'s `__send()`; turning
events into findings is `dynamic._collect_keys()`.

| Hook | Classes hooked | Events |
|---|---|---|
| `01_crypto.js` | `javax.crypto.Cipher`, `SecretKeySpec`, `SecretKeyFactory`, `Mac`, `MessageDigest`, `Signature`, `SecureRandom`, `String` | transformations, IVs, PBKDF2 iterations, MAC/signature algorithms, static PRNG seeds, keystore-backed keys |
| `02_storage.js` | `SharedPreferences$Editor`(Impl) (`putString`/`putInt`/`putBoolean`/`putLong`/`putFloat`/`putStringSet`), Jetpack DataStore (`MutablePreferences`, `DataStoreImpl`), `FileOutputStream` overloads, Tencent MMKV | sensitivity, `in_external` file writes, DataStore & MMKV writes |
| `03_network.js` | `java.net.URL`, OkHttp `RealCall`, `HttpURLConnectionImpl`, `SSLSocketFactory` | cleartext URLs, hosts |
| `04_ssl.js` | `X509TrustManager`, `HostnameVerifier`, Conscrypt `TrustManagerImpl`, `HttpsURLConnection`, OkHttp `CertificatePinner` (including R8 subclasses/discovery), `CronetEngine$Builder`, native `libssl`/`libflutter`/`libcronet` verify hooks, WebView `SslErrorHandler`/`WebViewClient` | trust outcomes, pinning violations & bypasses, native TLS hook telemetry, SSL error handling |
| `05_root.js` | `Runtime`, `ProcessBuilder`, `PackageManager`, `libc.so` (`openat`, `open`, `access`, `faccessat`, `stat`, `lstat`, `fstatat`, `fopen`, `strstr`, `__system_property_get`), and detector classes | `su`/root probes (observation + `--hide-root`), detector *presence* and verdicts |
| `06_webview.js` | `WebView`, `WebSettings`, `WebViewClient` | JS enabled, file access, JS bridges, loaded URLs |
| `07_ipc.js` | `PendingIntent`, `ContentResolver`, manifest-listed / superclass-resolved `Activity`/`Service`/`BroadcastReceiver` lifecycle | Intent extras (data URI query strings stripped), component discovery across unobfuscated & R8-renamed classes |
| `08_logs.js` | `android.util.Log` | level, tag, length and a sensitive-keyword hit — never the message body |
| `09_emulator.js` | `android.os.Build`, `Build$VERSION`, `SystemProperties`, `System`, `File`, `Unsafe`, X509/HttpsURLConnection + `RootBeerNative`/native `libc.so` & `PackageManager` checks (for `--unpin`/`--hide-root`) | every spoof / hide-root action actually performed |
| `10_privacy.js` | `ClipboardManager`, `BiometricPrompt` (+androidx), legacy `FingerprintManager`, `AccountManager`, `ApplicationPackageManager` | privacy/auth events (below) |
| `11_deviceprivacy.js` | `TelephonyManager`, `SmsManager`, `LocationManager` | device-privacy events (below) |
| `12_sqlite.js` | `SQLiteDatabase`, `SupportSQLiteDatabase`, `RoomDatabase` | SQLite/Room query shape, table hints, inline literals (`DYN-STORE-READBACK`, `DYN-STORE-SQLI`) — never row values |
| `13_provider_file.js` | `ContentResolver`, `ContextWrapper.openFileOutput` | ContentProvider mutations & file modes (`DYN-IPC-PROVIDER-WRITE`, `DYN-STORE-FILE-MODE`) — keys and flags only |
| `14_ui_capture.js` | `NotificationManager`, `ClipboardManager`, `Window`, `MediaProjectionManager`, `DisplayManager` | notification visibility/extras keys, clipboard writes, `FLAG_SECURE` / screen capture (`DYN-PLAT-NOTIFICATION`, `DYN-PRIV-CLIPBOARD-WRITE`, `DYN-PLAT-SCREEN-CAPTURE`) |
| `15_native_load.js` | `System.load*`, `Runtime.load*` | native shared library load provenance and writable paths (`DYN-NATIVE-LOAD`) |
| `16_analytics.js` | Firebase Analytics, AdMob, AppsFlyer, Adjust, Mixpanel, Facebook AppEvents, Amplitude | optional runtime SDK inventory (`DYN-PRIV-ANALYTICS`) without `hook_unavailable` noise |

## Privacy hooks (`10_privacy.js`)

A tenth hook observes the privacy/authentication surface that static rules can
only guess at: clipboard **reads**, `BiometricPrompt.authenticate` (both the
crypto-bound and the presence-only overload), the legacy
`FingerprintManager.authenticate`, `AccountManager.getAuthToken` and
installed-app enumeration. Findings land in `DYN-*` rules that merge with
their static counterparts where they describe the same issue:

| Event | Rule | Severity | Notes |
|---|---|---|---|
| `clipboard_read` | `DYN-PRIV-CLIPBOARD` | medium | complements the write-side `IPC-CLIPBOARD-LEAK` |
| `biometric_authenticate` without `CryptoObject` | `DYN-AUTH-BIOMETRIC` | medium | merges into `AUTH-BIOMETRIC-NO-CRYPTO` |
| `biometric_authenticate` with `CryptoObject` | `DYN-AUTH-BIOMETRIC-BOUND` | info | the intended use; deliberately **not** aliased |
| `account_token` | `DYN-AUTH-TOKEN` | medium | MASVS-AUTH-1; token *type* and account type, never the value |
| `installed_packages_query` | `DYN-PRIV-PACKAGE-QUERY` | info | merges into `PRIV-APP-VISIBILITY` (MASVS-PRIVACY-2), not the manifest permission rule |

The hook reports **flags, never secret values**: clipboard contents become a
length and a keyword hit, tokens become an account/token type. Every
`getAuthToken` overload (the `Activity` form, the `notifyAuthFailure` form and
the deprecated 5-arg form) and both the `int` and the API-33 typed-flag forms
of `getInstalledPackages`/`getInstalledApplications` are hooked, so a request
through any of them is still observed. Hook order is `config.json: frida.hooks`,
with the same list as the `DEFAULT_HOOKS` fallback in `dynamic/hooks.py` —
keep the two in sync.

The classes are late-loading (see above), so every hook goes through a retrying
`install(name, attempts, apply)` and reports `hook_unavailable` when a class
never appears — and a hook whose class never loads becomes an informational
`DYN-COVERAGE-GAP`, installer failures a low `DYN-HOOK-ERROR`. A failed hook is
visible in the report, not silently dropped.

## Device privacy hooks (`11_deviceprivacy.js`)

An eleventh hook observes the device-privacy surface that static rules only
pattern-match: `TelephonyManager` identifier getters, `SmsManager` sends and
`LocationManager` requests. Like `10_privacy.js` it reports **flags, never
values** — the method name for identifier reads, the destination *length* for
SMS (the body is never read), the provider name for location requests — and
every class goes through the retrying `install(name, attempts, apply)`:

| Event | Rule | Severity | Merges into |
|---|---|---|---|
| `device_id_read` | `DYN-PRIV-DEVICE-ID` | medium | `PRIV-DEVICE-ID` |
| `sms_send` | `DYN-PRIV-SMS` | high | `PRIV-SMS` |
| `location_request` | `DYN-PRIV-LOCATION` | medium | `PRIV-LOCATION` |

## Binary & SDK triage plugin (APKiD)

APKiD (`analyzers.apkid.enabled`, manifest under `audit/plugins/apkid/plugin.json`)
provides optional compiler, packer, obfuscator, anti-analysis, and tracker SDK
triage, emitting `work/<slug>/findings.apkid.json`.

* **License and boundary:** APKiD is dual-licensed under `GPL-3.0-or-later` /
  Commercial license. SecAudit never imports APKiD Python modules or bundles YARA
  signatures; it invokes the optional `apkid` CLI strictly as an external
  subprocess (`apkid -j`) and degrades cleanly to `unavailable` when the CLI is
  not installed.

External analyzers are driven through the subprocess plugin host
(`audit/lib/plugins/runner.py`), which discovers `audit/plugins/<name>/plugin.json`
manifests, runs each `runner.py` entry in its own process group with a minimal
environment (no host credentials; `.env` loading is blocked for isolated
children unless `plugins.inherit_env` is set, and the config handoff is
deny-by-default — see below), enforces per-plugin timeouts, and reports an
honest status: `ok | ran_no_findings | not_run | unavailable | error | timeout |
denied_network`. Both `sec-audit apkid` and `sec-audit all` execute APKiD
through this plugin host and record its status, duration, budget, and hashes
into `run_manifest.json`. A plugin declaring `network: required` is refused
(`denied_network`) under the local-only posture unless `plugins.allow_network` is
set; children inherit the full environment only when `plugins.inherit_env` is set
(off by default, trusted first-party plugins only).

**Deny-by-default config handoff.** The config document a child receives via
`SECAUDIT_PLUGIN_CONFIG` is built from a minimal standard context — the
plugin's own name, the target slug and package when the work directory's
inventory recorded one, and the work directory the child was launched with —
plus exactly the top-level config sections the manifest's `config_keys` list
declares (e.g. `"config_keys": ["analyzers", "budgets"]`), and only when the
effective config actually carries them. Every bundled manifest declares the
sections its runner, its backing module, and the shared helpers read
(`analyzers.<name>.*` options, `budgets.*` timeouts, `plugins.*` env/network
posture, the `tools` SDK resolution, the `device`/`frida` knobs the
objection prepare-target path consults, and the `scan`/`report`/`sca` knobs
specific analyzers consult); nothing else crosses the boundary. A custom
operator key — a token under a made-up section, for instance — reaches a
child only when a manifest explicitly declares its section by name, and the
top-level keys of every handed document ride the plugin run result (persisted
into the run manifest entry on successful runs), so no operator value crosses
silently. `config_keys` (plural, forwarded sections) is a distinct field from
`config_key` (singular, the dotted enable-flag path); using one where the
other belongs fails manifest validation with an error naming both. The
allowlist governs the host handoff only — it is not a sandbox: a child run
with `SECAUDIT_PLUGIN_CONFIG` unset (direct manual invocation of a runner)
falls back to the repository's own `audit/config.json` and is outside this
boundary. A successful run records the top-level keys the child's config
document actually contained as `config_keys_forwarded` in its
`run_manifest.json` entry, so an operator can audit what crossed per plugin
and per run.

**Bounded capture and strict artefact acceptance.** Everything a plugin child
writes is read through hard bounds: captured stdout/stderr are retained only up
to a per-stream cap (reading continues past the cap so the child never blocks
on a full pipe), and the artefact the child produces is consumed through the
same strict health reader the report loader uses — a symlinked artefact (or
symlinked intermediate directory) is refused without following it, the file
must be a regular file inside the work directory, and byte, item and JSON
depth limits are enforced before anything is parsed. The caps are derived from
measured legitimate sizes (the direct analyzers' own 16–32 MiB output caps;
the bundled adapters' few-hundred-finding ceilings), so only pathological or
hostile output hits them. Before a run may be classified `ok`, every finding
in the artefact must adapt through the canonical finding schema — the same
adapter the report loader applies later — so a finding the host accepted can
never be rejected by the report, and a malformed, oversized, symlinked or
schema-invalid artefact is an honest `error` (with the artefact discarded),
never a clean zero-finding result. A timed-out child's whole process group is
killed, so an analyzer cannot orphan workers past its deadline.

**Kernel-boundary network isolation.** A manifest's `network: "denied"` is
enforced at the kernel boundary where the host allows it, not only by
convention: under `plugins.network_isolation: "auto"` (the default) every
denied-network plugin child is launched inside a fresh network namespace.
Because `unshare --net` alone needs `CAP_SYS_ADMIN` in the initial user
namespace — which an unprivileged analyst user never has — the host probes,
once per process, which form the kernel actually permits: the plain
`unshare --net <cmd…>` (root/privileged sessions) or the rootless container
pattern `unshare --user --map-root-user --net <cmd…>` (unprivileged users;
the child holds capabilities only inside its own new user namespace). Inside
the namespace the child sees itself as uid 0 mapped back to the invoking
user, host file access stays bounded by that user's rights, and the child
cannot re-enter the host network namespace. `optional`-network plugins
(mitmproxy live capture) are never wrapped, because a fresh netns has `lo`
down and would break the loopback listener, and
`plugins.network_isolation: "off"` restores convention-only behaviour
verbatim. Two manifests declare a per-plugin opt-out
(`"network_isolation": false`) for the same loopback reason: `objection` and
`r2frida` must reach local services over host loopback (the adb server on
`127.0.0.1:5037`, Frida and radare2 endpoints) that a fresh netns cannot
provide, so their `denied` declaration stays convention-only. Where no form
is permitted (no `unshare` binary in the standard paths or PATH, or the
kernel/seccomp policy refuses both) the child launches exactly as before and
a loud warning — shown once per run, stating the host reason and the first
affected plugin — fires, and every denied child that reaches the launch step
records `network_isolation: "netns"` or `"convention-only"` on its run
result, which the plugin stage persists into its `<stage>.status.json`
marker and so into `run_manifest.json` — a consumer can tell a hardened
launch from a degraded one per plugin, not only from the console; a child
that never launched (`not_run`, refused, or unavailable before launch)
records no posture, and no new status is introduced for the degraded case.
The stronger guarantee remains the container route: analyzers executed
through the `plugins.container_image` fallback run with `--network=none`
plus `--cap-drop=ALL`, which this setting cannot weaken. Broader sandbox
primitives (bubblewrap and friends) are future work, not implemented here.

A manifest's optional `platforms` list (e.g. `["android", "ios"]`) declares which
targets an analyzer serves; a plugin that omits it is Android-only, so an
Android-only analyzer is skipped cleanly on `.ipa` targets instead of being run
against them. `lib/pipeline.py:plugin_spec()` reads it, and a test keeps the
declarations and the iOS-capable set in sync.

* **Optional Semgrep plugin (`semgrep`):** disabled by default
  (`analyzers.semgrep.enabled: false`). Requires the `static` stage to run
  first (scans decoded `apktool/` and decompiled `jadx/sources/` trees). Invokes
  `semgrep scan --json --metrics=off` strictly as a subprocess
  (`LGPL-2.1-or-later` engine) using **local rules only**
  (`audit/plugins/semgrep/rules/`, curated Java/Kotlin rules for SQLi/ContentProvider injection, WebView JS bridge/`evaluateJavascript`, PendingIntent mutability/`FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT`, Intent redirection, Zip Slip, insecure TrustManager, and weak cipher/static IV, contained within the repository root); Semgrep
  Registry rules and remote configs are rejected to preserve offline execution
  and license compliance. Findings reuse `rules_code.classify_path()` for
  third-party/platform filtering, pass through `common.redact()`, map onto SecAudit canonical rule IDs via `schema.CANONICAL_ALIASES` for cross-engine deduplication, and persist to
  `findings.semgrep.json` together with the engine's own run-health record: the
  artefact carries `errors_count` plus capped, redacted `errors` samples and the
  skipped-target count/samples (`paths_skipped`), and self-declares
  `scan_health` as `partial` whenever the engine reported errors or skipped a
  target it did not analyze. A partial scan records the existing `partial`
  stage status (instead of a clean `ok`) in `run_manifest.json`, surfaces as a
  §1.1 coverage note, and keeps `ran_no_findings` from reading as a clean
  zero-finding result — an incomplete scan can never pass for a complete one.
  Artefacts written before this record existed stay readable; they carry no
  scan-health claim in either direction. Local rules carrying a
  `min_target_sdk` metadata gate are skipped (and counted in
  `skipped_target_sdk`) when the decoded manifest's `targetSdkVersion` is
  lower, matching the core scanner's gate semantics — an unknown SDK never
  gates a rule. Use `./sec-audit plugins --list` or
  `./sec-audit plugins --name semgrep --apk <apk>` to run directly (explicit
  `--name` overrides `enabled: false`, and `--skip <name>` excludes plugins; in
  `all`, `--skip plugins` skips all optional plugins except `apkid`, while
  `--skip semgrep` or `--skip osv_scanner` skips individual optional plugins). Note that each
  plugin manifest's `command` field documents the external tool invocation while
  the plugin host executes `<venv-python> entry --apk --workdir`.
* **Optional Androguard plugin (`androguard`):** disabled by default
  (`analyzers.androguard.enabled: false`). Invokes `androguard` (`Apache-2.0`)
  strictly in an isolated offline subprocess (`audit/plugins/androguard/_inspect.py`;
  never imported into the SecAudit host process) to inspect non-root embedded DEX
  archives, `resources.arsc` integrity, APK signer certificate digest algorithms,
  and DEX API cross-references (`DexClassLoader`, `Runtime.exec`, `System.load`,
  `WebView.addJavascriptInterface`). Filters third-party SDK and platform classes
  via `rules_code.classify_path()`, redacts output through `common.redact()`, and
  writes `findings.androguard.json`. Run directly via
  `./sec-audit plugins --name androguard --apk <apk>` (set
  `analyzers.androguard.python_bin` if `androguard` lives in a separate venv).
* **Optional Rizin plugin (`rizin`):** disabled by default
  (`analyzers.rizin.enabled: false`). Invokes `rizin` (`LGPL-3.0-or-later`)
  strictly as an external offline subprocess against bounded `lib/<abi>/*.so`
  libraries safely streamed from the APK ZIP (with Zip Slip, symlink, entry-size,
  total-size, and library-count caps). Analyzes ELF import tables for OS command
  execution, banned unbounded string functions, weak crypto/PRNG imports,
  dynamic `dlopen` loaders, and `ptrace` anti-debug indicators while skipping
  well-known third-party framework runtimes when configured (`skip_thirdparty: true`),
  redacts all output via `common.redact()`, and writes `findings.rizin.json`.
  Per-library output is characterized against the expected `ij;iij` structure
  (info block + imports list, empty imports being a valid negative): scanner
  errors, timed-out or partial responses, or a run without engine-version
  evidence are recorded in `metadata.scanner_errors` /
  `metadata.libraries_unverified` / `metadata.timed_out_libraries` and surfaced
  as an explicit `RIZIN-SCAN-INCOMPLETE` finding so empty engine output can
  never read as a clean result. Run
  directly via `./sec-audit plugins --name rizin --apk <apk>`.
* **Optional Exodus tracker data plugin (`exodus`):** disabled by default
  (`analyzers.exodus.enabled: false`). Runs strictly as a data-only offline
  subprocess matching bundled curated tracker reference signatures
  (`audit/plugins/exodus/trackers.json`, or a local `analyzers.exodus.trackers_file`
  database) against bounded DEX `class_defs`, decoded manifest components, and
  optional endpoint hostnames (`match_network_signatures` is `false` by default to
  avoid false positives from benign documentation/legal URLs, and uses DNS
  label/suffix-boundary matching when enabled) — zero `AGPL-3.0` Exodus application
  code is bundled, imported, or executed. Emits `EXODUS-TRACKER` findings
  (`MASVS-PRIVACY-2`, `CWE-359`) through `common.redact()` into
  `findings.exodus.json`. Run directly via `./sec-audit plugins --name exodus --apk <apk>`.
* **Optional Syft SBOM plugin (`syft`):** disabled by default
  (`analyzers.syft.enabled: false`). Invokes `syft` (`Apache-2.0`) strictly as
  an offline external subprocess (`syft scan -q -o syft-json file:<apk>`) with
  update checks disabled (`SYFT_CHECK_FOR_APP_UPDATE=false`), streaming stdout
  caps, and process-group timeouts. Catalogues bundled Maven, JavaScript, native,
  and multi-ecosystem packages into `findings.syft.json` (`SYFT-COMPONENT`,
  `MASVS-CODE-3`, `CWE-1357`) alongside a supplementary schema-validated
  CycloneDX 1.5 BOM (`sbom.syft.cdx.json` when `export_cyclonedx: true`; runs
  after `sbom.cdx.json` in `all`, and is merged/deduplicated into `sbom.cdx.json`
  + `sbom.spdx.json` whenever `sbom` runs afterward). If `syft` is not
  installed, SecAudit's built-in `sca`/`sbom` discovery (`META-INF/*.version`,
  DEX signatures, `BuildConfig`, and native `.so` banners/`DT_SONAME`) continues
  offline without external tools. Run directly via
  `./sec-audit plugins --name syft --apk <apk>`.
* **Optional r2frida native runtime plugin (`r2frida`):** disabled by default
  (`analyzers.r2frida.enabled: false`). Invokes `r2frida` (`MIT`) strictly via
  external sandboxed `r2` subprocess (`r2 -q -e cfg.sandbox=true ... frida://...`)
  on an explicitly authorized local emulator or USB ADB device (remote TCP
  targets disallowed), inspecting live shared-library loads and process memory
  mappings (`\ij;\ilj;\dmj`). Flags mutable/writable `.so` loads
  (`R2FRIDA-MUTABLE-LIBRARY-LOAD`), non-JIT `rwx` memory regions
  (`R2FRIDA-RWX-MEMORY`), and active app native libraries
  (`R2FRIDA-NATIVE-LIB-LOADED`) while excluding Frida's own agent libraries and
  degrading cleanly to `unavailable` when `r2`, `r2frida`, `frida-server`, or a
  connected device is absent. Run directly via `./sec-audit plugins --name r2frida --apk <apk>`.
* **Optional mitmproxy passive capture plugin (`mitmproxy`):** disabled by default
  (`analyzers.mitmproxy.enabled: false`; ZAP remains the only default proxy).
  Supports strictly offline `.har`/`.jsonl`/`.json` and offline `.mitm`
  decoding (`mitmdump -q -n -r ...`), or analyst-mode IPv4 loopback live capture
  (`--listen-host 127.0.0.1 --mode regular`; `localhost` normalizes to
  `127.0.0.1`, and `listen_port: 0` picks an ephemeral port with bind-race retry)
  using our bundled read-only observer addon (`_passive_addon.py`) and an
  isolated throwaway `HOME`/`XDG_CONFIG_HOME` (so user `~/.mitmproxy/config.yaml`
  scripts/modifiers never load). Live capture is Android-only: an `.ipa` /
  iOS-inventory target without an offline capture file degrades to
  `unavailable` naming the offline alternative, while offline analysis stays
  platform-neutral. Request/response modification, active scanning,
  fuzzing, replay, arbitrary user scripts, and `--ssl-insecure` are prohibited;
  `mitmproxy` is never imported into the SecAudit host; and live device captures
  are serialized across processes via a workspace file lock (recommend `--jobs 1`
  under long durations) while restoring any prior device `http_proxy`
  unconditionally in `finally`. Emits redacted `MITM-*` findings
  (`findings.mitmproxy.json`) and redacted flow summaries
  (`dynamic/mitmproxy/mitmproxy_passive.json`). Run directly via
  `./sec-audit plugins --name mitmproxy --apk <apk>`.
* **Optional Objection analyst-mode plugin (`objection`):** disabled by default
  (`analyzers.objection.enabled: false`; SecAudit's in-house Frida hooks remain
  the pipeline default). Invokes `objection` (`GPL-3.0-only`, strictly external
  subprocess, never imported or bundled) on an authorized local emulator or USB
  device using a strict read-only inspection allowlist (`env`,
  `android keystore list`, `android hooking list activities|services|receivers`,
  `memory list modules`; APK patching/signing, bypasses, remote `-N` targeting,
  and shell/file transfer commands are blocked; by default
  `analyzers.objection.prepare_target` is `false` so live mode does not install
  or launch targets—set `prepare_target: true` to opt into auto-starting cached
  `frida-server`, installing missing APKs, and launching for `attach`, noting
  that any already-installed matching package ID on the device is reused without
  APK hash verification. Before attaching in `attach` mode the plugin also
  detects targets suspended by Android's cached-apps freezer (cgroup v2
  `frozen 1` under `/sys/fs/cgroup/uid_<uid>/pid_<pid>/`), which frida-core
  cannot ptrace-attach to (the injection stop never arrives and the attach
  times out): with `prepare_target: true` it thaws the app (`am unfreeze`) and
  re-foregrounds it so it is not immediately re-frozen between commands;
  otherwise the stage degrades to `unavailable` with remediation guidance;
  a target that re-freezes between the check and a later attach fails that
  command with the same `unavailable` classification (`objection exited 1: …`,
  no extra remediation text), and with `prepare_target: true` the plugin
  re-thaws it once per command before the failure stands) or parses saved
  analyst session
  transcripts (`dynamic/objection/session.log`, or `analyzers.objection.session_file`
  confined within `workdir` or the repository root — absolute paths outside
  these directories are rejected; transcripts under `$HOME` or elsewhere
  must be copied into `work/<slug>/dynamic/objection/` before use; symlinks
  and symlinked ancestor directories are also rejected)
  offline. Emits redacted `OBJECTION-*` findings (`findings.objection.json`,
  flagging shared writable `.so` loads via `OBJECTION-MUTABLE-MODULE-LOAD`,
  app-private `.so` loads via informational `OBJECTION-APP-PRIVATE-MODULE-LOAD`,
  and shared external `env` paths via `OBJECTION-SANDBOX-ENV`) and session
  observations (`dynamic/objection/objection_session.json`). Run directly via
  `./sec-audit plugins --name objection --apk <apk>`.

* **Optional experimental taint plugin (`flowdroid`):** disabled by default and
  **double-gated** — it only runs when `analyzers.flowdroid.enabled: true` in
  config *and* `SECAUDIT_EXPERIMENTAL=1` in the environment (manifests marked
  `"experimental": true` never run on the config flag alone). FlowDroid
  (LGPL-2.1) is invoked strictly as an external subprocess (`flowdroid` binary
  via `analyzers.flowdroid.binary`, or a jar via `analyzers.flowdroid.jar` +
  `java`); no LGPL code is imported or bundled. Sources/sinks come from the
  curated spec `audit/data/flowspec.json` (validated against the vendored
  MASWE catalogue). Taint results are emitted as `FLOW-<SOURCE>-<SINK>`
  findings in `findings.flowdroid.json` at **`potential` confidence only**
  (they corroborate static rules via `canonical_rule_id` but never promote
  confidence), with the taint path preserved as `code_flows` so SARIF renders
  it as `codeFlows`. Benchmark the adoption gates (≥1 true critical/high on
  the vulnerable fixture, <5 min/APK, <4 GB peak RSS, <20% FP on the labelled
  fixtures) with
  `.venv/bin/python scripts/benchmark_protocol.py --plugin flowdroid --out bench.json`
  (the harness prints the measurement as JSON and writes it to `--out`; it never
  writes `BENCHMARK.md` — the recorded measurement there is a hand-written
  adoption record). The gates are enforced, not assumed: TP/FP/FN come only
  from the shared occurrence evaluator over committed label documents
  (`tests/precision/plugins/<plugin>/`, occurrence-expectations-v1 with the
  fixture APK and its SHA-256 pinned as the case input), so a run that emits
  nothing on every fixture always rejects; every benchmarked APK needs a
  hash-verified label document, and a fired rule the label universe does not
  cover blocks the FP measurement instead of reading as zero. The time budget
  follows each plugin's documented basis (per APK here; per flagged library
  for capa/Ghidra, scaled by the count the plugin artefact itself reports),
  and peak memory is the sampled concurrent child-process-tree RSS from
  `/proc`, with the kernel's waited-children maximum recorded as a floor. The
  measurement document separates input-derived deterministic fields (gate
  thresholds, manifest, command shape, fixture/label/data-file hashes,
  environment) from measured ones (durations, memory, per-run status,
  verdict). In this environment the FlowDroid benchmark is *rejected* because
  the tool is not installed.
  Run directly via
  `SECAUDIT_EXPERIMENTAL=1 ./sec-audit plugins --name flowdroid --apk <apk>`.

* **Optional analyst-mode deep-native plugins (`capa`, `ghidra`):** disabled by
  default and **triple-gated** — `analyzers.<name>.enabled: true` *and*
  `analyzers.<name>.analyst_mode: true` (an explicit analyst decision, because
  a headless RE run is expensive) *and* `SECAUDIT_EXPERIMENTAL=1`. Both run
  strictly as external subprocesses (capa is Apache-2.0; Ghidra is Apache-2.0
  via its headless analyzer with a read-only SecAudit post-script) and analyse
  **only the .so libraries the ELF hardening/JNI stage already flagged** under
  `work/<slug>/static.json`, capped at `analyzers.<name>.max_libraries`
  (deterministically sorted). capa output maps curated capability rules to
  `CAPA-*` findings; Ghidra's import/export summary maps to `GHIDRA-*`
  findings (dynamic-loader / command-exec / raw-SSL imports, plus a
  corroborating `GHIDRA-JNI-EXPORTS` info finding linked via
  `canonical_rule_id: NATIVE-JNI-EXPORT`). Everything is emitted at
  **`potential` confidence only**, all text passes `common.redact()`, and
  unmapped capa rules are counted in the artefact's meta instead of silently
  dropped. Gate (<10 min per flagged library, scaled by the library count each
  plugin artefact itself reports) is measured with
  `scripts/benchmark_protocol.py --plugin capa` / `--plugin ghidra` (JSON to
  stdout, or to `--out FILE`) under the same enforced adoption rules as the
  FlowDroid benchmark above — labelled TP evidence from
  `tests/precision/plugins/<plugin>/`, label-universe coverage, sampled
  tree-RSS, and deterministic/measured separation; the recorded measurements
  live in the hand-written `audit/plugins/{capa,ghidra}/BENCHMARK.md` adoption
  records.
  Like every optional analyzer's plugin-local ids (RIZIN-*, MITM-*, EXODUS-*, …),
  `CAPA-*`/`GHIDRA-*` findings score and render normally but do not add rows to
  the MASVS control matrix in §1.2 — only catalogue-mapped rules roll up there.
  Run directly via
  `SECAUDIT_EXPERIMENTAL=1 ./sec-audit plugins --name capa --apk <apk>`
  (with `analyzers.capa.enabled` + `analyzers.capa.analyst_mode` set).

| Rule | MASVS | Severity | Description |
|---|---|---|---|
| `PACKER-PROTECTED` | `MASVS-RESILIENCE-3` | medium | Commercial packer or runtime protector wrapping DEX bytecode |
| `PACKER-OBFUSCATOR` | `MASVS-RESILIENCE-3` | info | Bytecode obfuscator or minifier (ProGuard, R8, DexGuard) |
| `PACKER-ANTI-ANALYSIS` | `MASVS-RESILIENCE-1` | info | Anti-debug, anti-VM, or anti-disassembly checks |
| `TRACKER-SDK` | `MASVS-PRIVACY-2` | info | Bundled third-party tracker or analytics SDK signature |

Repeated runtime events of the same rule are collapsed into one finding with
an `occurrences` count (mirroring the static scanner; the collapse keys on the
call site and the payload's name-like subject, so distinct keys or tags at one
call site stay distinct findings — info-level observations keep the coarse
call-site roll-up, and subjects are capped per call site), so a polled
location API does not flood the score.

The static counterparts cover the same issues in decompiled code:
`CODE-DESERIALIZE` (`ObjectInputStream.readObject`), `PRIV-DEVICE-ID`,
`PRIV-SMS`, `PRIV-LOCATION`, `CRYPTO-WEAK-CIPHER` (bare `"DES"`/`"RC4"` cipher
names, which default to ECB+PKCS5), `CRYPTO-KEYSTORE-NO-AUTH` (a
`KeyGenParameterSpec.Builder` chain without `setUserAuthenticationRequired`),
`PLAT-OVERLAY-WINDOW` (overlay window types) and the positive control
`NET-CERT-PINNING`. On the manifest side, `MANIFEST-ACCESSIBILITY-SERVICE`
flags any `<service>` bound with `BIND_ACCESSIBILITY_SERVICE`.

### Running the optional plugins

Every optional analyzer above is driven through the same two entry points:

```bash
./sec-audit plugins --list                       # name, enablement, offline/network, license
./sec-audit plugins --name rizin --apk apks/app.apk    # run one plugin now
./sec-audit plugins --name semgrep --name rizin   # several at once (--name repeats)
./sec-audit plugins --skip exodus --apk apks/app.apk   # run all enabled, minus one
```

* `--name` **overrides `enabled: false`** — the config flag is the gate for
  unattended runs (`all`, CI), an explicit `--name` is the analyst decision.
* `--name` and `--skip` both repeat; `--skip` wins over `--name` for the same
  plugin. An unknown `--name` exits with status `2`.
* With neither flag the stage runs every plugin that is enabled in config —
  `apkid` is never in that set, because it has its own stage (and always runs
  inside `all` when its own config flag is on).
* With an explicit `--name`, only the named plugins run and only their results
  are written: nothing is recorded for the plugins you did not name, even when
  they are enabled in config.
* In `all`, `--skip plugins` skips every optional plugin (apkid still runs
  unless skipped by name); `--skip <name>` skips one.
* Each plugin that runs writes its own artefact under `work/<slug>/` and records
  status/budget/duration into `run_manifest.json`, exactly as when it runs
  inside `all`.

## SCA (dependency-check)

The CVE database lives beside the tool at
`tools/dependency-check/data/odc.mv.db` and is primed from the NVD API:

```bash
# put this in .env (see .env.example), not in config.json:
# NVD_API_KEY=<free key: https://nvd.nist.gov/developers/request-an-api-key>
: "${NVD_API_KEY:?set NVD_API_KEY in the environment first}"
nvd_prop="$(mktemp)" && printf 'nvd.api.key=%s\n' "$NVD_API_KEY" > "$nvd_prop" \
  && chmod 600 "$nvd_prop"
tools/dependency-check/bin/dependency-check.sh --updateonly --propertyfile "$nvd_prop"
rm -f "$nvd_prop"
```

* Re-run after a long gap; the incremental download takes about a minute.
* The toolkit reads the key only from `NVD_API_KEY` in `.env`/environment (no
  secret on disk or in config). It hands the key to dependency-check through a
  0600 throwaway `--propertyfile` (`nvd.api.key=…`), never on the command
  line — dependency-check 13.x has no environment channel for the key, and an
  argv value is readable from the process table for the whole scan.
* Three scan strategies are tried in order: the APK directly (dependency-check
  >= 6 understands APK files), every `*.jar`/`*.aar` inside the extracted
  archive tree, then a synthetic project dir with those jars copied in.
* **Verifying a primed database:** a stale `odc.mv.db` copied from elsewhere makes
  the NVD analyzer do zero work while still printing "Analysis Complete". Scan a
  known-vulnerable jar as a smoke test — `commons-collections-3.2.1.jar` must
  report `CVE-2015-6420` (CVSS 9.8):
  ```bash
  curl -sO https://repo1.maven.org/maven2/commons-collections/commons-collections/3.2.1/commons-collections-3.2.1.jar
  ./sec-audit sca  # after placing the jar inside a test APK
  ```
* Most Android apps are DEX-only, so there is nothing for CPE matching to bite
  on and the stage will honestly say so: when `sca.json`'s `db_state`
  self-declares that no dependency carries package identifiers, the stage is
  recorded as `partial` (with that reason) instead of a clean run, and the
  report renders a §1.1 coverage note quoting the state — `0` CVE findings
  never reads as "no vulnerable libraries bundled" (a db_state that
  self-declares no usable report at all — `no report …` /
  `unreadable report: …` — takes the `error` path instead: a scan that
  failed is not partial coverage). It earns its keep when the app bundles
  `.aar`/`.jar`, ships plugin jars under `assets/`, or includes native
  `lib/<abi>/*.so` (NVD has CPE entries for bundled OpenSSL and friends). The
  test fixture bundles such a jar on purpose.
* **Unconditional SBOM & modern R8/Gradle discovery:** `sca.json` gains a
  `dependencies` inventory list (`fileName`, `group`, `artifact`, `version`,
  `sha1`, `identifiers`) written unconditionally on every scan, rendered in the
  report under "## Software Bill of Materials (SBOM)" (stating "No bundled
  libraries identified (DEX-only application)" when none are present). Beyond
  JAR/AAR `pom.properties`, SecAudit extracts:
  * **`META-INF/*.version` & root `pom.properties`:** reads Gradle/AGP
    `META-INF/<group>_<artifact>.version` files directly inside APKs and nested
    archives, yielding exact `pkg:maven/<group>/<artifact>@<version>` purls even
    when bytecode is minified with R8.
  * **Expanded DEX signatures & `BuildConfig` constants:** matches a catalog of
    Android/Kotlin/Jetpack SDKs (`androidx.*`, Material, Kotlin stdlib/coroutines,
    OkHttp, Retrofit, Moshi, Jackson, Coil, Glide, Firebase, Play Services,
    BouncyCastle, Conscrypt, SQLCipher, Tink, Ktor, gRPC, etc.) plus pure-Python
    DEX `static_values` and decompiled `jadx/sources/*BuildConfig*` constants
    (excluding the audited app's own `BuildConfig`).
  * **Native `.so` binary discovery:** inspects `DT_SONAME` via `native.py` and
    bounded embedded version banners (`OpenSSL`, `BoringSSL`, `SQLCipher`,
    `SQLite`, `libpng`, `libcurl`, `FFmpeg`, `zlib`, `libwebp`,
    `libjpeg-turbo`, `expat`, `libxml2`) into `pkg:generic/<artifact>@<version>`
    purls (reporting `version=null` rather than guessing ABI numbers when only
    `DT_SONAME` is present). A banner or SONAME is a *self-reported heuristic*,
    so component-identity confidence is recorded separately on the inventory
    entry (`identity.basis`/`identity.confidence`: `likely` for a banner that
    states a version, `potential` for an unversioned banner or bare SONAME),
    and an advisory matched through it is emitted with those fields flattened
    onto the finding (`identity_basis`/`identity_confidence`) at that
    confidence with a review note instead of `confirmed` — vendor forks and
    backported patches cannot be distinguished from the reported upstream
    version, and a version at/after a fixed boundary simply matches nothing
    (no "patched" claim is ever made).
* **CVE dedupe:** the same advisory for the same component version found by
  several engines (dependency-check, built-in OSV / offline DB, `osv_scanner`)
  is collapsed to one finding, matching aliases and normalized coordinates across
  `META-INF/*.version`, `group:artifact`, and archive filenames (when both
  findings report Maven coordinates, distinct groups sharing an artifact name
  never collide; archive-filename reports lacking coordinates still merge on
  matching advisory + version).
* **Conservative dependency reachability evidence** (`sca.reachability.enabled`,
  default on): after CVE dedupe the stage annotates every advisory finding with
  evidence about whether the application's own bytecode ever touches the
  component — presence and version never become an exploitability claim. The
  verdicts are a fixed vocabulary:
  * `reachable_from_app_entry` — a bounded reference path leads from a manifest
    component class (the static stage's component graph supplies the anchors) to
    the component's classes; the finding carries the path (`reachability_evidence`:
    entry point plus the caller→callee reference links with their files).
  * `referenced` — application code references the component's classes, but no
    entry-point path was established within the bounded walk (or the component
    graph was unavailable).
  * `not_referenced` — the component's classes are present in the decompiled
    bytecode, nothing outside the component references them, the reference index
    is complete, and the app shows no dynamic class-loading markers. The negative
    evidence is a bounded scan record, not a silent absence.
  * `unknown` — everything else, always with the reason in
    `reachability_annotation`: reflection or dynamic class-loading markers in app
    code, a package name that appears only in string constants, a truncated
    reference index, classes not visible in the decompiled output (obfuscated
    builds, runtime-loaded archives), a missing/unknown version, or a heuristic
    native identity (a version banner / ELF `DT_SONAME` — JNI and static native
    linkage are not resolvable from Java references, and vendor forks/backports
    stay indistinguishable from the self-reported version).
  * The scan is fully offline (jadx sources plus the apktool smali tree as a
    complement; no call-graph engine, no external database) and bounded — caps on
    files, bytes, edges and walk depth degrade negative verdicts to `unknown`,
    never the positive ones. Verdicts never change severity, confidence or CVSS,
    CVE findings are never removed, and findings without the fields (older
    artefacts, `osv_scanner` output) read as `unknown`. Duplicate-advisory merges
    carry the verdict across and withdraw it entirely when two reports disagree.
  * `sca.json` records a `reachability` coverage block (verdict counts, index
    shape, notes); the report renders the verdict and evidence per finding and
    summarizes the block as a §1.1 coverage note.
* **OSV enrichment & offline OSV database (air-gapped CI):**
  * **Offline DB (`sca.osv.offline_db_path`):** set `sca.osv.offline_db_path`
    to a local OSV ecosystem `.zip` dump (`Maven/all.zip`), a directory of
    `.json`/`*.zip` advisories (compatible with `osv-scanner --local-db-path`),
    or a JSON advisory bundle/index (bounded by `sca.osv.max_offline_db_bytes`,
    default `256 MiB`). SecAudit evaluates exact versions and OSV
    `ECOSYSTEM`/`SEMVER` ranges locally with **zero network calls** even while
    `sca.osv.enabled` stays `false`, matching against `META-INF/*.version` Maven
    coordinates and generic native purls. (In `sca.osv`, `offline_db_path`
    takes priority over an `offline_db_dir` alias; whereas under
    `analyzers.osv_scanner`, `offline_db_dir` is primary and falls back to a
    directory `sca.osv.offline_db_path`.)
  * **Offline DB health:** the scan records how much of the corpus it actually
    read (`osv_db_health` in `sca.json`: status `complete`, `truncated`, or
    `invalid`, with `records_read`/`records_malformed`/`entries_skipped`/
    `archives_invalid` counts and bounded reasons). A cap that stops the scan
    mid-corpus, an oversized or unreadable entry, a malformed advisory JSON
    record, an unreadable archive, or a database that yields no readable
    advisory record at all marks the database truncated/invalid. The state is
    composed into `db_state` (`osv db truncated: …` / `osv db invalid: …`), so
    the stage reads as `partial` (never a clean `ok`) and the report renders a
    §1.1 coverage note plus a SUMMARY gap — a capped or corrupt database can
    never back an unqualified zero-CVE result.
  * **Coordinate aliases:** DEX fingerprints and advisories can spell the same
    Maven coordinate differently (the OkHttp DEX marker is
    `com.squareup.okhttp3:okhttp3`, advisories are published under
    `com.squareup.okhttp3:okhttp`). One alias table (`osv.MAVEN_COORDINATE_ALIASES`)
    feeds both the online query builder and the offline database matcher, so
    the two paths always look up the same coordinate set.
  * **Version ordering & severity:** `SEMVER` ranges evaluate with strict
    SemVer 2.0.0 ordering (numeric pre-release identifiers below alphanumeric
    ones, build metadata ignored); `ECOSYSTEM` ranges use the hybrid
    Maven/OpenSSL ordering (qualifier ranks, OpenSSL patch letters,
    trailing-zero components insignificant). CVSS 3.0/3.1 and 4.0 vectors both
    compute base scores (4.0 over the official FIRST macrovector table); a
    non-finite or out-of-range numeric score is rejected rather than
    serialised, and an advisory with no usable severity still says so in a
    note on the finding.
  * **Online API (opt-in):** setting `sca.osv.enabled: true` (with
    `offline_db_path` unset) queries `https://api.osv.dev/v1/querybatch`. When
    both are unconfigured, no network requests occur and coverage notes record
    the offline state.

## SBOM export

`sbom` serialises the app's library inventory into standard formats and is also
run by `all` (skip it with `--skip sbom`):

```bash
./sec-audit sbom --apk apks/app.apk         # writes work/<slug>/sbom.cdx.json + sbom.spdx.json
```

* **CycloneDX 1.5 JSON is the primary format** (`sbom.cdx.json`); the audited
  application is the BOM's `metadata.component` (with its APK SHA-256) and every
  inventory entry becomes a library component with its purl and SHA-1 where
  known. The major-version decision for SPDX is recorded at implementation time:
  **SPDX 2.3** (`sbom.spdx.json`) is emitted because its JSON profile is the
  mature, widely consumed one; unknown fields use the specification's
  `NOASSERTION` convention instead of invented values.
* **Inputs:** the SCA stage's `sca.json` inventory when it ran, plus DEX
  fingerprinting of the APK itself. When the SCA inventory already carries
  `source: "dex-fingerprint"` entries for this APK, they are reused instead of
  re-decompressing every `classes*.dex` file. Dependencies can be inventoried
  without SCA, but CVE matching still needs the SCA stage.
* **Independent switches:** `sca.include_dex_fingerprints` (default `true`)
  gates the SCA stage's own DEX inventory enrichment, while
  `sbom.include_dex_fingerprints` (default `true`) gates the SBOM export's own
  pass; disabling the SBOM never disables SCA fingerprinting.
* **Validation:** both documents are validated against the official schemas
  vendored in `audit/schemas/` (`cyclonedx-1.5.schema.json`, `spdx-2.3.schema.json`)
  before anything is written; an invalid document is never persisted and the
  stage records an `error` status in the run manifest instead.
* **iOS inventory identity:** `Podfile.lock`/`Manifest.lock` top-level entries
  are the resolved components (a pod declared through a subspec path is
  inventoried as its root pod); nested subspec lines become `depends_on`
  dependency edges between pods — rendered into CycloneDX's `dependencies`
  section and SPDX `DEPENDS_ON` relationships — and a pod that appears only in
  nested form is still inventoried, with a version only when the nested
  constraint pins an exact one (a `~>` range is never recorded as a version).
  A SwiftPM `Package.resolved` pin resolved to a bare commit keeps the full
  hash in its own `revision` field (`secaudit:revision` component property /
  SPDX package `comment`) and stays versionless — a commit hash is never
  truncated into a semantic version or a purl version. Framework discovery
  covers nested `Frameworks/` surfaces (extension/Watch bundles) as well as
  the app's own directory. A `Podfile.lock` or `Package.resolved` that cannot
  be parsed is counted (`manifests_invalid`) and reported through the scan's
  coverage (truncated reason + warning) instead of yielding a complete-looking
  empty inventory.
* **Config:** `sbom.enabled` (default `true`), `sbom.spdx` (default `true`),
  `sbom.include_dex_fingerprints` (default `true`). The DEX scan bounds are
  tunable via `sbom.dex_max_entry_bytes`, `sbom.dex_max_total_bytes` and
  `sbom.dex_max_entries` (defaults 64 MB / 128 MB / 40 files; enforced on
  decompressed bytes, never on zip metadata; an explicit keyword argument
  beats config, which beats the default). A dedicated `budgets.sbom`
  (default 300 s) governs the stage. Disabled or unavailable states are
  recorded honestly in the run manifest.
* **Reproducible output (opt-in):** by default each document carries a fresh
  RFC-4122 serial/namespace and the current UTC time. With
  `sbom.deterministic: true` the CycloneDX serial and the SPDX namespace are
  content-derived (UUID v5 over the redacted inputs) and the timestamps come
  from `SOURCE_DATE_EPOCH` or `sbom.source_date_epoch` (a UTC POSIX timestamp;
  `0` = unset), so two runs over the same inputs produce byte-identical,
  schema-validated documents. Without a pinned epoch the identifiers stay
  content-derived but the timestamps follow the clock — the stage says so, and
  the documents are not byte-reproducible. Schema validation is unchanged in
  this mode, and the default behaviour is untouched.
* **SCA freshness:** `sca.json` now records the `apk_sha256` it scanned, and the
  SBOM export only uses an inventory that matches the target APK's hash — a
  stale or foreign inventory is excluded with a warning instead of being
  attributed to this app.
* Every string passes through `common.redact_data()` on the write boundary, so a
  secret-shaped library filename can never reach the artefact.
* **Optional OSV-Scanner plugin (`osv_scanner`):** disabled by default
  (`analyzers.osv_scanner.enabled: false`). When enabled, `audit/plugins/osv_scanner/`
  invokes `osv-scanner --offline --local-db-path ... --sbom sbom.cdx.json` as an
  isolated subprocess behind an offline-DB measurement gate (`offline_db_dir`
  falls back to `sca.osv.offline_db_path` if that is a directory; otherwise it
  must exist, be non-empty, and stay within `max_db_bytes`, default 2 GiB).
  Findings are redacted, deduplicated, and written to `findings.osv_scanner.json`,
  which `report` merges and deduplicates against `SCA-CVE`. The engine's JSON
  contract is enforced where it is characterized: every released 1.x/2.x
  `--format json` output carries a top-level `results` array (empty on a
  no-vulnerability run, which stays a valid clean response), so a missing or
  non-array `results` from a recognized engine version is a tool failure
  (stage `error`), while an unrecognized engine banner leaves the shape
  disclosed as a warning instead of assumed either way. If `osv-scanner`
  is not installed on air-gapped runners, set `sca.osv.offline_db_path` instead
  to run SecAudit's built-in pure-Python offline OSV matcher against extracted
  `META-INF/*.version` and native purls.
* The SBOM is an export, not a coverage stage: it adds no rows to the report's
  stage-coverage table.

## ZAP passive proxy

`zap start` launches the ZAP daemon on `zap.host:zap.port` (`127.0.0.1:8090` by
default). ZAP 2.17's `mainProxy` runs in `API_AND_PROXY` mode, serving both the
REST API and the HTTP/HTTPS passive proxy on that single port; `zap.proxy_port`
defaults to `zap.port` (`8090`, and tracks custom `zap.port` overrides when
`proxy_port` is omitted). When `zap.proxy_port` is explicitly set to a different
port, `zap start` configures an additional proxy-only listener via ZAP's Network
add-on (`network.localServers.servers.server(0)` / `addLocalServer`, `api=false`,
`proxy=true`) while keeping the API on `zap.port`. **Policy: only the
passive scanner is ever enabled, and only against traffic from our own
device/emulator with our own test accounts.** The API never triggers
`activeScan`, `spider`, `fuzzer` or break on any third-party host.

`zap.mode` is clamped to `safe` (ZAP has no `passive` mode; a value that
permits active actions is refused). `config_passive()` enables passive
scanning, disables the active components, and keeps "scan only in scope"
compatible with mirrored traffic so passive scanning is not silently scoped to
nothing. Because no ZAP context is configured, passive alerts cover every host
the app contacts; `zap.scope = "observed"` records that boundary and the report
methodology states it. The API key comes from `ZAP_API_KEY`; when unset, `zap start`
generates an ephemeral token and binds loopback only.

ZAP has no real passive-only *mode* — the guard is in `config_passive()`, so do
not rely on configuration modes alone.

`dynamic --proxy` / `all --with-dynamic --proxy` verifies `zap.host:zap.proxy_port`
is reachable before spawning the app (warning clearly and continuing without the
proxy if unreachable), saves any prior device `http_proxy`, sets the device proxy
to the emulator host (`10.0.2.2` on `zap.proxy_port`, `8090` by default), mirrors
traffic through the passive instance, and always restores or clears the device
`http_proxy` afterwards in `finally`. `preflight` checks both `ZAP API` (`zap.port`)
and `ZAP proxy` (`zap.proxy_port`). `zap export [--apk X]` writes
`zap_passive.json` into the application's `work/<package>/dynamic/zap/` (auto-attributed
when exactly one dynamic target exists, or explicitly via `--apk`/`--out`, so `report` merges it).

**Per-target capture isolation.** The daemon is shared, so every dynamic target
gets its own *capture window*: before the app is spawned, the driver opens one
(`zap.begin_capture()`) carrying a per-target `capture_id`, the invocation's
`batch_id`, the target identity (package + APK SHA-256 from `inventory.json`),
timestamps, proxy/listener state, and the isolation decision. If the daemon
already holds alerts — another target, an earlier run, or an operator's own
session — they are never destroyed: the current ZAP session is snapshotted to
disk and only then a fresh session is started (quarantine, loudly warned). If
the snapshot or reset is refused, the window is recorded `unisolated` and
*nothing* captured in it is attributed to the target. At the end of the window
`zap.export_capture()` writes `dynamic/zap/zap_passive.json` with an additive
`capture` block (capture/batch ids, target identity, timestamps, proxy and
listener state, isolation mode, export health, and raw vs attributed vs
unattributed counts) plus the attribution result: an alert is attributed to the
target only when its host also appears in the target's own evidence
(`dynamic/events.json` runtime hosts or `static.json` endpoints); alerts on
proxy-only hosts are counted and listed (bare hostnames, capped) as
unattributed device/background traffic and are kept out of the findings list.
Repeated exports of the same target atomically replace the artefact. A failed
export returns `False`, persists nothing, and is recorded as an `error` marker
(`zap.status.json`), so the coverage table reads an error instead of silently
reporting "no traffic". The report loader drops a capture-aware artefact whose
recorded identity does not match the work directory's `inventory.json`
(another target's copy, or the same package rebuilt with a different digest),
and the methodology prose states the capture boundary that actually held
(isolation mode, quarantined counts, unattributed traffic) when the block is
present — artefacts without one load exactly as before. `zap export --out DIR`
stays a raw whole-session dump with no target attribution.

**Alert severity mapping.** ZAP's core alerts API returns the *textual* risk
label (`Informational` / `Low` / `Medium` / `High` — the numeric risk codes
`0`…`3` survive in some API shapes). `schema.from_zap()` maps those labels to
SecAudit severities directly, so an informational alert stays `info`: it is a
coverage statement, not a low-severity defect, and it can neither move the risk
score nor trip `--fail-on low`. An unrecognised risk spelling maps to `medium`
with a note on the finding rather than silently demoting the alert to `low`.
Each alert's rule id is derived from its full alert name — a length-bounded
slug plus a stable hash of the full redacted name — so distinct alert names
staying distinct is what keeps same-URL alerts from merging (and losing
severity or title) downstream, and the same name always maps to the same id
across runs. Alert names are also filed under the MASVS control they describe
(`CSP` → `MASVS-PLATFORM-2`, `X-Frame-Options`/clickjacking → `MASVS-PLATFORM-3`,
cookie/session flags → `MASVS-AUTH-1`, XSS/injection → `MASVS-CODE-4`,
disclosures → `MASVS-RESILIENCE-1`, `Heartbleed` → `MASVS-NETWORK-1`) with an
ordered keyword table and `MASVS-NETWORK-1` as the transport default, so §2 and
§1.2 no longer bucket every proxy alert under one control.

**ZAP rule-id identity across upgrades.** Because the id is now derived from the
full alert name, ZAP findings reported by older builds carry different
`rule_id`/`finding_id` values than the same alerts produce today. Historic
`findings.all.json` snapshots still load, but an old-format id and its
new-format equivalent are different canonical ids that never alias to each
other — the same alert seen on both sides of the boundary renders as two
findings rather than folding. Across that boundary `rule_id`- or
`finding_id`-scoped baseline entries for `ZAP-*` ids stop matching and one
`--compare` / `--fail-on-regression` run against a pre-upgrade snapshot will
classify every ZAP alert as new-and-fixed at once. Re-generate or re-scope
affected baseline entries (per the accepted-risks guidance) and expect that
one-time differential spike; it does not repeat once snapshots are
post-upgrade.

Whatever ends a dynamic run — success, interrupt or crash — the prior device
proxy is restored (or cleared if none existed) once at the end and the audited app is uninstalled
(`dynamic.uninstall_after`, default `true`; set it `false`, or pass `--no-clear` /
`dynamic.clear_data: false`, to keep the app and its data installed). Events collected before a mid-run failure are still persisted, so
`report` sees the evidence. A single uncooperative APK (frida refuses the
attach, an agent crash) is logged, cleaned up and skipped — the remaining
targets still run and the stage declares its failure by raising
`StageFailure` with the failed target paths (exit code 1), so the run
manifest records exactly which targets could not be scanned — while a
Ctrl-C saves the current target and then stops the whole stage.

### Endpoint evidence (sanitized, shared model)

Every producer of network evidence — the runtime hooks, the ZAP passive
capture and the optional mitmproxy observer — maps what it saw into one
sanitized endpoint-observation model (`audit/lib/network_evidence.py`), so
endpoint evidence can be reviewed and reproduced without holding secrets:

- **Records** carry method, scheme, host, port, a normalized *path template*
  (UUIDs/identifiers fold to `{uuid}`/`{id}`/`{hash}`/`{token}`), the query
  parameter **names** (never values), the lifecycle phase
  (`constructed`/`attempt`/`outcome` — a send attempt is retained even when
  no response ever completed), the observed status/outcome when the producer
  had one, and the identity a join needs: target, capture window, run id,
  PID/process, source engine and a content-derived evidence id. Every record
  states its redaction contract explicitly (`query_values`/`header_values`/
  `body_values` withheld).
- **Artefacts** are additive: the dynamic persist step writes
  `dynamic/endpoints.json` (identity-stamped like `findings.json`, preserved
  by `clean`), the ZAP export adds an `endpoints` list derived from the
  *attributed* alerts only, and the mitmproxy passive artefact adds its own
  (already-sanitized) flow-derived list plus the assessment identity block.
  Readers from before these blocks ignore them.
- **Join policy**: records join only through the identity their producer
  recorded — the loader re-verifies each artefact's target identity (and the
  ZAP capture block's) before use, quarantines foreign/stale evidence the
  same way findings are quarantined, and keeps each row's engine provenance.
  Proxy rows stay capture-scoped: a host seen only by the proxy is never
  promoted into app attribution by the model.
- **TLS trust behavior** is classified per event (platform trust
  accepted/rejected, custom trust manager accepted with unknown chain
  validity, hostname mismatch accepted, pin set validated/rejected, app
  challenge rejected, verification disabled, unpin-mode bypass). The
  controlled **custom-pinning verdict** is derived only from direct pin
  validation or from a baseline/unpin run pair against a chain whose
  public-trust validity is known — an unpin-mode acceptance alone, a
  successful proxy exchange, or a cancelled challenge is recorded
  explicitly as *not* a pinning conclusion.
- **Gaps** are named, never silently absent: no traffic observed (hooks
  fired, nothing classified), session not measured (hooks never
  installed/fired — a capture failure, not a clean run), proxy requested but
  never applied (bypass), proxy export failed, unattributed proxy traffic,
  non-HTTP transports (socket-level endpoints with no HTTP request), and
  unexercised traffic (`dynamic.exercise=none`, Android only).

The report renders this as an additive **Endpoint observations** section
(rows, pinning verdict, gaps) only when evidence exists — runs without
network evidence render byte-identically to before — and the JSON report
carries the same view as a top-level `endpoint_evidence` block. The
controlled scenarios themselves live in the test suite
(`tests/test_network_evidence.py`), driven by real loopback HTTP/TLS servers
over the synthetic fixture PKI (`tests/fixtures/netevidence/`); they need no
device and no external network.

## Reports

`report` renders, per app: `reports/<slug>-report.{md,json,sarif,html}` (format selected via `--format`;
`pdf` is also accepted, opt-in, and writes `reports/<slug>-report.pdf`),
opt-in tracker import payloads (`reports/<slug>-{defectdojo,jira,github}.json` via
`--export-tracker`, see below), `reports/<slug>-findings.json`, plus `work/<package>/findings.all.json` and a
cross-app `reports/SUMMARY.md` (score with band and posture grade, primary critical/high/medium counts — the same
population §1 counts — total with `+N leads` / `+N sdk` / `+N arbitrated` annotations,
coverage, and "Stage coverage notes", merging earlier application
rows and notes across sequential runs). Rows and notes carried over for apps
that were **not re-rendered in the current run** are labelled
`_(from previous run)_` so previous-run numbers cannot be mistaken for
current ones; the label is dropped when the app is re-rendered. Every JSON
report — with or without `--compact-json` — carries the `sdk_findings`,
`refuted_findings` and `positives` buckets alongside
`findings`/`leads`/`suppressed` (plus `leads_folded_count`, the number of
leads `--include-potential` folded into the primary findings), so a snapshot
archived for `--compare` records the app's full population.

**Executive summary.** The Markdown and HTML reports open with an
**Executive summary** section written for non-developer stakeholders, derived
strictly from the populations the report already counts — it adds ordering
and plain-language caveats, never invented claims or assurances of safety:

- **Risk posture** — the §1 risk score/100 and rating with the derived A–E
  posture grade and the one-line scale legend ("0 = critical risk, 100 =
  secure posture; the grade reflects unresolved findings."), plus the highest
  CVSS base score among the reported findings when the findings carry one.
- **Priority actions** — up to five primary findings at an actionable
  severity (informational entries stay in §4), ordered by severity, then
  CVSS, then confidence, each with its location, resolved CVSS vector when
  present, and remediation guidance.
- **MASVS domain readiness** — the §1/§3 populations rolled up per MASVS v2
  domain (defect count, worst severity, observed positive controls), with the
  explicit caveat that an unexercised domain is untested, not safe.
- **Assessment coverage** — plain-language restatement of the §1.1 stage
  table: which stages ran, which did not (with the consequence of the gap),
  which failed, and which results are stale.

**Opt-in PDF export (`--format pdf`).** The `pdf` format renders the same
sanitized, self-contained HTML report (inline CSS, `Content-Security-Policy`
`default-src 'none'`, print stylesheet) through an installed backend and
writes `reports/<slug>-report.pdf`. It is deliberately not a core dependency:
install either the Python renderer (`pip install 'secaudit[pdf]'` — WeasyPrint,
which additionally needs the system Pango libraries) or have a
Chromium/Chrome browser on PATH (`chromium`, `chromium-browser`,
`google-chrome`, `google-chrome-stable`, or `chrome`). When no backend is
installed, the report is refused with that installation guidance — no empty
or placeholder `.pdf` is ever written — and the run exits non-zero like any
other refused render. External resource loading is refused in both backends:
WeasyPrint runs behind a fetcher that rejects every non-`data:` URL, and the
headless browser is launched through the toolkit's argv-only subprocess
contract (never a shell) with networking and background fetches disabled and
its sandbox intact (no `--no-sandbox`); a non-zero browser exit, a timeout, or
output without a PDF header is an honest failure, never a partial file.

**Tracker export payloads (`--export-tracker …`).** `report` and `all` can
additionally generate ready-to-import JSON payloads for external tracking
surfaces: `--export-tracker defectdojo` (DefectDojo Generic Findings Import,
`reports/<slug>-defectdojo.json`, `{"findings": [...]}`), `--export-tracker
jira` (Jira bulk-issue shape, `reports/<slug>-jira.json`, `{"issues": [...]}`
with `summary`/`description`/`priority`/`labels`/`dedupe_key`), and
`--export-tracker github` (GitHub Issues shape, `reports/<slug>-github.json`,
`{"issues": [...]}` with `title`/`body`/`labels`). The flag is repeatable and
deliberately **offline-first**: payload *generation* only — no HTTP client, no
credentials, no outbound traffic — the operator uploads the files with their
own tooling. Each payload mirrors the report's §4 primary defect population:
positive controls, baseline-suppressed (accepted-risk) findings, and
arbitration-refuted findings are excluded at the exporter boundary, and
third-party SDK findings stay out with the rest of the labelled extras. The
whole document passes through the write-time redaction layer immediately
before the atomic (temp-file + rename, sorted-keys) write, so secret-shaped
literals never reach an external tracker. Identity is content-derived —
DefectDojo's `unique_id_from_tool` carries the finding's `finding_id`, and
Jira/GitHub records carry a `secaudit:<rule>:<finding_id>:<entity/location
hash>` dedupe key — so re-exporting an unchanged population yields identical
dedupe keys (and byte-identical payload files under `report.deterministic`),
and re-imports deduplicate instead of duplicating.
Tracker field limits (Jira summary/description, GitHub title/body, DefectDojo
title/prose) are enforced with explicit `[truncated at N of M characters]`
markers, never silent slices. A CVSS v4 vector is kept out of DefectDojo's
`cvssv3`-typed fields (the score stays in the description metadata instead),
Jira priority escalates on the CVSS base score but never de-escalates the
severity-derived priority, and an unrecognized severity is reported as Medium
with a note rather than a quiet demotion. A DefectDojo `mitigation` carries
the finding's recorded remediation (the report loader backfills directive
remediation for every meta-bearing rule); for meta-less plugin-local
families it is composed from the finding's own description, impact, and
verification prose, and the bare placeholder appears only when a finding
carries no prose at all. A payload that cannot be written
fails the run (exit 1, "tracker export incomplete") unless a strictly worse
gate exit (3/4) already applies.

**Remediation examples.** Findings whose rule has an entry in the vendored
before/after catalog (`audit/lib/catalog/remediation_examples.json`, keyed by
canonical rule ID, loaded by `lib/remediation_examples.py`) render a concise
insecure-vs-secure code snippet pair in the language that best illustrates the
fix — Java and Kotlin for Android rules, Swift for iOS rules, XML for
manifest/Info.plist/entitlements rules — next to the regular remediation and
verification guidance. The catalog is validated on load (shape, language
vocabulary, snippet bounds) and unit-tested against the rule registries, so a
renamed or misspelled rule ID fails the suite instead of silently rendering
nothing; snippets are synthetic illustrations that pass through the standard
redaction layer. Per format: Markdown renders the pair as two labelled fenced
code blocks after the finding's guidance bullets; HTML collapses it into a
`<details>` block (`Remediation example (<Language>)`) so cards stay scannable,
with all snippet content `html.escape()`d; SARIF carries the pair in the rule's
`help` block (`text` plain, `markdown` fenced — schema-validated as always);
and the JSON report carries a top-level `remediation_examples` map keyed by
rule ID covering every rule the document reports (findings, leads,
suppressions, and the `positives`/`sdk_findings`/`refuted_findings` buckets),
omitted entirely when no entry matches so the finding-v1 schema is untouched.
Every registered rule is accounted for exactly once: covered by a catalog
example, recorded as a positive control, or listed with a category and
reason in the adjacent exclusions manifest
(`audit/lib/catalog/remediation_exclusions.json`) — informational
presence/inventory markers, dynamic-collector observations, native-library
and build-pipeline properties, composite chain correlations,
cross-platform bundle findings in languages the catalog does not carry, and
plugin triage markers. The catalog coverage test enforces that accounting,
so a newly registered rule cannot silently ship without either an example
or a recorded reason.

**One population, built once.** Every format (Markdown, JSON, SARIF, HTML, the
SUMMARY row, and the compare/history consumers) is rendered from one immutable
per-app view model (`lib/report_view.py`): the finding buckets, the score, the
target/run identity and the artefact reads are produced exactly once per app,
so no format can drift from another (the evidence bundle packages those
rendered artefacts, so it carries the same populations). The JSON report
additionally carries a top-level **`report` envelope** — document-format
version (`kind` `secaudit-app-report` and its own `schema_version`, independent
of the finding schema version the findings declare), producer identity
(toolkit version, VCS revision and dirty flag), run id, the sanitized
configuration/rule/catalogue digests, and the target identity — all additive;
older snapshots without the envelope stay readable everywhere (compare,
history, baseline tooling).

**Run provenance.** `work/<slug>/run_manifest.json` carries a `provenance`
block alongside the per-target identity: toolkit version, VCS revision and
dirty flag, the SHA-256 and a sanitized snapshot of the effective
configuration (secrets and the `paths` section excluded, host-absolute tool
locations replaced with a `<path>` placeholder), and the rule/catalogue
digests. Optional plugin stages record the engine/database versions their
artefacts self-declare (`tool_versions`, same shape as the core stages) on
their manifest entries.

**One population per number.** Every defect count answers the same question —
"how many first-party defects of this severity are there?" — from the same list:

- **§1 severity table, §4 finding blocks, and the SUMMARY severity columns and
  Total** count *primary* findings only: first-party (non-`sdk` origin),
  non-refuted, non-positive defects (heuristic leads fold in only via
  `--include-potential`). Positive controls are defects nowhere: they render in
  §3 and the JSON `positives` bucket only, never as §1 rows, §4 blocks, or
  JSON `findings` entries (§2 still reports them as observed-control rows).
  Third-party SDK findings, leads, refuted, and suppressed findings appear as
  labelled extras (`+N sdk`, `+N leads`, `+N arbitrated`, §7, Appendix B),
  never inside the defect counts. Platform-origin entries (`origin: "platform"`)
  would render in §1/§4 but never move the score or any gate, matching the
  score's documented platform exclusion — no in-repo stage emits that origin
  (every scanner skips platform paths), so the score/gate platform filters are
  defensive.
- **The risk score** keeps its documented broader population: primary defects
  plus heuristic leads plus third-party SDK findings (the latter weighted at
  `scan.thirdparty_weight`). The score's consumed count is printed next to the
  score in §1, so the §1-vs-score relationship is self-describing.
- **The `--fail-on SEV` gate** derives from the same primary population §1
  counts, plus heuristic leads when the confidence threshold admits them
  (`--fail-on-confidence potential`, or `--include-potential` folding leads
  into primary). Third-party SDK findings never gate `--fail-on SEV` — they
  are annotated in §1/SUMMARY and weighted in the score, while *run-over-run*
  third-party regressions are what `--fail-on-regression` gates. Note that
  `--fail-on-regression` needs an archived previous snapshot: a third-party
  finding introduced before the first archived run is covered by neither
  gate, so size your first-run tolerance accordingly.

Per-app report anatomy:

| § | Section | Content |
|---|---|---|
| — | Header | package, version, APK path, SHA-256, timestamp, framework line, engagement metadata (each line omitted when its config value is empty), optional organization byline and footer from `report.branding` |
| — | Executive summary | non-technical opening section: risk posture (score/rating + highest CVSS), top priority actions, MASVS domain readiness, plain-language coverage caveat — derived only from the populations below |
| 1 | Summary | severity counts, **risk score/100** + rating with the A–E posture grade and scale legend (the score is penalty-based: low = high risk), §1.1 stage coverage (per-stage *Raw items* counts entries in each stage's result file before cross-engine dedupe and §1 partitioning — they can legitimately exceed §1's totals), §1.2 control coverage (MASVS v2.1.0), §1.3 occurrences by rule |
| 2 | Coverage by MASVS control | findings, worst severity, verdict and examples per control |
| 3 | Positive controls | controls observed in the app (`CertificatePinner`, encrypted DataStore, …) |
| 4 | Findings | numbered blocks: rule, severity, confidence, kind, verification, evidence quality, CWE, evidence, impact, remediation, verify |
| 5 | Methodology | what ran and how |
| 6 | Limitations | plus the framework coverage statement when applicable |
| 7 | Suppressed findings (accepted risk) | baseline entries with reason and sign-off — still listed, just not scored |
| — | Software Bill of Materials (SBOM) | always rendered: bundled library inventory from `sca.json` when SCA ran, or a note that SCA was not run |
| App. B | Analyst triage (unverified leads) | heuristic potential leads carrying reduced score weight (0.35) and kept out of `--fail-on` — unless `--fail-on-confidence potential` is selected, or `--include-potential` folds them into the primary population (weight 1.0, itemised in §4, `--fail-on`-eligible subject to an explicit stricter `--fail-on-confidence`); a new lead trips `--fail-on-regression` in either mode; plus optional experimental AI triage hypotheses when explicitly enabled |

**Finding semantics metadata (optional, additive).** Every canonical finding
carries three classification fields that severity and confidence do not
capture, declared by the `audit/schemas/finding-v1.1.schema.json` superset of
`finding-v1` (the v1 document ships unchanged, `schema_version` stays `"1.0"`,
and findings without the metadata remain valid v1 — the loader derives the
fields for them, and plugin producers may supply or omit them freely):

- `finding_kind` — what the finding is: `vulnerability`, `weakness`
  (the default for code/runtime defect rules), `configuration_issue`
  (`MANIFEST-*` and the static iOS Info.plist/entitlement/Mach-O hardening
  rules), `indicator` (proxy alerts and artifact-fingerprint scanners:
  `ZAP-`, `MITM-`, `APKID-`, `EXODUS-`, `CAPA-`), `observation`
  (fingerprints, component inventories, runtime OBS events, SBOM component
  records), `dependency_advisory` (SCA/`SCA-*`), `positive_control`, or
  `coverage_gap` (hook failures, uninstrumented surfaces, truncated or
  corrupt scan results). An unrecognised rule stays `weakness` — kind never
  escalates or demotes on its own.
- `verification_state` — how the evidence has been checked:
  `runtime_refuted` (arbitration refuted it) > `needs_review` (conflicting
  or ambiguous correlation) > `runtime_corroborated` (arbitration
  corroborated it, or a runtime/proxy source reported or joined it) >
  a producer-recorded value (kept where no runtime evidence supersedes it)
  > `unverified` for advisories and coverage gaps > `static_observed` for
  artifact/code-inspection engines > `unverified` for unknown engines.
  `manually_validated` is never synthesized; it is honored only when a
  producer records it, and runtime evidence still supersedes it.
- `evidence_quality` — a derived summary of engine provenance:
  `{engines, engine_count, level, summary}` where `level` is
  `runtime_observed`, `database_match`, `multi_engine_static`,
  `single_engine_static`, or `unknown`. Always recomputed from the finding's
  own source records.
- `exploitability` — **never inferred**: not from confidence, not from
  occurrence or merge counts, not from a runtime "API present" observation.
  It appears only when a producer records `proven`/`likely`/`unknown`, plus
  the `not_applicable` default for kinds where the question cannot apply
  (positive controls, coverage gaps, observations). Absence means "not
  assessed".

The metadata is rendered additively — Markdown/HTML finding blocks gain
`Kind`/`Verification`/`Evidence Quality` (and `Exploitability` when
recorded) bullets after `Confidence`, the JSON report carries the fields on
every finding, and SARIF results carry `properties.findingKind`,
`properties.verificationState`, `properties.evidenceQuality` and
`properties.exploitability` — and it never moves the risk score, any gate,
the finding partition, baseline matching, or `finding_id`.

SARIF 2.1.0 outputs emit `MASVS-*` / `CWE-*` rule `helpUri` links when mapped
and read tool `informationUri` (and unmapped rule `#rules` fallback) from
`pyproject.toml` `[project.urls]` via `common.package_url()`; when no URL is
configured in `pyproject.toml`, `informationUri` and unmapped `helpUri` fields
are omitted rather than emitting placeholder repository links.

Like the SBOM documents, every SARIF render is validated against the vendored
`audit/schemas/sarif-schema-2.1.0.json` before anything is written (the
compiled validator is checked to be the real 2.1.0 schema, and `jsonschema` is
imported lazily so the non-SARIF renderers do not require it). A document that
fails validation is refused — nothing is written for that app, the other apps
in the run still render, the refusal is named on stderr, and `report`/`all`
exit 1 (never 0) when any app's report could not be rendered. The refusal is
also recorded per target in `run_manifest.json`: the refused app's `report`
entry is an `error` (with a capped, redacted reason and no artefact claims)
while every rendered app records `ok` naming only the artefacts that exist,
and the refused target is skipped by finding-history recording and by
`--explain-score`/`--compare`/`--bundle`. A staged budget
deadline (`config.json: budgets`) is handed to every tool the pipeline
launches: `exec.run(deadline=…)` caps each child's wait to the remaining
budget, so a stage cannot overrun it however many tools it spawns. The
deadline is one absolute per-target stamp shared by the stage's children and
scan loops — batch stages (`sca`, `mobsf`) re-stamp it per target from the
configured budget, so the first target never spends the rest's time — and
long scan loops (decompiled sources, smali classes, native libraries,
resources, cross-platform artifacts, the SCA scan phases) check it between
units and stop starting new work once it is spent. Lower per-tool timeouts
(e.g. apktool's 600s window, the MobSF per-request timeouts) remain in place
as secondary guards; the deadline binds whichever is shorter. Work interrupted
by the deadline is explicit, never silent: the stage records `timeout` in
`run_manifest.json` (distinct from `not_run` and `error`, a `--strict`
failure like every other non-success outcome), keeps the findings collected
so far in a partial artefact whose coverage self-declares the interruption
(`coverage.interrupted` in `static.json`, a `stage deadline exceeded…`
`db_state` in `sca.json`, an `interrupted` marker in `mobsf.json`), and a
partial scan is never cached as a complete one. A stage that merely finished
slower than its budget still records `ok` with the over-budget warning and
`budget_exceeded: true` — the timeout status is reserved for work the
deadline actually cut short.

Finding evidence locations are sampled up to `report.evidence_locations` (default 15),
recording `locations_truncated: true` in the finding JSON when hits exceed the cap.
Per-rule finding and pre-cap occurrence totals appear in §1.3 (`Occurrences by rule`)
and JSON `metadata.rule_occurrences`, with cross-engine merges keeping the highest
explicit occurrence count rather than double-counting overlapping engine views.

**Redaction happens once, at the canonical-adapter boundary.** Each finding's
evidence is redacted exactly once when the loader canonicalises it — that is
what `finding_id` hashes, which is what keeps ids content-derived and stable
across runs and work directories. The report stage must not add a *second*
redaction pass before scoring: the risk score's internal re-correlation keys
exact duplicates on `(rule, evidence, location, discriminator)`, and scoring a
twice-redacted list could collapse findings the loader kept apart, leaving the
§1 counts and the score's breakdown disagreeing. `render_app()` therefore
scores the loader's list directly and hands the same list to `run()` for the
SUMMARY row and the `--fail-on` gate, while every rendered or persisted
artefact (Markdown, JSON, SARIF, HTML, `<slug>-findings.json`,
`findings.all.json`, `coverage.json`, the SUMMARY body) redacts independently at
write time.

**SARIF readout.** SARIF 2.1.0 output includes baseline-suppressed findings as
results carrying a `suppressions` block (`kind: "external"` plus the accepted-risk
justification), so a SARIF-only CI consumer no longer reads an accepted risk as
an absent finding; they stay out of the Markdown findings list and Section 7
still names it. Third-party SDK findings and arbitration-refuted findings are
appended the same way, each flagged with a `properties.origin: "sdk"` /
`properties.arbitration: "refuted_by_observation"` property so a consumer can
filter them exactly like the JSON `sdk_findings`/`refuted_findings` buckets
(run-level `sdk_count`/`refuted_count` mirror `leads_count`/`suppressed_count`;
`leads_count` is the app's full lead population — the segregated Appendix-B
leads plus any leads `--include-potential` folded into the results, so it can
exceed the JSON `leads` bucket, which is empty in that mode with the count in
`leads_folded_count`).
Without this, an app whose only defects are third-party would render
`results: []`. Upgrade note: both buckets are new additions to `results`, so a
pipeline that counts `results` or alerts on every open row will see new entries
after upgrading — filter on `properties.origin` / `properties.arbitration`.
`kind` helps too: refuted rows always carry `kind: "review"` — deliberately
`review` rather than `notApplicable`, which some consumers drop entirely;
`review` is the renderer's established non-failing encoding (shared with
heuristic leads) and never opens an alert. Potential-confidence rows carry
`review` too under default flags, folding to `fail` only when
`--include-potential` admits potential findings everywhere, exactly like
first-party leads. Positive controls are not SARIF results — they are
strengths, rendered in §3 and the JSON `positives` bucket only.
`invocations[0].executionSuccessful` is `false` when any stage
ended `not_run`, `unavailable`, `error` or `timeout` (a `partial` stage that ran
keeps it `true`), so the headline completeness flag agrees with
`properties.stage_coverage`. A rule's `defaultConfiguration` level /
`security-severity` is derived from the rule's *worst* result — including the
appended SDK, refuted, and suppressed buckets — rather than the
first result the renderer happens to visit, so a descriptor can never advertise
a weaker level than one of its own results.

SARIF de-duplication semantics (result identity, not provenance):

* A result's identity is `(finding_id, rule_id, location)`. `finding_id` hashes
  the (already redacted) evidence and location, so two distinct findings — two
  different accepted risks, two different secrets — keep distinct ids, distinct
  `partialFingerprints` and distinct `suppressions` justifications. Nothing is
  collapsed by suppression: each signed-off row keeps the reason its own baseline
  entry carries.
* An exact identity repeat is emitted once. That is one finding reported by more
  than one population (an accepted risk that is also a primary finding), not two
  authorisations to reconcile.
* The loader always supplies a canonical `finding_id`; when `render_sarif` is
  called directly with hand-built findings that lack one, the key degrades to
  `(rule_id, location)` so those duplicates are still collapsed instead of
  emitted twice.

MobSF severities are canonicalised (`warning`/`good`/`secure` mapped to standard levels,
and unrecognised severities mapped to `medium` with an explanatory note). MobSF's
`good`/`secure` rows describe controls the app got *right* (modern signature scheme,
secure random, …): they are flagged as positive controls (`positive: true`), so they
render in §2 with the `positive` verdict and appear in §3 Positive controls instead of
counting as informational defects in §1. Findings whose
ids were not canonicalised (e.g. `MSTG-CRYPTO-3`) survive into §2 with their original
control id; `DYN-*`/`ZAP-*` ids have no rule-table entry and receive generated
impact/remediation/verify text pointing at the underlying hook and `dynamic/events.json`.

## Stage coverage

`report` never claims work that did not happen. `audit/lib/coverage.py`
derives a per-app **Stage coverage** table (§1.1 of every report) from the
result JSON files themselves — `inventory.json`, `static.json`, `sca.json`,
`mobsf.json`, `dynamic/findings.json`, `dynamic/zap/zap_passive.json` — all of
which `clean` preserves, so coverage stays truthful after intermediates are
reclaimed. Each row shows whether the stage **ran** — or **partial** with a
parenthesised reason when the stage ran but could do only part of its work
(for example dependency-check over an APK whose dependencies carry no package
identifiers): a `partial` stage keeps `ran=True`, so it passes the stage gate,
which keys on missing or stale results; the reason and the §1.1 coverage note
disclose the gap — the age of its result
(**stale** when older than `config.json: report.stale_after_days`, default 30),
the **Raw items** count — entries in the stage's result file, before
cross-engine dedupe and §1 partitioning, so it can legitimately exceed §1's
totals (a ZAP proxy session easily logs more raw alerts than the report has
deduped findings) — and the surfaces it speaks for (including
`dynamic/findings.json` `exercise_coverage`, `process_coverage`, and
`runtime` instrumentation-state metrics under §1.1 when present — the
`runtime` rows show whether the session attached, the agent loaded, the
hooks installed/fired, and, when a proxy was requested, whether it was
applied and exported). `SUMMARY.md`
carries a per-app coverage column plus a "Stage coverage notes" list, and
`report --fail-on` prints an extra warning when gating on incomplete or stale
results (additive only — the exit status still depends purely on severity).

Absent evidence is not evidence of absence; the table is prose only and never
feeds scoring, the severity table or the MASVS coverage table.

### Assessment profiles (required-stage gating)

The stage gate judges the fixed six-stage list — an assessment that
intentionally leaves a stage out (no device, no external services) can still
gate on the evidence it *did* declare required. `report --coverage-profile
NAME` (and `all --coverage-profile NAME`) selects an assessment profile, and
`--fail-on-coverage` then judges exactly the profile's required stages,
resolved per target platform:

| Profile | Required stages |
|---|---|
| `android_static` | `inventory`, `static`, `sbom` (SCA declared optional) |
| `ios_static` | `inventory`, `static`, `sbom` (the Android-only dependency stage and the runtime/proxy stages are intentionally out of scope) |
| `full_local` | `inventory`, `static`, `sca`, `sbom`, `mobsf`, `dynamic`, `zap` |
| `mitmproxy_dynamic` | `inventory`, `static`, `sbom`, `dynamic`, `mitmproxy` (the offline observer instead of the ZAP proxy) |

The semantics, all machine-readable (built-ins live in `audit/lib/coverage.py`
and are mirrored under `config.json: coverage_profiles`, which the
config-defaults drift gate compares):

- **Required** stages must have run with a fresh, usable result; a missing,
  failed or stale required stage fails `--fail-on-coverage` (exit `4`) in
  every gate mode — staleness of a required stage keeps the same
  gate-mode-independent behaviour as without a profile.
- **Intentional skip**: every stage outside the profile's required set is an
  intentional skip for that assessment. It is still disclosed by the report
  (§1.1 table, SUMMARY coverage notes), but absent or even failed evidence
  there never fails the stage gate. The report's own exit-`1` integrity
  contract is unchanged: an unusable core artefact never yields exit `0`,
  whatever the profile says.
- **Platform not-applicable**: a required stage that does not apply to the
  target's platform (the Android-only `sca`/`apkid` on an `.ipa`) is dropped
  from the required set instead of failing it.
- **Metadata**: with a profile selected, the JSON report's `metadata` and
  `coverage.json` carry a sanitized `profile` record (name, source, the
  declared and the platform-resolved required stages), so a consumer can tell
  an intentionally scoped assessment from a partial run. A required stage the
  six-stage table does not track (SBOM export, an optional analyzer) has no
  §1.1 row of its own, so its gate-relevant gap is also recorded in
  `SUMMARY.md`'s "Stage coverage notes" — the SUMMARY discloses what the gate
  judged, not only the gate's stderr message.

Operators can narrow a built-in or define their own profile under
`config.json: coverage_profiles` (a config-defined profile of the same name
wins; each entry needs a non-empty `required` stage list — unknown stage
names fail the CLI with exit `2` instead of silently gating on nothing).

Two boundaries are deliberate. Without `--coverage-profile` the fixed
six-stage gate behaviour is byte-for-byte unchanged. And the `control`/`test`
gate modes evaluate the control-level roll-up over what was tested: a
static-only profile that leaves the runtime stages unrun still reads
`not_run` on runtime-backed controls there, which is the honest statement
(those controls were not tested); only the run-level staleness pre-check is
profile-scoped in those modes. Use the `stage` gate for profile-scoped
missing-stage gating.

### Artefact health (strict readers, fail-closed evidence)

A stage result file that is *missing* is a coverage fact; one that exists but
cannot be trusted must never read as a clean zero-finding engine. The report
loader (`report.load_findings_with_diagnostics()`, with `load_findings()`
kept as the list-only compatibility wrapper) consumes every stage artefact
through `audit/lib/artifact_health.py`'s strict reader instead of the
permissive `read_json` helper (which stays in place for optional metadata —
config, status markers, enrichment JSON). The reader refuses symlinked
artefacts or intermediate directories without following them, rejects files
beyond 256 MiB or findings lists beyond 200,000 items before parsing, decodes
strict UTF-8, parses JSON explicitly, and requires a JSON object with the
expected findings/alerts list. Every status has a distinct name so a reader
can tell the outcomes apart:

| Status | Meaning |
|---|---|
| `ok` | parsed, shape verified, items present |
| `valid_empty` | parsed, shape verified, findings/alerts list empty — a real "engine ran, nothing found", never conflated with unreadable evidence |
| `partial` | some items failed canonical validation; accepted/rejected counts and the first capped, redacted error are persisted |
| `rejected` | every item failed validation — the engine's whole population was lost, not "nothing found" |
| `invalid` | truncation/corruption/wrong shape/symlink/size or item limit |
| `missing` | no file at the expected path (coverage fact, never a failure) |
| `unreadable` | exists but cannot be read (IO error, not a regular file) |
| `stale_target` | evidence recorded for another build of this package (or identity-less legacy evidence on an identity-aware work directory); deliberately dropped with the drop count recorded |

### Target and run identity (freshness contract)

Every stage artefact that carries security evidence names the target it was
produced for and the toolkit invocation that produced it, and every consumer
verifies that identity before the evidence may count for the current target.
The contract lives in `audit/lib/assessment_context.py`:

- **Target identity** — canonical input path, canonical SHA-256, format
  (`apk`/`aab`/`ipa`), package/bundle id, display path, and the provenance of
  any *derived* input a stage actually processed (an AAB's generated universal
  or extracted base APK; a Frida-Gadget repackaged build used for `--attach`).
  A runtime observation from a Gadget build is explicitly labelled
  `gadget_repackage` — it is never presented as the original signed build.
- **Run identity** — one opaque run id per toolkit invocation, its start
  timestamp, the toolkit version and VCS revision (when available), and
  SHA-256 digests of the sanitized effective configuration (secrets and
  machine-specific path overrides excluded), the detection rules and the
  vendored MASVS/MASTG catalogue.

The anchor record is the additive `assessment` block the inventory stage
writes into `inventory.json`; a work directory whose inventory carries it is
*identity-aware*. Writers stamp the same block onto their artefacts: dynamic
`findings.json` (Android and iOS; `observations.json` is a bare list whose
authority is paired to the findings document written by the same persist
step), the plugin host for every validated plugin artefact, and the
OSV-Scanner / Semgrep / deep-native documents. Pre-existing engine fields
(`static.json` `hash`, `sca.json` `apk_sha256`, `mobsf.json` `hash`, the ZAP
capture block) continue to serve as the comparison record for those stages.

Before evidence is used it is compared against the current target:

| Verdict | Meaning | Effect |
|---|---|---|
| `fresh` | recorded hash matches the current target | loads normally |
| `stale` | recorded hash belongs to a different build of this package | quarantined — dropped from findings, score, gates, coverage and arbitration |
| `foreign` | recorded package differs from this work directory's target | quarantined |
| `legacy` | no comparable identity recorded | quarantined on identity-aware work directories; loads with a visible note elsewhere |
| `unverified` | the current target hash is unknown | loads unchanged (nothing to compare against), noted in the health record |

A comparison is only ever enforced when the current target hash is known, so
degraded work directories keep their pre-identity behavior; no hash is ever
invented for evidence that lacks one. Same-hash reuse stays valid and cheap:
identities are resolved from the recorded inventory block (no re-hashing per
render), and the optional analyzers keep their SBOM/SBOM-input reuse when the
recorded hash matches. The optional analyzers also verify their *inputs*:
OSV-Scanner regenerates a cached SBOM that is not tied to the current input
hash, and Semgrep/deep-native refuse to run over decoded trees or static
native inputs that record a different build (or no provenance) — the stage
reports `unavailable` and names the remedy (re-run the static stage).

Legacy artefacts (written before this contract existed) are never silently
reinterpreted as current evidence. After an inventory re-run marks the work
directory identity-aware, an identity-less artefact is quarantined and
displayed as previous-run context (the §1.1 row shows `error` with the reason
and the health record keeps the verdict); an operator who explicitly accepts
the risk can set `report.trust_legacy_artefacts: true` to load it, which
still never overrides a recorded `stale`/`foreign` hash. That trust override
covers *loader output only*: the optional analyzers' input gates (Semgrep's
decoded trees, deep-native's static/native inputs, OSV-Scanner's SBOM) refuse
unattributable inputs regardless of the flag, because scanning them would
mint *new* evidence labelled as this target's — and §1.2 control coverage
denies rule-executed credit to a plugin artefact whose identity does not
match the current target, so plugin-backed MASTG tests roll up gate-failing
(`not_run`/`error`) instead of `tested_no_finding`.

`run_manifest.json` carries the same identity block (`assessment.target` +
`assessment.run`), and every rendered report header shows the run id and
toolkit revision, plus an explicit derivation note when the evidence came
from an AAB-derived APK or a Gadget-repackaged build. The JSON report's
`metadata` carries the full `target_identity` and `run_identity` records.

The per-artefact records are persisted to `work/<slug>/artefact_health.json`
(clean keeps it) with accepted/rejected totals and an `integrity_ok` verdict.
The coverage table reads the same strict reader: an unusable artefact
downgrades its stage row to `error` (`ran=False`, capped reason) so the stage
gate and the `control`/`test` gates refuse it, `coverage.json` gains an
additive `artefact_health` block, and SARIF's `invocations[].executionSuccessful`
flips to `false` (the health block appears in SARIF/JSON only on failure, so
healthy reports stay byte-identical to earlier output). `report`/`all` exit
`1` — the partial-report contract — when a core artefact is unusable or its
findings were all rejected, and never `0` on such evidence; `--fail-on`
severity `3` and `--fail-on-coverage` exit `4` still take precedence when they
fire. Partly-rejected artefacts keep both counts on the record (§1.1 coverage
note and the persisted health document) instead of silently shrinking the
engine's population.

## Dedupe and scoring

* Findings from different engines are canonicalised and correlated before scoring
  by `audit/lib/correlate.py` (`report.DEDUPE_ALIASES` maps engine-specific ids
  such as `mobsf-android_aes_ecb` → `CRYPTO-ECB` and `dyn-web-ssl` →
  `WEB-SSL-ERROR`; alias lookup is case-insensitive, so the same id written
  `MOBSF-android_aes_ecb` matches).
  When `report.correlation` is enabled (default), static and dynamic findings join
  on canonical `runtime_join_key` anchors (`exact_method` on `(class, method)`,
  with `smali_fallback` for obfuscated Smali classes and `class_fallback` when
  a unique static class matches), recording provenance badges (`source: static+dynamic`),
  without promoting confidence solely from merging.
* Ambiguous multi-candidate joins or contradictory control claims (e.g. static
  missing-pinning or missing `FLAG_SECURE` paired with active runtime controls on
  the same target) are kept separate and marked `needs_review` across Markdown,
  HTML, JSON, and SARIF outputs.
* An unattributable cross-engine duplicate — a report from another engine that
  carries no entity naming one of several local findings already reporting the
  same rule — is kept, flagged `needs_review` with the candidate findings it may
  duplicate, and excluded from the risk score: the defect class stays counted
  through the local findings, so one unresolved copy cannot inflate the score
  through repetition.  Attribution is decided on the complete finding set, not
  on the order the engines were processed in, so a copy cannot fold into (and
  escalate the severity of) an arbitrary local finding either way round.  The
  copy stays listed in the report tables and in `--fail-on` gating, like any
  other real report awaiting analyst resolution.
* Cross-engine copies are attributed in one deferred post-pass that runs after
  every local finding of the rule has been placed: anchor agreement
  (`exact_method`, then `smali_fallback`/`class_fallback`) picks the local site,
  equally-strong candidates are broken by a content-derived key, and a copy that
  matches no local anchor either folds into a lone local site of the rule (for
  MobSF and locationless FlowDroid reports, with `merge_into`'s cross-file
  severity guard keeping a differing MobSF location from laundering severity)
  or stays standalone.  A finding is a foldable copy only while its provenance
  is auxiliary-only; a local finding that already absorbed a copy (e.g.
  `source: static+mobsf`) is never re-folded as a copy, so correlating an
  already-correlated list — as the risk score does — folds nothing again and
  the score's per-severity counts always equal the rendered population.
* The risk score uses confidence-aware evidence weighting: `confirmed` carries
  1.0 weight, `likely` carries 0.75 weight, and `potential` heuristic leads
  carry 0.35 weight (configurable via `report.confidence_weights` in `config.json`).
  The penalty curve applies per-severity caps with diminishing returns
  (`SEV_WEIGHT`/`SEV_CAP`), so repeated findings cannot saturate the score to 0;
  the score never drops below 5.
* Severity clamps (`critical >= 2` → critical ≤ 29, `critical == 1` → poor ≤ 54,
  `high >= 1` → acceptable/poor ≤ 74) are evaluated against confirmed and likely
  findings only (`confident` bucket). First-party findings and third-party
  `critical` findings enter the `confident` bucket; non-critical third-party SDK
  findings (including `high`) still weigh into the numeric curve at
  `scan.thirdparty_weight` without triggering severity clamps. A `potential`
  finding alone never triggers a severity clamp.
* A weighted score below 30 carries the rating `critical (score)` when the
  confident bucket contains no critical finding; plain `critical` is reserved
  for reports with critical findings. The qualified label describes the score,
  not a detected finding, so `--fail-on` continues to gate on finding severity.
* Reports partition verified findings into Section 4 ("Findings") while heuristic
  `potential` leads are segregated into Appendix B ("Analyst triage (unverified leads)")
  with an explicit count and policy statement.
* `--include-potential` sets weights to 1.0 across all confidences and folds
  heuristic leads into primary findings and severity clamps (escape hatch for
  aggressive scoring).
* Informational inventory items, positive controls, suppressed findings and
  arbitration-downgraded findings do not reduce the score.
* Mapping a finding to several MASVS controls keeps every one of them: the
  canonical v1 dict records the full list (`masvs_controls`) and §2 counts the
  finding under each control it covers, instead of only under the first.
* Every manifest/code finding carries `cwe`, `description`, `impact`,
  `remediation` and `verify` metadata in JSON and Markdown reports.

## Evidence arbitration

Findings observed on instrumented dynamic paths are corroborated or refuted:
* Corroborated observations alone maintain severity and are promoted to `confirmed` confidence.
* Conflicting observations (both corroborating and refuting evidence matched on the same rule/entity) preserve original severity and confidence rather than promoting to `confirmed`, and flag `needs_review` with `correlation.state = "conflicting"` when `report.correlation` is enabled.
* Refuted observations alone (where defensive controls are verified on the active execution path) are downgraded by one severity level and annotated with runtime evidence in a dedicated report section, never deleted outright.

Observation scoping — call-site authority: refuting or promoting a finding
requires a defensible call-site identity, not just a shared rule.  When the
finding carries entity context (class/file/method), an observation arbitrates
it only when their anchors agree on class **and** method (`exact_method`), or
when the method pair is a reviewed semantic equivalence in the arbitration
module's curated call-site table (`report_arbitrate`) within one class
(`semantic_callsite`) — e.g. a WebView SSL finding anchored on the
`onReceivedSslError` override and a runtime observation of the
`SslErrorHandler.proceed`/`.cancel` action taken inside it describe the same
call site, so that observation may arbitrate the finding.  Class- or
smali-level agreement alone never clears or confirms anything: those
observations flag the finding `needs_review` (with a `correlation.reason`
naming the occurrences) so the unresolved dynamic evidence stays visible for
manual attribution instead of one method's defensive action clearing another
method's defect out of score and gate.  An observation naming a different
method — or a different class — is evidence about that other call site: it
neither arbitrates the finding nor flags it.  Method tokens are normalized
before comparison (an event-style `Class.method` spelling or a parenthesized
overload spelling matches its bare counterpart), and the curated table is
deliberately small: every entry is a reviewed decision, and an unmapped pair
stays review-only.

An observation whose anchors lack any class/file context (entityless,
method-only, or framework-class-only) cannot be attributed to any one site —
it stays rule-wide only for findings that lack entity context too, and never
silently applies to an entity-scoped finding: those are flagged `needs_review`
(with a `correlation.reason` naming the unattributable occurrences) so the
dynamic evidence stays visible for manual attribution instead of one
anchorless observation refuting or promoting every site of a rule at once.
Conversely, entity-scoped evidence reaches a finding without entity context
only when that finding is the rule's sole site (the attribution is unique);
with several sites the evidence could belong to any of them and is flagged for
review instead.  That flag is a visibility act, not a correlation merge: it is
governed by `report.dynamic_arbitration` alone and also fires when
`report.correlation` is off (only the conflicting-observations annotation is
correlation-gated).

Every applied observation records why it was allowed to arbitrate on the
finding — `arbitration.match_tier` (`exact_method`, `semantic_callsite`,
`unique_candidate`, or `rule_wide`) plus `arbitration.match_reason` and the
runtime evidence — in the JSON report and in the Markdown arbitration
section, so a reviewer can audit each refutation or promotion.  The
cross-finding conflict roll-up is scoped the same way: a class whose execution
paths produced both corroborating and refuting evidence is flagged
`conflicting`, while a different class's clearance or conflict never becomes
this finding's.

A downgraded finding is *reported, not scored*: it appears in the Evidence
arbitration section, in §2's population note, in the §1 `Evidence arbitration
(downgraded)` row and in `SUMMARY.md`'s `(+N arbitrated)` total — and is kept
out of the risk score and out of `--fail-on` gating, so "Critical 0 / High 0"
never sits next to a score or a gate that still counted it. One execution path
cannot clear another path, so a downgraded finding is never removed either.

## Analyst review sidecar

`work/<slug>/analyst_review.json` records the manual tester's verdicts beside
the automated findings — a review layer, not a scoring layer. It is separate
from `audit/baseline.json` (accepted risks) in both direction and authority: a
review never suppresses, removes, re-scores, or rewrites a finding, and the
baseline never reads reviews.

```json
{
  "schema_version": "1.0",
  "reviews": [
    {
      "finding_id": "0123456789abcdef",
      "verdict": "confirmed_exploitable",
      "status": "final",
      "reviewer": "tester1",
      "date": "2026-12-20",
      "exploitation_context": "reachable from the exported launcher activity",
      "reproduction_steps": ["install the fixture", "launch and rotate"],
      "evidence_references": ["dynamic/events.json", "static.json#CRYPTO-ECB"]
    }
  ]
}
```

- `finding_id` is the content-derived id the report already carries (copy it
  from the finding block or `<slug>-findings.json`); `verdict` is one of the
  fixed `confirmed_exploitable | confirmed | not_exploitable | false_positive |
  needs_more_info` values; `status` is an optional `draft | final`. The full
  shape is vendored in `audit/schemas/analyst-review-v1.schema.json` for
  external validators.
- **Rendering is opt-in** (`report.analyst_review: true`, default off so
  existing reports stay byte-identical): matching reviews add `Analyst Review`
  bullets inside the primary finding's Markdown/HTML block, the redacted
  review list rides the JSON report's `metadata.analyst_reviews`, and every
  review not attached to a §4 block — one whose id names a suppressed,
  third-party, arbitrated, or Appendix-B finding, or no finding at all — is
  listed in an explicit "Analyst review" section, so a recorded verdict can
  never silently vanish between the renderers. SARIF output is unchanged.
- **Isolation.** Loading the sidecar never mutates the finding list: the risk
  score, the `--fail-on` gates, the partitioning, baseline matching, and
  `finding_id` are all unchanged with and without reviews. A review reading
  `false_positive` is an annotation only — suppressing a finding still
  requires a baseline entry.
- **Bounded and redacted.** Hand-authored files are tolerated: malformed
  entries (missing id, unknown verdict) are dropped with a counted warning,
  field-level defects (a malformed date, an unknown key) drop the field and
  keep the verdict, and every text field passes the shared redaction sink, so
  a token pasted into a reproduction note cannot reach a rendered report.
  The sidecar travels in evidence bundles (`analyst_review.json` is part of
  the canonical artefact set).

## Evidence bundle (`--bundle`)

`report --bundle OUT.zip` packages the canonical work-directory JSON artefacts
plus the rendered report into an atomic zip with a SHA-256 manifest
(`bundle_manifest.json`, `schema_version` `1.0`, `files: [{path, bytes,
sha256}]`). The manifest format is unchanged by the additions below.

- **Complete dynamic evidence.** Besides `dynamic/findings.json`, endpoints,
  and the immediate dynamic subdirectories, the bundle now carries the root
  `dynamic/events.json` (the raw session) and `dynamic/observations.json`
  (the runtime observations that drive correlation and arbitration), plus
  `analyst_review.json` when present. A restored bundle can therefore defend
  a corroborated or refuted verdict instead of only naming it: extracting the
  zip into a work directory and re-running the report reproduces the same
  finding ids, correlation states, arbitration verdicts, and risk score.
- **Bounded, streamed, never silent.** Every artefact is streamed into the
  archive in fixed-size chunks (hashed as it goes), so memory stays bounded
  whatever the artefact sizes. An artefact above
  `report.bundle_max_artefact_bytes` (default 64 MiB) is *not* included and
  *not* silently dropped: the bundle manifest gains a `skipped` list naming
  the path, its size, and the reason, and the export warns on stderr. Raise
  the key (or pass `max_artefact_bytes` to `export_evidence_bundle()`) to
  include such artefacts.
- **Authenticity stays external.** The manifest proves integrity of what was
  bundled; signing/notarizing a bundle remains an external, operator-driven
  step.

## Accepted risks (baseline)

`audit/baseline.json` (schema v2) records risks the client formally accepted.
Manage entries with `./sec-audit suppress {add,remove,list,validate}` or edit the JSON directly.
A matched finding is removed from the risk score and the severity tables but is
still listed — with its scope, expiry, and sign-off — in Section 7 of the
report, so nothing is hidden:

```json
{
  "version": 2,
  "suppressions": [
    {
      "finding_id": "0123456789abcdef",
      "rule_id": "MANIFEST-LEGACY-STORAGE",
      "package": "com.example",
      "expires": "2027-01-01",
      "reason": "accepted: only non-sensitive cache data",
      "by": "owner",
      "date": "2026-01-10"
    }
  ]
}
```

Prefer instance-scoped `finding_id` entries (or `entity` + `rule_id`) with an
`expires` date (`YYYY-MM-DD`) so a new occurrence of the same rule is never
silently suppressed. Baseline entries are evaluated on schema-adapted findings
prior to cross-engine merge (so engine-specific IDs and pre-merge `finding_id`
values match directly, and `finding_id`-scoped suppressions stay isolated to
that engine instance without suppressing unsuppressed peers), expired entries
are not applied, and unknown `rule_id` or unmatched identifiers emit warnings.
The typo check knows the plugin-local rule-id families (`CAPA-`, `GHIDRA-`,
`RIZIN-`, `MITM-`, `ANDROGUARD-`, `SYFT-`, `OBJECTION-`, `EXODUS-`,
`R2FRIDA-`) and the iOS catalogue, so valid plugin findings never warn as
unknown, and a typo inside those families is only ever suggested a near-exact
match from its *own* family. The runtime-generated id spaces — `FLOW-<source>`
`-<sink>` taint pairs and `MOBSF-<MobSF API rule key>` rows — are accepted by
prefix, because their ids cannot be enumerated up front and typos there cannot
be detected (a degenerate shape such as a truncated `FLOW-` still warns).
Legacy v1 rule-wide entries (`rule_id` without
`finding_id`/`entity`) continue to work with a `legacy_scope=true` warning and
can be migrated with `./scripts/migrate_baseline.py` — the migration dedupes
migrated entries on the full scope (`finding_id`, `rule_id`, `package` *and*
`entity`), so sibling entries that differ only by entity all survive, and
re-running the migration neither duplicates nor drops entries.

`finding_id` is content-derived: it hashes the (redacted) evidence and location,
which is what makes it stable when line numbers shift between builds. The report
loader also strips the absolute work-directory path out of every engine's
findings before the hash, so the id no longer depends on where the pipeline ran
either. A v2 entry recorded by an **older build** — whose evidence still embedded
that path — therefore stops matching after an upgrade, and the accepted risk
reappears as a finding with an unmatched-baseline warning. Re-generate v2
baselines when upgrading, and prefer `entity` + `rule_id` (or plain `rule_id`)
scope, which is immune to the evidence text changing.

Omit `package` only for cross-app suppressions. Like `config.json`, this file
carries identifiers and sign-off information only — never credentials.

## Continuous assessment (differential regression)

Repeated runs of the same app become comparable instead of anecdotal.  Because
`finding_id` is content-derived and stable, findings can be diffed between app
versions by id rather than by line numbers that shift with every build.

* **`report --compare PREV.json`** (also on `all`) diffs the current run
  against a previous JSON report by `finding_id`, classifying findings as
  `new / fixed / regressed / improved / unchanged / unmeasured` (a package
  mismatch exits with an error instead of reporting fake deltas).  The diff
  is also written to
  `reports/<slug>-compare.json` — deterministic, machine-readable, and suitable
  for CI trend storage.  Bucket transitions dominate severity/confidence
  deltas, and suppression is the dominant signal: a finding that became
  suppressed (accepted risk) is classified *improved* — never regressed — even
  when its severity or confidence increased, because it no longer gates
  anything, while lifting a suppression stays *regressed*.  The comparison
  reads every report bucket — `findings` / `leads` / `suppressed` plus the
  `sdk_findings` / `refuted_findings` / `positives` keys, which are part of
  **every** JSON report (compact or not), so default-format snapshots gate on
  the full population: SDK findings are treated like primary findings for
  new/worsened detection (they score and gate, so a brand-new third-party
  finding trips the gate), while refuted and positive-control findings never
  score or gate — their refuted/positive *state*, not the list they were
  found in, decides that.  Leaving the gating population (gating →
  refuted/positive) is unchanged-count only — a documented policy, never a
  silent fix — while the mirror move is a *regression*: a finding that
  regains a gating state (an arbitration refutation lifted, or a positive
  control now reported as a defect) gates again and trips the gate.  A
  snapshot without an `sdk_findings` key (an older default-format report)
  never recorded third-party findings, so its SDK population counts as *not
  measured* rather than empty: upgrading the snapshot format does not fail
  the gate on findings the old snapshot could not have measured.  Absence is
  also source-aware: `report --compare` resolves the current run's per-stage
  health from the work directory (and each snapshot's embedded
  `coverage.stages` block when present, so compact snapshots carry their
  own), and a finding that disappears while the stage that produces it did
  not run, errored, went stale, or cannot be verified against the current
  target is classified *unmeasured* — with the stage and reason on the diff
  item and in `reports/<slug>-compare.json` — never *fixed*; the mirror case
  (a finding first recorded by a run whose stage could not have measured it)
  is not counted *new* either.  Snapshots without any health information keep
  the pre-health behavior, so old archives compare exactly as before — when
  no health was recorded, check §1.1 stage coverage (or the diff's score
  context) before reading a disappearing CVE as remediation.  Note that
  new third-party (SCA) findings now trip `--fail-on-regression` where older
  builds silently ignored them — size `scan.thirdparty_weight` and the SCA
  stage's CVE output for your CI tolerance.
* **`report --compare PREV.json --fail-on-regression`** turns that into a
  gate: exit status 3 when any finding is new or worsened (severity or
  confidence regressions bucket changes included; newly-suppressed findings
  count as improvements and never trip it).
* **`scripts/compare_runs.py CURRENT.json PREVIOUS.json [--out diff.json]
  [--fail-on-regressed] [--summary-out FILE]`** is the CI entry point
  (exit codes `0` clean or when `--fail-on-regressed` is not passed, `3`
  regressions with `--fail-on-regressed`, `2` unusable input).  Output is
  deterministic for identical inputs.  Health-aware diffing (`unmeasured` vs
  `new`/`fixed`) requires `--compact-json` snapshots: default-format JSON
  omits top-level `coverage.stages`, so any side lacking it defaults to
  `unknown` stage health and absences fall back to prior classification
  (`report --compare` supplies current-side health from the work directory,
  leaving only the previous snapshot dependent on `coverage.stages`;
  `scripts/compare_runs.py` needs `--compact-json` on both snapshots).  The CI
  workflow's `differential` job
  proves the tool's integrity both ways — comparing a golden report against
  itself must exit clean and produce an identical diff document, and
  comparing a golden report with one injected new finding proves
  `--fail-on-regressed` really exits `3` — and separately proves render
  reproducibility: re-rendering the golden reports from the committed
  normalized inputs (`scripts/regen_golden_reports.py --render-only --regen-golden`)
  must leave `tests/golden/` byte-identical.  The end-to-end drift catcher
  remains the live static-to-golden canary in the `test` job.
  `--summary-out` is a single-writer file (for example `$GITHUB_STEP_SUMMARY`) —
  do not share one path across parallel jobs.
* **Opt-in history:** with `report.history_enabled: true` (default `false` —
  this experimental capability is never default-on), each `report` run merges
  the current findings into `work/<slug>/finding_history.json`: a stable
  `finding_id -> {bucket, rule, last severity/confidence, runs_seen}` map.
  The history document is built from the same partition the report renders:
  `primary` is §1's defects-only population (SDK findings, positive controls
  and suppressed findings carry their own buckets), and `--include-potential`
  folds heuristic leads into `primary` exactly as it does in §1.
  `continuous.trend_summary()` classifies the current run against it
  (`new / recurring / absent`), which is what makes version-to-version deltas
  durable across more than two runs.
* The history file is a JSON result, so `clean` preserves it alongside every
  other result artefact.
* **Operational snapshot (phase-over-phase):** `scripts/observe_snapshot.py`
  turns the four fixtures' pipeline artifacts into one deterministic committed
  snapshot, `tests/observe/baseline.json` — per fixture: every stage's
  `status`, integer-rounded duration and over-budget flag plus the reported
  tool versions (from `run_manifest.json`), finding counts by severity,
  confidence and source (from `reports/<slug>-findings.json`, written by
  every report run regardless of `--format`), and the fixture APK's sha256.
  Sorted keys, no timestamps, no host paths — identical artifacts render
  identical bytes, so a diff of the committed file across phases is
  meaningful.  `--check` re-derives the snapshot from the current artifacts
  and exits `3` when a metric regresses beyond the documented thresholds
  (exit `2` on missing/corrupt artifacts, mirroring `compare_runs.py`): a
  stage status regressing on the rank `ok`/`ran_no_findings` < `partial` <
  `not_run`/`unavailable` < `error`/`timeout`/`denied_network` (unknown
  statuses rank worst — fail closed), a baseline stage missing from the
  fresh run, a false→true `over_budget` flip (true→false is an improvement,
  by design), a stage duration above `max(2× baseline, 10s)` — the `mobsf`
  stage uses `max(2× baseline, 30s)`, because MobSF re-serves its own
  previous scan of the same APK, so a warm-container capture can baseline
  the stage near 0s and the first cold scan after a container recreate must
  not read as a regression — or the fixture's total duration above
  `max(2× baseline, 10s × stage count)` (the aggregate floor scales, so a
  uniform same-host slowdown stays within the noise the per-stage floors
  absorb), any finding-count delta (the fixtures are pinned,
  so both directions are drift needing review), or a changed fixture APK
  hash.  A baseline whose `schema_version` differs from the script's is
  refused (exit 2), never structurally compared.  Tool-version changes and
  stages only the fresh run has are reported as notes, never failures — tool
  upgrades belong to the toolchain runbook above.  Capture must describe
  exactly one `all` invocation per fixture on a cold tree, with the
  environment the baseline should attest (tools fetched, MobSF container up —
  a MobSF-down capture records `mobsf: error`, and because a status
  improvement is never a regression, that degraded baseline would silently
  accept a worse world later):

  ```bash
  ./sec-audit preflight                  # tools fetched, versions match, MobSF reachable
  ./sec-audit start mobsf                # the capture records mobsf: ok — keep the container up
  ./sec-audit clean --yes                # reclaim intermediates (keeps result JSONs)
  rm -rf work/com.secaudit.fixture*/dynamic          # clean keeps dynamic/; `all` does not run it
  rm -f work/com.secaudit.fixture*/run_manifest.json work/com.secaudit.fixture*/*.status.json
  for f in vuln clean v1only obfuscated; do ./sec-audit all --apk apks/sec-fixture-$f.apk; done
  .venv/bin/python scripts/observe_snapshot.py          # rewrite tests/observe/baseline.json
  .venv/bin/python scripts/observe_snapshot.py --check  # exit 3 on regression
  ```

  The marker/manifest reset matters: `clean` deliberately preserves the
  per-stage `*.status.json` markers (and `dynamic/`), `run_manifest.json` is
  synthesized from those markers when absent, and the report stage re-renders
  preserved dynamic findings — without the reset the "baseline" would mix
  stage entries and dynamic findings from older invocations into one snapshot.
  Warm-cache checks can only be faster than the cold baseline, so they never
  trip the duration gate.  The committed baseline is a **same-host
  reference**: durations are host-relative, so after changing the host,
  toolchain or fixture set, re-capture before running `--check` — comparing
  artifacts from a different environment against this baseline trips the
  duration gate on nearly every stage, which is the gate working as designed,
  not a pipeline regression.

* **Performance baseline (budget observation):** `scripts/observe_snapshot.py
  --perf` records the *observation floor* under the same baseline's `perf`
  key: every fixture is run `--runs` times (default 3, run-major — run 1 over
  all four fixtures, then run 2, so every fixture sits at the same
  cache-warmth position), each run starting from the documented cold state
  above, and the **median** per-stage wall-clock per fixture is written
  together with a UTC `captured_at` and a `host` note (cores/CPU/RAM) so
  numbers stay comparable across hosts and phases.  `config.json` `budgets`
  are the *enforcement ceiling* — stages that consume a deadline derive it
  from their budget and stop starting new work once it is spent, work the
  deadline actually cuts short records `timeout`, and every stage that
  merely finishes slower records `ok` with the over-budget warning and
  `budget_exceeded: true`, never a refusal — while the perf baseline is
  what this host actually took; it is
  never a gate (`--check` validates only its shape and preserves it across
  both capture directions, like the snapshot preserves `perf`).  After the
  capture the script prints a `flag:` line for every ran stage whose median
  exceeds the section's recorded `budget_fraction` (50% by default) of its
  config budget — stages whose status is not `ok`/`ran_no_findings`/`partial`
  are noted, never flagged (a `not_run` stage's 0s must not read as a fast
  stage).  The perf capture observes the **device-less** pipeline: a
  `dynamic` stage attested in the operational snapshot (captured after a
  `--with-dynamic` run) is exempt from the per-run stage requirement, and a
  dynamic entry never appears in the perf medians.  Same environment
  requirements as the operational snapshot (tools fetched, MobSF container
  up).  The work-tree reset cannot clear MobSF's server-side scan cache, so
  the perf medians for the `mobsf` stage measure cached re-scans of a
  previously uploaded APK; the cold MobSF cost is what the operational
  snapshot's `mobsf` row records.  Because the perf runs leave post-`all`
  artifacts for every fixture,
  re-capture the operational snapshot before the next `--check` when the
  perf runs were colder than the committed snapshot:

  ```bash
  .venv/bin/python scripts/observe_snapshot.py --perf          # 12 cold `all` runs, ~5 min
  .venv/bin/python scripts/observe_snapshot.py                 # re-align the snapshot with them
  .venv/bin/python scripts/observe_snapshot.py --check         # exit 3 on regression
  ```

* **Family performance distributions and gate:** `scripts/perf_capture.py`
  measures what the medians above do not, per app family declared in
  `tests/performance/manifest.json` (schema-validated, fail-closed): five
  **cold** and five **warm** pipeline runs per app (the manifest documents the
  reset procedure — the same one the four-fixture capture uses — and cold
  runs reset while warm runs reuse the previous state), aggregated into
  p50/p95/max per stage and total, peak child **process-tree RSS** (sampled
  from `/proc`, the concurrent sum — the kernel's waited-children maximum
  would understate a multi-process analyzer), the end-of-run size of the
  **target's work directory** (bytes and file count — the shared decode cache
  is bounded by `cache.max_bytes` and LRU-evicted, so it is not attributed per
  run), **scanned/opaque byte**
  coverage extracted from the run's `static.json` (`null` when a field was
  never recorded — never 0), and **timeout/partial/error/smali-fallback
  rates**.  Cold and warm are separate distributions by construction, so the
  MobSF warm-cache caveat above applies to the `mobsf` medians within each
  mode and travels with every baseline.  The capture writes one measurement
  document (default `tests/performance/baseline.json`) carrying the
  **host/toolchain identity** (cores/CPU/RAM/kernel/system/Python + resolved
  tool versions), the iteration counts and the manifest digest it was planned
  from, sanitized before it touches disk (every string through the canonical
  redactor; absolute host paths and credential-shaped keys are refused, not
  committed).  A family the manifest declares but has not measured is
  recorded as *pending* — honestly unmeasured, never a number.  The gate
  (`--check FRESH BASELINE`, or `--against` after a capture) enforces, per
  family and per mode:

  * a stage/total **p95 beyond the baseline p95 plus the *proposed* fraction
    recorded in the baseline** (20% by default — a proposal pending measured
    operating history, not a measured current tolerance) → exit 3, reviewed
    regression;
  * any **new stage `timeout`** → always exit 3, whatever the durations say;
  * a stage p95 above its `config.json` **budget** (the enforcement ceiling)
    → exit 3.

  A fresh capture whose recorded identity (host, toolchain, iteration counts,
  manifest digest) differs from the committed baseline is refused with a
  **re-capture** request (exit 2) — foreign-host artifacts are never compared
  as regressions.  A committed baseline that a fresh capture lacks, or a
  malformed document, is also exit 2.  Before the first measured baseline is
  committed the gate is **not armed** (exit 0 with a named note): no
  performance claim is made before measurement.  Newly measured families and
  fresh-only stages are notes for review, never failures.  The scheduled
  `perf-snapshot` workflow (fixed self-hosted runner, RUNBOOK §11) runs the
  fresh four-fixture snapshot above plus this capture, and gates both against
  the committed baselines; it never runs on push or PR:

  ```bash
  .venv/bin/python scripts/perf_capture.py \
      --out work/perf-fresh.json \
      --against tests/performance/baseline.json   # capture + gate (0/2/3)
  # review work/perf-fresh.json, then commit it as the new baseline to arm the gate
  ```

## Emulator notes

* Headless (`-no-window`) boots **crash** this emulator build (SIGSEGV in QEMU,
  with or without SELinux `user_execheap`) when rendered with this toolkit's
  `-gpu guest` flag — the emulator's own default mode is `auto`. Passing
  **`-gpu host`** fixes headless boots (verified 2026-12-16: boot completes in
  ~18 s; the `-gpu guest` crash still reproduces). Windowed boots work with
  either renderer, so the toolkit boots windowed by default; set
  `device.emulator_headless: true` (and optionally `device.emulator_gpu`, e.g.
  `"swiftshader"` on a GPU-less host) to make the pipeline boot headless
  itself — the boot-flag merger then forces the renderer off `-gpu guest`
  onto `-gpu host` (an explicit software renderer is honored, and the value
  is never executed as shell). The boot window is `device.boot_timeout_sec`.
* `Root` AVD = `adb root` works (userdebug image), used for Frida + storage
  inspection. `Default` AVD for apps that detect root.
* Physical devices are only used when the target refuses to run in an emulator
  (Play Integrity hardware attestation etc.) — `device.py` prefers the emulator
  by policy and falls back to a USB device.

## Confidence & honesty policy

* Every finding carries a `confidence` field: `confirmed` (proved by evidence in
  code or a runtime event), `likely`, or `potential` (pattern match needing
  review). Dynamic findings are graded per event type; a heuristic such as
  "key outside Keystore" is not automatically `confirmed`.
* `confirmed` is reserved for locally authoritative evidence: literal manifest
  or resource attribute values, structurally validated secret formats, parsed
  binary structure, and direct runtime observations. A check that compares
  local artefacts against an external authority the offline toolkit cannot
  reach — the hosted Digital Asset Links statement behind App Links
  verification, for example — stays at `likely`, and its evidence states what
  was and was not verified plus the operator command that completes the check.
  A test guard freezes the rule ids permitted to emit `confirmed` across the
  static rule tables and emission modules, so a new locally-authoritative
  emission must be registered deliberately.
* The scoring engine weights findings by confidence band: `confirmed` at 1.0,
  `likely` at 0.75, and `potential` at 0.35. Heuristic leads contribute to the
  numeric score with reduced weight, but can never trigger severity clamps
  (such as pulling a score down to `poor` or `critical`) on their own.
* Reports partition verified findings into Section 4 ("Findings") while heuristic
  `potential` leads are segregated into Appendix B ("Analyst triage (unverified leads)")
  with an explicit count and policy statement.
* Build gating (`report --fail-on SEV`, `all --fail-on SEV`) filters by
  `--fail-on-confidence` (defaulting to `likely`). A `potential` heuristic finding
  alone cannot fail the `--fail-on` severity gate unless explicitly requested
  (a new lead can still trip `--fail-on-regression`).
* `--include-potential` provides an escape hatch that sets all confidence weights
  to 1.0 and folds heuristic leads into primary findings and build gating.
* Pattern matches (e.g. `SECRET-ASSIGN`) are meant to be triaged by a human;
  they are labelled `potential` and the values are redacted.
* Opaque frameworks (Flutter, React Native, native `.so`) are only partially
  covered; MobSF plus Frida network/crypto hooks are the best partial coverage.

## Disk usage

`work/<package>/` holds the apktool tree, the jadx sources, SCA scratch and Frida
events — hundreds of MB per app on real targets — and `work/.cache/` holds
content-addressed static cache entries up to the configured LRU limits
(`cache.max_entries`, `cache.max_bytes`). `clean [--apk X] --yes` deletes those
intermediates (`apktool`, `jadx`, `mobsf`, `dc-apk`, `jars`, `dc-jars`, plus the
`dynamic/events.json` scratch file and `work/.cache/` when clearing all work or
matching APK hashes) and keeps every result, so `report` keeps working and
`static` re-decodes on demand. "Every result" means every JSON file in the
package directory — `inventory.json`, `static.json`, `component_graph.json`,
`coverage.json`, `sca.json`, `mobsf.json`/`mobsf_raw.json`, `sbom.cdx.json`,
`sbom.spdx.json`, `findings.all.json`, `findings.<plugin>.json`, every
`*.status.json`, `run_manifest.json`, the `apk.path` marker — plus everything
under `dynamic/` except the scratch file (`findings.json`, `zap/`, and the
optional `objection/` / `mitmproxy/` observer outputs) and the opt-in
`finding_history.json`. `dynamic/` is deliberately **not** reclaimable — it holds
`findings.json` and `zap/` results that `report.load_findings()` reads. Boot
attempts leave small per-boot emulator logs at the `work/` root
(`emulator-boot-<avd>-<timestamp>.log`, mode 0600 — operator-only diagnostics,
kept by `clean`). Nothing
outside `work/` (no `reports/`, no `.frida/`, no `.mobsf/`) is touched.

## Optional AI triage (opt-in, non-authoritative)

`audit/lib/ai.py` can draft *hypotheses* about the unverified leads in
Appendix B so an analyst can prioritise manual review. It is an assistant, not
an analyzer:

* **Disabled by default and double-gated:** `ai.enabled: true` in config
  *and* `SECAUDIT_EXPERIMENTAL=1` in the environment, like the other
  experimental capabilities. With the gates off, report output is
  **byte-identical** to a run without AI (the Appendix-B subsection is simply
  absent).
* **Redaction-before-prompt:** every field is passed through
  `common.redact()` before the prompt is assembled, and the assembled prompt
  is redacted again — the same value-shape masking as every other artefact
  (`putString("auth_token", "…")`, JSON assignments, token prefixes). A
  unit test asserts multi-word secret values are masked in the prompt.
* **Local-first:** the provider (Ollama, or a llama.cpp-style CLI via
  `ai.binary`/`ai.model`) runs as an external subprocess with the shared
  minimal environment (`common.child_env()`); no APK data leaves the host.
* **Remote is double-gated:** a remote endpoint requires
  `plugins.ai.allow_remote: true` *and* `SECAUDIT_AI_REMOTE=1`; without both,
  requests stay on the local provider. The remote endpoint must be
  **Ollama-compatible** (the request body follows the Ollama
  `/api/generate` schema) and **HTTPS**, except on loopback
  (`http://127.0.0.1:11434` / `localhost`) for an operator's own server;
  empty-host URLs and HTTP redirects are refused, and TLS is always verified.
  With the remote gate on, a failing remote provider deterministically falls
  back to a configured local one.
* **Evidence-cited only:** the prompt names the lead's finding identifier and
  an evidence reference (a content hash of the redacted evidence the model was
  shown) and instructs the model to end its reply with exactly one
  `Citation: finding=<id> evidence=<ref>` line repeating them. An answer whose
  citation is missing, malformed, or points at any other identifier is an
  unsupported claim: it is discarded into the deterministic "triage
  unavailable" fallback and never rendered. Both providers go through the same
  validation, and the citation is validated on the full answer before the
  prose cap, so truncation can never silently eat a citation.
* **Bounded provider handling:** the local provider child runs through the
  shared bounded executor (prompt on stdin, process group killed on timeout,
  captured output capped per stream — an over-cap output is an honest
  "unavailable", never a truncated guess), and a remote response is read with
  a hard byte cap and shape-checked before any field access, so a malformed,
  oversized or hostile response degrades to the same deterministic fallback
  instead of crashing the report. Ollama generate shapes (`response`) and
  OpenAI completion/chat shapes (`choices[0].text`,
  `choices[0].message.content`) are supported; anything else is not text.
* Boolean config values accept `true`/`false` or the strings
  `1/0/yes/no/on/off`; integer options floor at 1 (a bad value can never
  silently disable the feature).
* **Hypotheses only:** every model answer is rendered as `[AI HYPOTHESIS]`
  inside Appendix B with an explicit non-authoritative note, and the rendered
  line shows the validated finding id and evidence reference. Accepted
  hypotheses additionally carry additive provenance (provider, model name,
  prompt-template version, SHA-256 of the fully redacted prompt); provenance
  never holds a secret value. AI text is never merged into findings, never
  counted in the score, never matched by the baseline, and can never gate a
  build.
* **Deterministic fallback:** no provider configured/unreachable/timed out
  renders one deterministic "triage unavailable" note; repeated runs produce
  identical output.

```json
"ai": {
  "enabled": false,
  "provider": "ollama",
  "binary": "ollama",
  "model": "",
  "endpoint": "http://127.0.0.1:11434",
  "timeout_sec": 120,
  "max_leads": 10,
  "max_prompt_chars": 4000
}
```

Run with
`SECAUDIT_EXPERIMENTAL=1 ./sec-audit report --apk apks/app.apk` after setting
`ai.enabled: true` (and `ai.model`); the hypotheses appear at the end of
Appendix B.

**Recorded measurement (2026-11-30, this environment):** the Ollama binary is
installed but no server is running and no model is pulled, so the local path
deterministically renders the "triage unavailable" note — the fallback path is
what the unit tests exercise (with a stub provider binary). The redaction
precondition (`common.redact()` masking multi-word secret values, covering
`putString`/JSON/token shapes) is merged and its property test is green
(`tests/test_redaction_fuzz.py`), which is this feature's hard precondition.

## Fixture apps

`audit/fixtures/build_testapk.sh [vuln|clean|v1only|obfuscated|all]` builds
synthetic APKs (no gradle, no Studio; aapt2 + d8 + apksigner only) into `apks/`.
Tools and JDK are resolved dynamically from the environment (`ANDROID_HOME`,
`JAVA_HOME`, `PATH`), with a shared debug keystore
(`audit/fixtures/debug.keystore`) ensuring reproducible builds. All four APKs
are tracked, together with the `.idsig` sidecars of three of them —
`sec-fixture-v1only.apk` was signed with the v1 (JAR) scheme only and carries
no `.idsig` — so the suite and the golden-report checks run without rebuilding
anything.

1. **Vulnerable fixture (`sec-fixture-vuln.apk`):**
   * debuggable, allowBackup, cleartext traffic, user-CA trust anchors
   * exported activity/service/receiver/provider + deep link
   * ECB and static-IV crypto, MD5, key material from a string literal
   * plaintext SharedPreferences, external-storage writes, token in logcat
   * WebView JS bridge + file access + `onReceivedSslError.proceed()`
   * device-privacy / overlay / deserialization surfaces
   * DexClassLoader, `Runtime.exec("su")`, trust-all TLS, unvalidated Intent extras
   * `assets/commons-collections-3.2.1.jar` for SCA evaluation

   `./sec-audit all` against it produces critical and high severity findings with a critical score.

2. **Clean baseline fixture (`sec-fixture-clean.apk`):**
   * non-debuggable, backup disabled, strict cleartext blocking
   * network security configuration with certificate pinning (<pin-set>)
   * Android KeyStore with AES/GCM and randomized IV parameter specifications
   * HTTPS-only endpoints, secure SQLite usage, and restricted WebViews
   * unexported services and launcher-only registration

   Verifies scanner precision and confirms absence of high/critical alerts on compliant code.

3. **v1-only signing fixture (`sec-fixture-v1only.apk`):** the vulnerable
   fixture's sources rebuilt with `targetSdkVersion 29`, bundled JNI libraries
   and pre-compiled Kotlin classes, and signed with the **legacy v1 (JAR)
   scheme only** (`--v2-signing-enabled false --v3-signing-enabled false`).
   Exercises `MANIFEST-V1-ONLY-SIGNING` versus `MANIFEST-SIGNING-MODERN` and
   the native `.so` hardening/JNI rules on the same APK.
4. **Obfuscated fixture (`sec-fixture-obfuscated.apk`):** the vulnerable
   fixture's sources with a deliberately **corrupted DEX signature** (byte 12
   flipped), so decompilation of `classes.dex` fails and jadx yields no
   sources. This is the fixture that proves the apktool smali fallback keeps
   code coverage — the same canonical rule ids fire, and the report must still
   speak for the code surface rather than silently skip it.

Analyst volume and rule distribution summaries (plus optional labelled fixture
FP/FN metrics) can be run across scanned targets with:
```bash
./scripts/precision_report.py                # or .venv/bin/python -m audit.lib.precision
./scripts/precision_report.py --harness      # include labelled fixture precision/recall tables
```

### Occurrence-level quality metrics

The fixture harness scores one TP/FP/TN/FN event per labelled rule per fixture
(`metric: "fixture_rule_regression"` in its JSON output) — that is
regression fidelity against author-designed fixtures, not a field-quality
claim, and it cannot see same-rule extra hits, missed same-rule occurrences,
or wrong-entity detections. `lib/quality_metrics.py` adds an occurrence-level
evaluator alongside it (without replacing it): every labelled occurrence maps
to `TP`/`FP`/`TN`/`FN`/`unreviewed` by semantic entity — normalized
class/method/file identities, smali and Java spellings folded together,
declared obfuscation aliases honoured, reachability conflicts rejected — never
by line numbers or decompiler output. Merged static findings are expanded back
into their per-site `locations`, and every observed hit of a labelled rule is
evaluated, including extra hits under an already-true-positive rule.

Occurrence expectations live in `tests/quality/occurrence/`
(schema `occurrence-expectations-v1`): each label document pins one synthetic
case (input kind/path/SHA-256), an app family, a role (`tuning` or `holdout`),
and a list of occurrences with rule, bucket (`defect` / `indicator` /
`positive_control` / `clean_surface`), expectation (`finding` / `absence`),
entity, source/sink, reachability, runtime trigger, severity/confidence
constraints, reviewer metadata, and aliases. The corpus is source-built
synthetic material only; its metrics are honest about their support: rates
below `--occ-min-support` (default 5) render as `not estimated`, never as a
spuriously exact figure. One case is reserved as a **frozen holdout** at
`labels/holdout/` with its label and input hashes pinned in
`holdout_manifest.json`; it is excluded from tuning evaluation (results only
on `--occ-include-holdout`, reported separately and never gated).

The corpus-integrity gate (no FP/FN/unreviewed, no stale input hashes, holdout
frozen and non-empty) is what `--occurrence-strict` enforces; it deliberately
contains no precision/recall threshold. Metric-oracle mutants
(`detector_disabled`, `wrong_entity`, `missed_occurrence`,
`extra_same_rule_hit`, `positive_defect_swap`, `label_plugin_id_drift`,
`stale_input_health` — see `QM.MUTANTS`) are killed by
`tests/test_quality_metrics.py` before the metric is trusted, and the
evaluator is engine-agnostic so later plugin benchmarking can feed its own
findings and labels instead of building a parallel TP/FP/FN implementation.
```bash
./scripts/precision_harness.py --occurrence-only --occurrence-strict   # occurrence corpus only
./scripts/precision_harness.py --occurrence                            # fixture report + occurrence section
./scripts/precision_harness.py --occurrence-only --occ-include-holdout # also evaluate the reserved holdout (advisory)
.venv/bin/python -m lib.quality_metrics --list-mutants                 # from audit/: metric-oracle mutants
```

## Parser mutation campaign

SecAudit's parser surfaces (APK/AAB/IPA archive readers, the AXML/protobuf
manifest reader, the DEX, ELF and Mach-O parsers, LZ4/XALZ and
Hermes/IL2CPP/Xamarin metadata readers, the JSON/plugin-output readers and the
compressed offline OSV database scanner) are covered by a seeded mutation
campaign in `tests/adversarial/`. It is deliberately **not** a
coverage-guided fuzzer and adds no dependency: every input is reproducible
from a seed string, and every input is synthetic (built by
`tests/adversarial/seeds.py`; never derived from a real application).

The harness mutates each seed with byte-level operators (bit flips,
truncation, splices, boundary values) plus zip-structure operators (lying
declared sizes, unsupported compression methods, encrypted/patched flag
bits, traversal member names, symlink attributes), and enforces an invariant
set on every mutation:

- the parser either succeeds or raises only its documented failure type
  (`ValueError`/`OSError`/`zipfile.BadZipFile` for the archive readers) —
  archive-internal exceptions (`NotImplementedError`, `RuntimeError`,
  `zlib.error`, CRC/truncation failures) must be normalised by the bounded
  readers, never escape;
- a tiny mutated input never makes a bounded parser exceed its wall-clock
  budget;
- nothing is created, modified or deleted outside the run's sandbox, and no
  symlink is created;
- secret-shaped canary values never appear in parser output or logs inside
  text the redaction layer's own patterns would mask (the invariant is
  checked on the output text itself; a mutation that destroys the
  recognising context — the sink-call shape, the token's word boundary —
  leaves text the masking contract does not cover, and masking that would
  require over-masking arbitrary benign literals);
- decompressed output stays under the decoder caps, and coverage/health
  verdicts never claim `complete` for malformed evidence.

Scale is split honestly:

- **Every PR** runs a small deterministic subset (six fixed mutation indices
  per target, in-process, a few seconds) via
  `tests/adversarial/test_mutation_harness.py` — no opt-in needed, no
  slowdown.
- **Full campaigns** run via
  `python scripts/mutate_artifacts.py --mutations 500 --isolate process
  --out reports/mutation-campaign.json`: one subprocess per mutation with
  address-space/CPU/file-size limits (a hang or allocation bomb dies in the
  worker and is reported as a violation, never wedges the host). The
  measured full run (18 targets × 500 = 9,000 subprocess-isolated mutations,
  Python 3.13, Linux) took 1,587 s (~26 min, ≈176 ms per mutation) and found
  zero violations; the target set has since grown to 19, so the weekly
  scheduled workflow (`.github/workflows/mutation-campaign.yml`) now runs
  19 targets × 500 = 9,500 mutations. In-process sweeps of the
  same generator ran 54,000 mutations in ~34 s, which is the cheap way to
  widen the seed sweep locally.
- The summary JSON reports exactly what ran (mutations, wall clock per
  family, conforming/violating split). Scale claims come from that file,
  never from intent.

A violation fails the campaign (exit 1). The fix workflow: repair the parser
gap, run with `--minimize-violations` to shrink the input while the violation
persists, and commit the seed file it writes under
`tests/adversarial/crashes/` together with the fix — `test_crash_seeds.py`
then replays every committed seed as a permanent regression test (the seed
records the recorded expectation, so a regression to the historical
behaviour fails the suite).

```bash
python scripts/mutate_artifacts.py --help                     # all knobs
python scripts/mutate_artifacts.py --families ipa,aab --mutations 200
python scripts/mutate_artifacts.py --mutations 500 --isolate none   # fast local sweep
python scripts/mutate_artifacts.py --mutations 500 --minimize-violations
```

## Tests

```bash
.venv/bin/python -m pytest -q                # fast suite (3829 passed, 9 skipped; no device/network)
SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke  # fixture integration smoke tests
.venv/bin/python -m unittest tests.test_core_common   # any single area file loads directly
.venv/bin/python -m unittest discover -s tests -t .
.venv/bin/coverage run -m pytest -q && .venv/bin/coverage report  # suite coverage — enforced by the fail_under ratchet floor in pyproject [tool.coverage.report] (may move up, never down; pinned by TestCoverageRatchet)
ruff check .                                # lint the whole tree (rule set: pyproject [tool.ruff.lint])
.venv/bin/python -m mypy                     # type-check the correctness core (pyproject [tool.mypy])
./scripts/check_rule_corpus.py --strict     # verify code, native, smali & manifest rule corpora + burn-down ratchet
./scripts/check_rule_regex.py               # lint rule-table regexes for catastrophic-backtracking shapes (allowlisted exceptions carry a reason)
./scripts/check_config_defaults.py          # verify audit/config.json and the in-code defaults have not drifted
./scripts/check_dep_pins.py                 # verify the four top-level dependency-pin surfaces are synchronized
./scripts/regen_golden_reports.py --check   # verify golden reports for all 4 fixtures x 4 formats
./scripts/regen_golden_reports.py --canary  # run live static analysis on the primary fixture and diff derived findings against golden
./scripts/regen_golden_reports.py --canary-all  # same, for every fixture (clean/v1only/obfuscated included; one apktool/jadx pass per fixture)
./scripts/precision_harness.py --strict --min-rule-coverage 1.0 --check-baseline  # baseline in tests/precision/BASELINE.md
./scripts/precision_harness.py --include-synthetic --strict --min-precision 1.0 --min-recall 1.0 --max-fp 0 --max-fn 0 --max-mismatches 0 --max-unlabelled 0 --min-rule-coverage 1.0
./scripts/precision_harness.py --ios-only --strict --min-precision 1.0 --min-recall 1.0 --max-fp 0 --max-fn 0 --max-mismatches 0 --max-unlabelled 0 --min-rule-coverage 1.0
./scripts/precision_harness.py --occurrence-only --occurrence-strict  # occurrence-level quality corpus (tests/quality/occurrence)
```

The suite is `unittest.TestCase`, so both runners collect it; pytest reads its
`testpaths` / `python_files` from `pyproject.toml`'s
`[tool.pytest.ini_options]` (there is no standalone `pytest.ini` /
`setup.cfg` / `tox.ini`), and `tests/conftest.py` adds the `--requires-device`
option plus the `device` marker. Its session hooks also scrub ambient
`SECAUDIT_WORK_DIR`/`SECAUDIT_REPORTS_DIR` overrides at session start and
restore them at session end: the variables are a legitimate deployment
feature, but `paths.work_dir()`/`paths.reports_dir()` give them precedence
over the config each test passes, so the suite must not inherit them from the
operator shell (the opt-in gates `SECAUDIT_SMOKE`/`SECAUDIT_DEVICE` select
test populations, not paths, and are never touched; the scrub is
pytest-specific — the `unittest` runner does not load `conftest.py`). The
suite touches no device and no network,
but it is **not** tool-free: the fixture-pipeline tests in
`TestFindingIdentityStability` (`tests/test_evidence_findings.py`) run
apktool/jadx through `static.analyse_apk()`, so a checkout that has not run
`python3 scripts/fetch_tools.py` is not assumed green. Both direct module loading (e.g.
`tests.test_core_common`) and discovery (`discover -s tests -t .`) are
supported.

The core-library tests began as an area split under `tests/` and have since
grown to 88 `test_*.py` files in total (each file carries the class names it
always had, so `-k` selectors and patch targets keep working); the original
area files are:
`test_core_common` (common facade, config, logging, workdir resolution),
`test_tooling_cli` (CLI surface and tool resolution), `test_zap`, `test_mobsf`,
`test_sca_deps`, `test_dynamic_driver`, `test_frida_hooks`,
`test_inventory_manifest`, `test_rules_detections`, `test_rules_repairs`,
`test_rule_corpus_samples`, `test_report_core`, `test_stage_pipeline`,
`test_evidence_findings`, `test_secrets`, `test_fixture_smoke` (the
`SECAUDIT_SMOKE=1` end-to-end tests and the device smoke),
`test_ios_device` (the opt-in live iOS device smoke), and
`test_suite_meta` (the helpers that measure the suite itself).  The counting
machinery behind the documented totals lives in the non-test helper module
`tests/_suite_meta.py` and is imported by the two files that consume it.

**Lint and types** are configured in `pyproject.toml`: `[tool.ruff.lint]`
selects only ruff's conservative core plus the whitespace warnings
(`E4,E7,E9,F,W`) — undefined names, unused imports and variables, shadowed
stdlib redefinitions, ambiguous `l`/`O`/`I` names — with `E501` deferred
because the tree has no line-length discipline, the Ghidra-side Jython scripts
excluded (their host injects the names they use), and two exemptions recorded
where the code is right and the rule is not: the `lib/plugins` facade
re-exports and the `scripts/`+`tests/` `sys.path` bootstrap idiom that puts
imports below top-level code. `[tool.mypy]` checks the correctness core —
the modules whose mistakes are silent (schema/validator, plugin host,
correlator, subprocess seam, redaction leaf, AAB parser, pipeline contract,
report scoring/arbitration/baseline core, exporters, format renderers +
report load/view path, manifest analysis, coverage machinery,
config/paths/tools/log/misc helpers, secret classifier, occurrence-quality
evaluator) — and the `files` list in `pyproject.toml` is the single source of
truth and the promotion path: add a module when it is clean, not before.
Both tools are pinned in the `dev` extra and in
`requirements-dev.txt`; their caches are git-ignored.

**Continuous integration** (`.github/workflows/ci.yml`) runs seven jobs:
five on pushes and pull requests targeting `main` — `test` (Frida script syntax via
`node --check`, the strict rule-corpus check, the config-defaults drift check,
the dependency-pin parity check, golden-report verification,
the live static-to-golden canaries (primary fixture plus all fixtures), the strict precision harness with step
summary output, then the fast suite above — as a `fail-fast: false` matrix
over Python 3.11, 3.12 and 3.13, so `requires-python = ">=3.11"` is proven,
not claimed; a version-specific failure is fixed in code, never excluded
from the matrix), `lint` (running in parallel with
`needs: []`: `ruff check .` over the tree, `mypy` over the correctness core,
and `scripts/check_rule_regex.py` — all blocking, no step in CI is advisory), `coverage` (suite coverage; the
job's `coverage report` exit code enforces the `fail_under` floor from
`pyproject.toml` — a ratchet that may move up, never down), `smoke` (the four
fixture smoke tests), and `differential`
(`needs: test`; two proofs — the comparison tool's integrity: a
golden-vs-golden `scripts/compare_runs.py` comparison exits clean, two runs
produce identical diff documents, and an injected new finding trips the
regression gate with exit `3` — plus render reproducibility: re-rendering
the golden reports from the committed normalized inputs
(`scripts/regen_golden_reports.py --render-only --regen-golden`) must leave
`tests/golden/` byte-identical, the re-render never committed. The live
canary in the `test` job stays the end-to-end drift catcher) — and two
gitleaks
secret-scanning jobs, `gitleaks` (the push/PR commit-range scan, running
beside the five core jobs) and `gitleaks_history` (a weekly scheduled
full-history pass on the `schedule` trigger — the five core jobs guard
themselves out of scheduled runs with `if: github.event_name != 'schedule'`,
so only the full-history scan runs on schedule). The `lint`, `coverage`, `smoke`
and `differential` jobs stay on the single Python 3.13 pin for cost — they
re-measure artefacts the matrix already gates (ruff/mypy target py311;
coverage/smoke/differential produce version-independent results). The `test`,
`coverage` and `smoke` jobs first materialise `tools/` with
`scripts/fetch_tools.py` (SHA-256-verified against `audit/toolchain.json`;
`lint` and `differential` never touch the toolchain; each matrix leg fetches
independently). Everything else CI needs comes from the
repository, from pinned PyPI installs, or from the version-pinned gitleaks
binary the secret-scanning jobs download (below); no workflow sends an APK
or a scan artefact anywhere.

Supply-chain automation lives beside it. `.github/dependabot.yml` opens
monthly update PRs for both streams (the owner is low-activity on GitHub, so
update PRs batch monthly; the weekly pip-audit scan is the fast detector and
emails on a finding): the pinned requirement files
(`requirements.txt`, `requirements-dev.txt`, and the CI-scanner pin
`requirements-pip-audit.txt` — a PR that bumps one of the first two must
carry the matching `pyproject.toml` bump, because the two pin sets mirror
the venv by hand, a rule the parity test in `TestSupplyChainMeta` enforces)
and the commit-SHA-pinned actions (Dependabot bumps the SHA and
keeps its `# vX.Y.Z` comment in step). `.github/workflows/pip-audit.yml`
runs `pip-audit` over both venv pin files and the `constraints.txt`
transitive lock on a weekly schedule and on
demand — deliberately **not** push-gated (ci.yml is untouched by it),
blocking and fail-closed (`-S`: a dependency that fails to resolve or
collect fails the audit instead of being skipped), least-privilege
(`contents: read`), and with the scanner itself pinned
(`requirements-pip-audit.txt`, deliberately outside the venv mirror) plus a
self-audit of the scanner's own pin, so an advisory against the scanner
cannot hide behind the tool that would report it. It is network-dependent
(it sends the pins' public
package names and versions to PyPI/OSV, never an APK, extracted source, or
scan artefact), and its scan never gates a push. Measured silent at
adoption (2026-12-15, pip-audit 2.10.1:
zero known advisories against the pins, transitively resolved).

Secret scanning complements the advisory scans. `.github/workflows/ci.yml`
runs gitleaks (`.gitleaks.toml`, SHA-pinned action, version-pinned scanner
binary) two ways: on every push and pull request the `gitleaks` job scans
exactly the commits in that range, and every Monday the scheduled
`gitleaks_history` job rescans the entire commit history — catching a
secret a range-scanned run never saw. Both are blocking and fail-closed:
a detection in any path outside `.gitleaks.toml`'s allowlist fails the
job, and the allowlisted paths are exactly the deliberate synthetic
content, not an advisory escape hatch. The action's PR-commenting is
disabled so the read-only workflow token gains no write surface. The
allowlist is paths-only and covers exactly the
repository's deliberate secret-shaped content: the detection-rule and
redaction-pattern sources (`rules_code.py`, `ios/rules_ios.py`,
`common/redact.py`, `secrets.py`), the vendored catalogue extracts, the
synthetic fixture sources, the target binaries under `apks/`, and the test
suite with its invented credentials. The default rule set — including
`generic-api-key` — stays fully enabled, so a hit anywhere else fails the
build; a real credential is rotated first (`.github/SECURITY.md`) and only
then purged from history.

The transitive dependency set is locked by a committed `constraints.txt`
(the `pip freeze` of a fresh venv installed from the two venv pin files,
regenerated monthly together with the Dependabot batch — RUNBOOK's
"Monthly dependency review"): every CI install and the README bring-up
resolve through it with `-c constraints.txt`, so tests, lint, coverage and
smoke always run against the recorded closure rather than whatever the
index serves that day. `pip-audit` audits that exact locked set with a
`--no-deps` scan, beside the `-r` scans whose transitive resolution stays
at latest-compatible at audit time — the fast detector for an advisory
against a transitive the lock does not cover yet. The lock is an honest
snapshot, not a live resolution: it goes stale as the top-level pins move
ahead of it, which is why the parity test
(`test_requirements_pins_mirror_pyproject`) fails on any version mismatch
between the requirement files and the lock, and why regeneration is a
documented monthly step rather than an automatic one. The same parity is
checked mechanically across the four top-level pin surfaces —
`pyproject.toml` (dependencies + `test`/`dev` extras), `requirements.txt`,
`requirements-dev.txt` and `requirements-hashes.txt` — by
`scripts/check_dep_pins.py` (stdlib-only, run in CI on every push; exit `0`
clean, `1` pin drift, `2` unusable input). Because a
name==version lock still accepts a same-version republish, the tracked
`requirements-hashes.txt` records the artifact SHA-256 of every pin (the
offline `--require-hashes` install path documented under *Tools* →
*Offline hash-validated dependency install*), and `tests/test_wheelhouse.py`
fails when the hashed pin set drifts from the lock.
`TestSupplyChainMeta` in `tests/test_lint_config.py` pins all of this.

`.github/SECURITY.md` states the
disclosure scope — vulnerabilities in the toolkit itself, never in the apps
under audit — and routes reports to GitHub private vulnerability reporting
(the owner enables it in repository settings), and `.github/CODEOWNERS`
routes every pull request's review to the owner (`* @Alfrahi`).

Notable invariants it guards: every rule has remediation/verify metadata and an
impact-or-note; `MANIFEST-PINNING` exists; cross-engine aliases merge without
double-penalising the score; the privacy hooks never emit a secret value; hooks
are listed in config *and* in the `DEFAULT_HOOKS` fallback in
`dynamic/hooks.py`; `audit/config.json`
and the in-code defaults stay one surface (`scripts/check_config_defaults.py`,
run in CI, fails the build on either side drifting, on an undocumented value
difference, or on an exemption that stopped differing); the tree stays
`ruff`-clean and the correctness core stays `mypy`-clean
(`tests/test_lint_config.py`, which also proves each exemption is
load-bearing); the documented test
counts in this file and in `AGENTS.md` match the real suite (measured at test
time, never hand-maintained).

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `preflight` fails on apktool / jadx / dependency-check / zap | `tools/` not installed — run `python3 scripts/fetch_tools.py` (offline: `--archive <tar.gz>`); a digest mismatch means the archive is not the one pinned in `audit/toolchain.json` — never install it |
| `preflight` fails on `MobSF API` / `ZAP API` | Docker container or daemon not running — `./sec-audit mobsf start` / `./sec-audit zap start`; HTTP 401 means the container predates `MOBSF_API_KEY` — `docker rm -f mobsf-audit && ./sec-audit mobsf start` |
| Static stage crashes with `KeyError: 'MANIFEST-…'` | A rule id passed to `static._mk()` is missing from `MANIFEST_RULES` |
| Code findings cite the wrong app directory | `static.analyse_apk()` may rename `work/<apk-stem>/` to `work/<package>/`; resolve via `common.workdir_for()` |
| Hooks silently never fire | Frida 17 needs the embedded `java.js` bridge; check `dynamic.load_scripts()` order and `hook_unavailable`/`DYN-COVERAGE-GAP` in the report |
| App disappears from `frida-ps` | Stale frida-server — re-push it (`ensure_running()` normally does) |
| App not visible in frida at all | Android 15 lists processes by app **label**; attach by `adb shell pidof <pkg>` |
| `sca` finds nothing | NVD cache empty/stale — re-prime it (the `--updateonly` command with a 0600 `--propertyfile` shown in [SCA](#sca-dependency-check)); `sec-audit sca` itself has no `--updateonly` flag, it forwards the key from `NVD_API_KEY` via a throwaway 0600 properties file |
| jadx "failed" (non-zero exit) | jadx exits non-zero even on success; success = `sources/**/*.java` exist |
| Emulator SIGSEGVs at boot | Headless with the toolkit's `-gpu guest` renderer — pass `-gpu host` (windowed boots work either way; a GPU-less host needs a software renderer such as `-gpu swiftshader`) |
| Results land in `/tmp/secaudit-…/` | `work/`/`reports/` unwritable — fallback directory created with mode 0700 |
| Report warns about unattributed ZAP alerts | Multiple/no dynamic targets when exporting alerts — pass `--apk <apk>` or `--out <dir>` |
| NVD/dependency-check slow or blocked | Set `NVD_API_KEY` in `.env` (free key) |
| `plugins` prints `unavailable` for an analyzer | The external binary/jar is not installed (or `python_bin` is wrong) — the honest default-off status; install the tool or leave the plugin disabled |
| `plugins` prints `not_run` for flowdroid/capa/ghidra | An experimental gate is unmet, and the recorded reason names it: flowdroid needs `analyzers.flowdroid.enabled` **and** `SECAUDIT_EXPERIMENTAL=1`; capa/ghidra additionally need `analyzers.<name>.analyst_mode: true` |
| `--compare` exits with a package mismatch error | The previous JSON report is for a different app — compare only two reports of the same package |
| `report --compare ... --fail-on-regression` exits 3 | A finding is new or worsened versus the previous run (a newly-suppressed finding is an improvement and never trips it); the diff is in `reports/<slug>-compare.json`. Exit `3` takes precedence over the report stage's exit `1`/`4` outcomes when a regression fires |
| Appendix B shows no AI hypotheses | AI triage is gated off, or no provider is reachable/stub model is missing — the deterministic "triage unavailable" note is the expected output. A provider that answers without the required `Citation: finding=… evidence=…` line (or with a mismatched one) also yields that note by design: uncited answers are discarded, never rendered |
| An analyzer stage disappears from §1.1 stage coverage | Its result JSON was never written (stage skipped, errored, or `clean`-ed before it ran) — rerun the stage; `report` never assumes a stage ran |

## Adding a rule

The full workflow — every surface a new rule id touches, the confidence
policy, worked examples, and the validation gates — is in
[`docs/RULE-AUTHORING.md`](../docs/RULE-AUTHORING.md). The short version:

Code rules live in domain modules under `audit/lib/rules/` (`crypto.py`,
`network.py`, `storage.py`, `webview_ipc.py`, `privacy_platform.py`,
`secrets_rules.py`, plus `native.py`/`smali.py` for the binary surfaces);
`audit/lib/rules/__init__.py` assembles them into `RULES` in the canonical
`_RULE_ORDER`, and `rules_code.py` is a re-export facade over that package.
The compiled tables (`COMPILED`, each with `regex_c` precompiled) are built
**once at import time** and are not reactive: appending a dict to the
facade's `RULES` after import mutates the list but never reaches `COMPILED`,
so the rule silently never fires. Add the dict to the domain module and the
id to `_RULE_ORDER` (an import-time integrity check fails otherwise), in a
fresh process.

1. Code rules: append a dict to the category's domain list in
   `audit/lib/rules/` (`id, title, severity, masvs, cwe, glob, confidence,
   regex, note`; optional `min_target_sdk=N` gates a rule against the decoded
   manifest's `targetSdkVersion` — unknown SDK ⇒ applies). Binary-only
   surfaces use `NATIVE_RULES` (`native.py`) or `SMALI_RULES` (`smali.py`,
   canonical ids so they dedupe with jadx findings; same severity as the
   Java twin). Both `.java` and `.kt` are scanned (a `*.java` glob also
   matches `.kt`).
2. Add the id to `_RULE_ORDER` in `audit/lib/rules/__init__.py`, to
   `RULE_META` in `audit/lib/rules/metadata.py` with `remediation` +
   `verify` (a test fails otherwise), and make sure the rule carries
   `impact` or `note`. Add the taxonomy entry in
   `audit/lib/catalog/rule_taxonomy.json` (matching `masvs`/`cwe`, bumped
   `rule_count`) and the README rule-table row, and account for the id
   exactly once — a remediation example in
   `audit/lib/catalog/remediation_examples.json`, an exclusion in
   `audit/lib/catalog/remediation_exclusions.json`, or a `POSITIVE` entry.
3. Add positive **and** negative corpus samples (`TestRuleCorpus.CORPUS` in
   `tests/test_rule_corpus_samples.py`): the corpus check is strict at 100%.
4. If the match snippet can contain a secret value, add the id to
   `REDACT_RULES` in `audit/lib/rules/secrets_rules.py` (plus a sample in
   `test_every_redact_rule_masks_secret_values`) and any new shape to
   `common._redact_patterns`, never a report template change; if the rule
   reports a *strength*, add it to `POSITIVE` in
   `audit/lib/rules/metadata.py` with severity `info`. A `confirmed` default
   additionally needs an allowlist entry in
   `tests/test_confidence_integrity.py`.
5. Manifest/resource rules: edit both `MANIFEST_RULES` in `rules_manifest.py`
   (data, remediation inline) and `static_manifest.manifest_findings()`
   (payload + decision via `_mk()` — every id passed to `_mk()` must exist in
   `MANIFEST_RULES`). `<paths>` FileProvider payloads live in
   `static_manifest._paths_findings()` and are emitted from `analyse_apk`.
6. `static.analyse_apk()` emits `MANIFEST-FRAMEWORK` from
   `static.detect_framework(ap)` — a coverage statement, not a control; keep it
   out of positive controls.
7. Rules that should stay quiet on library code need a `SKIP_PACKAGES` hit
   (`audit/lib/rules/metadata.py`) or `scan.skip_thirdparty_paths` in config.
8. Keep the regex free of catastrophic-backtracking shapes: the rule tables
   run against arbitrarily large decompiled sources, so an unbounded
   quantifier must never nest inside another unbounded quantifier, an
   alternation under unbounded repetition must not share a leading character
   between branches (a bounded group wrapper does not shield it), and an
   unbounded loop body must not hold a variable-width element that can
   absorb its neighbours' characters (`(?:a{0,3})*b` over a long `a`-run is
   exponential; the fixed-width `(?:ab)*` is fine). Case-insensitive
   patterns are reviewed conservatively. `./scripts/check_rule_regex.py`
   enforces this mechanically (CI lint job); a pattern the conservative
   heuristic false-positives on is allowlisted in that script with the
   reason it is safe — prefer bounding windows over allowlisting.

Run the test suite afterwards, and `./sec-audit all` against the fixture as an
end-to-end check. If fixture behaviour or rendered output changes, update
the precision labels under `tests/precision/` and regenerate the golden
reports (`scripts/regen_golden_reports.py`).

## Licensing

SecAudit's own code — everything not listed in `NOTICE` as third-party — is
licensed under the **Apache License 2.0** (see `LICENSE`; also declared as
`license = "Apache-2.0"` in `pyproject.toml`). `NOTICE` itemises every toolchain
binary installed under `tools/` — apktool 3.0.3, jadx 1.5.6, OWASP
dependency-check 13.0.0 and OWASP ZAP 2.17.0, all unmodified Apache-2.0
releases distributed via the release archive pinned in `audit/toolchain.json`
with their license texts retained inside that archive (apktool's are embedded
in `apktool.jar`, referenced from `NOTICE`) — plus the attributed OWASP
MASVS/MASTG/MASWE data extracts and
vendored JSON schemas (CycloneDX Apache-2.0, SARIF per OASIS, SPDX per its
upstream terms).

The boundary that keeps this repository free of copyleft obligations is
deliberate and test-pinned: GPL/AGPL/LGPL-licensed analyzers (APKiD,
Objection, Semgrep, FlowDroid, Rizin, radare2) are **never vendored** — they
are resolved at runtime and executed strictly as external subprocesses — and
the AGPL-3.0 MobSF container image is pulled by `./sec-audit mobsf start`,
never redistributed here. Python dependencies are pinned in `requirements.txt`
and installed by pip, each under its own license. `audit/fixtures/debug.keystore`
is a synthetic test keypair for the bundled fixtures, not a real credential.

## Releases

Releases are cut from `main` as CalVer-style tags named `vYYYY.M.P`
(`v2026.12.0` was the first, cut 2026-12-15). A release is cut only when the
core gate set is green on the tagged commit — the fast suite, `ruff check .`,
`mypy` over the correctness core, `scripts/check_rule_regex.py`,
`scripts/check_config_defaults.py`,
`scripts/check_rule_corpus.py`, and `scripts/regen_golden_reports.py --check`
— and the results are recorded in the release notes in `CHANGELOG.md` and in
the tag message. Tags are GPG-signed when a signing key is configured
(annotated otherwise) and are never pushed automatically; pushing a tag is an
explicit owner action. Every landed change is summarised in `CHANGELOG.md`,
grouped by month and conventional prefix; the v2026.12.0 entry also records
that the 156 commits between 2026-11-11 and 2026-12-14 predate the first tag.
Release `v2026.12.0` also carries the toolchain archive asset
(`secaudit-toolchain-<version>.tar.gz`) that `scripts/fetch_tools.py` installs
and `audit/toolchain.json` pins; refreshing the toolchain means building the
archive from a verified tree, attaching the new asset to a release, and
bumping the manifest digest in the same change.

The toolkit version has one source of truth: `TOOLKIT_VERSION` in
`audit/lib/common/misc.py`. Everything that reports a version — `--version`,
report headers and envelopes, SBOM tool stamps, the static analyzer version
string — reads it through `package_version()`. The `version` in
`pyproject.toml` is static package metadata kept equal to the constant (the
toolkit has no build backend configured, so the binding is enforced by
test, not by the packager): a parity test in `tests/test_suite_meta.py`
asserts the pyproject version, the `audit.lib` `__version__` literal, and
the changelog heading all equal the constant. Cutting a release is
therefore one procedure: bump `TOOLKIT_VERSION` and the pyproject
`version` together, add the `CHANGELOG.md` entry for `v<version>`, run the
parity test, and tag `v<version>`. The report envelope and
`run_manifest.json` provenance record the package version together with the
VCS revision and dirty flag, so the exact source a run executed is always
identifiable.

Support follows the tags: versions are calendar-tagged (`vYYYY.M.P`) and a
tagged version is the support unit — fixes land on `main` and ship with the
next tag, and older tags receive no backported fixes. There is no support
contract and no response-time promise: the project is single-maintainer and
best-effort. Where to ask questions, what to expect, and how the project is
owned are documented in [SUPPORT.md](../SUPPORT.md) and
[MAINTAINERS.md](../MAINTAINERS.md).
