# RUNBOOK — Operator environment & hardware verification

This repository carries everything it can: the analyzer toolchain is fetched
into `tools/` by `python3 scripts/fetch_tools.py` (pinned and SHA-256-verified
in `audit/toolchain.json`; CI fetches it automatically), the MASVS/MASTG
catalogue and JSON schemas are in `audit/lib/catalog/`
and `audit/schemas/`, and CI needs nothing from a host. What a repository
**cannot** carry is the operator machine itself — a JDK, an Android SDK with
emulator images, Docker, and the secrets that unlock the freshest CVE data.
This file records exactly those host-dependent inputs and one known-good
baseline of them, so a new operator can reach a green pipeline unaided.

Product/tooling behaviour is documented in [`audit/README.md`](audit/README.md);
agent-facing gotchas in [`AGENTS.md`](AGENTS.md). This runbook deliberately
**does not duplicate them** — it links.

Recorded on **2026-12-15** against the checkout this file lives in. Re-record
the baseline below when you stand the environment up on a new host.

## 1. What the host must provide (and only this)

| Input | Why | Notes |
|---|---|---|
| **JDK 21** via `JAVA_HOME` | apktool, dependency-check (java -jar), fixture builds (javac/keytool) | `JAVA_HOME`, **not** PATH `java`, is what the toolkit resolves — see §7 |
| **Android SDK** + emulator | `adb`, emulator/AVDs, `aapt`/`apksigner`, fixture builds (`ANDROID_HOME`/`ANDROID_SDK_ROOT`/standard paths) | platform-tools, build-tools, at least one system image |
| **A windowed display for the emulator** | the emulator must boot **windowed** | headless `-no-window` SIGSEGVs this QEMU build (see §4) |
| **Docker** | the MobSF container (`./sec-audit start mobsf` creates it from config; no hand-written `docker run`) | loopback-only publication |
| `.env` secrets | `MOBSF_API_KEY` / `ZAP_API_KEY` (auto-generated when unset), `NVD_API_KEY` (free, refreshes the SCA CVE cache) | git-ignored; see `.env.example` and README §Secrets |
| Network, once | toolchain archive (`scripts/fetch_tools.py`, SHA-256-verified), frida-server download (SHA-256-verified, cached in `.frida/`), NVD feed for `sca` | everything else is offline-first |

Everything else — the toolchain (`tools/`, installed by
`python3 scripts/fetch_tools.py` from the digest-pinned release archive in
`audit/toolchain.json`), the MobSF container image pull, optional-analyzer
containers — is defined in `audit/config.json` and `audit/toolchain.json`.

## 2. Known-good baseline (2026-12-15)

`./sec-audit preflight` — **18/18 checks passed** on this host:

```
=== SecAudit preflight (2026-12-15T15:20:16+0300) ===

  [PASS] java                     /usr/lib64/jvm/java-21-openjdk-21/bin/java
  [PASS] apktool                  $PWD/tools/apktool/apktool.jar (v3.0.3)
  [PASS] jadx                     $PWD/tools/jadx/bin/jadx (v1.5.6)
  [PASS] dependency-check         $PWD/tools/dependency-check/bin/dependency-check.sh (v13.0.0)
  [PASS] zap                      $PWD/tools/zap/zap.sh (v2.17.0)
  [PASS] aapt                     $ANDROID_HOME/build-tools/36.0.0/aapt
  [PASS] apksigner                $ANDROID_HOME/build-tools/36.0.0/apksigner
  [PASS] adb                      /usr/bin/adb
  [PASS] docker                   /usr/bin/docker
  [PASS] apks/ directory          apks
  [PASS] APKs present             11 apk(s)
  [PASS] emulator AVDs            Default, PlayStore, Root
  [PASS] adb devices              emulator-5554
  [PASS] frida (venv)             .venv/bin/frida
  [PASS] frida python module      importable
  [PASS] MobSF API                http://127.0.0.1:8000 -> HTTP 200
  [PASS] ZAP API                  {"version":"2.17.0"}
  [PASS] ZAP proxy                127.0.0.1:8090 (shared API+proxy listener)

Optional plugin CLIs (9/13 ready): apkid, semgrep, rizin (container),
osv_scanner (container), syft (container), mitmproxy, exodus, androguard,
objection ready; r2frida, flowdroid, capa, ghidra not installed (all disabled
by default — an honest `unavailable`, not a failure).
```

### Host versions behind that result

| Component | Known-good value on this host |
|---|---|
| OS / kernel | Linux 6.12.0-160000.42-default, x86_64 (openSUSE) |
| Python | 3.13.16 (system and `.venv`; CI runs 3.13 — anything ≥ 3.11 works) |
| JDK | `JAVA_HOME=/usr/lib64/jvm/java-21-openjdk-21` → OpenJDK **21.0.13.1** (see the PATH caveat in §7) |
| Android SDK | `ANDROID_HOME` (= `ANDROID_SDK_ROOT`); `sdkmanager` **19.0**; platforms **android-34/35/36**; build-tools **28.0.3 / 34.0.0 / 35.0.0 / 36.0.0** (`aapt`/`apksigner` resolve from 36.0.0); platform-tools **37.0.0** |
| adb | SDK platform-tools adb 1.0.41/37.0.0; preflight resolved `/usr/bin/adb` (distro package, 1.0.41/35.0.2) — either works (§7) |
| System images | `system-images/android-35/google_apis/x86_64` and `.../google_apis_playstore/x86_64` (Android 15, API 35) |
| Emulator | **36.4.9.0** (build_id 14788078) |
| Docker | **29.7.2-ce** |
| MobSF image | `opensecurity/mobile-security-framework-mobsf:latest` — deliberately **not version-pinned**; container `mobsf-audit`, published `127.0.0.1:8000` |
| Frida | **17.26.2** (`.venv` + cached `.frida/frida-server-17.26.2-android-x86_64`) |
| Vendored tools | apktool 3.0.3, jadx 1.5.6, dependency-check 13.0.0, ZAP 2.17.0 (`audit/tool_versions.json` is what preflight compares) |

## 3. AVDs the toolkit expects

`audit/config.json: device` sets `"preference": "emulator"`,
`"emulator_default": "Root"`, `"install_flags": "-r -t"`. Create both AVDs on a
new host (pixel-class device, **x86_64**, Google APIs, Android 15 / API 35 —
the versions above are the recorded image):

| AVD | Image | Purpose |
|---|---|---|
| **`Root`** | google_apis/x86_64, **userdebug** | default target — `adb root` works, so frida-server can be pushed and storage inspected (`device.emulator_default`) |
| **`Default`** | google_apis/x86_64 | for apps that detect root |
| `PlayStore` (optional) | google_apis_playstore/x86_64 | present on this host; not required by the toolkit |

Physical devices are only a fallback for apps that refuse emulators (Play
Integrity hardware attestation etc.) — `device.py` prefers the emulator by
policy.

## 4. Emulator gotcha (will bite)

**Boot emulators windowed.** Headless boots (`-no-window`) SIGSEGV this QEMU
build, with or without SELinux `user_execheap`; boots with a window are
reliable, and the toolkit always boots windowed. If you need headless,
containerise the emulator or run under Xvfb — see README
[Emulator notes](audit/README.md#emulator-notes).

Give the emulator a couple of minutes after first boot before measuring
anything: a freshly booted image is busy with first-run system work.

## 5. Fresh-checkout bring-up

```bash
python3 -m venv .venv                                  # Python >= 3.11
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt
python3 scripts/fetch_tools.py                         # install tools/ (pinned, digest-verified)
cp .env.example .env                                   # $EDITOR .env — see below
./sec-audit preflight                                  # must match §2 shape: 18/18 PASS
```

Always drive everything through the `./sec-audit` wrapper (it is
`exec .venv/bin/python audit/audit.py "$@"`); the stage modules only import
`frida`/`frida_tools`/`requests` from `.venv`.

`.env` keys (git-ignored; existing environment variables win over the file):

* `MOBSF_API_KEY`, `ZAP_API_KEY` — optional; when unset the services generate
  and persist keys themselves (`.mobsf/api-key`, `.zap/api-key`, both `0600`).
* `NVD_API_KEY` — free key; refreshes the CVE cache for `sca`
  (`tools/dependency-check/bin/dependency-check.sh --updateonly --nvdApiKey "$NVD_API_KEY"`).
  The local (git-ignored) `tools/dependency-check/data/odc.mv.db` is primed on
  this host; a fresh clone re-populates it on the first `sca` run (or force a
  refresh with `--updateonly` as above). Re-run after a long gap.
* `SECAUDIT_FRIDA_SHA256` — optional pin for the frida-server download.

Optional analyzer CLIs (`apkid`, `semgrep`, …) resolve from
`.venv-analyzers/` (bootstrap: `./scripts/setup_analyzers.sh`) or the
`secaudit-analyzers:latest` container (`Dockerfile.analyzers`); anything absent
reports an honest `unavailable` and stays disabled by default. See README
[Tools](audit/README.md#tools).

## 6. Services, the fixture run, teardown

### Bring-up

```bash
./sec-audit start mobsf     # == ./sec-audit mobsf start; creates/starts the container from config
./sec-audit start zap       # == ./sec-audit zap start; passive-only daemon on 127.0.0.1:8090
./sec-audit mobsf status    # container state, API status, key origin
```

Both bind **loopback only**. If `mobsf status` reports HTTP 401, the container
was created by hand without `-e MOBSF_API_KEY`: recreate it with
`docker rm -f mobsf-audit && ./sec-audit mobsf start` (README §Local services).

### Full fixture run

```bash
./sec-audit all --apk apks/sec-fixture-vuln.apk
```

**Scope warning:** every stage without `--apk` targets *all* of
`apks/*.apk|*.aab|*.ipa`. On a working checkout that is every target in the
folder — pass `--apk` while validating an environment. `all` never runs
`dynamic` by itself (it needs a device); opt in with `all --with-dynamic`.

Expected on this baseline (recorded 2026-12-15, exit **0**):

* static reuses the content-addressed cache when warm (`static cache hit …`);
  a cold checkout spends minutes in apktool/jadx per app — that is normal;
* the vulnerable fixture yields critical/high findings (critical score) —
  the *clean* fixture (`--apk apks/sec-fixture-clean.apk`) must yield none;
* `sca` is recorded **`partial`** with reason *"dependency-check found no
  package identifiers (0/2 dependencies carry package identifiers)"* — that is
  the documented honest state for a DEX-only app (the bundled
  `commons-collections-3.2.1.jar` CVE still matches via the JAR strategy);
  partial is not an error;
* reports land in `reports/` (`SUMMARY.md` + per-app) — git-ignored, never
  commit them.

### Teardown

```bash
./sec-audit mobsf stop      # stops the container, keeps it for reuse
./sec-audit clean --yes     # reclaims work/ intermediates; keeps every JSON result
```

* ZAP has **no** `stop` sub-command: `zap start` launches a self-daemonizing
  process (`-daemon`). Stop it manually (`pkill -f tools/zap/zap.sh`) or leave
  it — it is loopback-bound and passive-only.
* The dynamic stage manages frida-server on the emulator itself (push, start,
  cleanup); nothing to tear down there. Close the emulator with its window or
  `adb emu kill`.
* `clean` never touches `reports/`, `.frida/` or `.mobsf/`, and `dynamic/`
  results survive it — see README §Disk usage.

## 7. Verification on this machine (2026-12-15)

| Check | Command | Result |
|---|---|---|
| Fast suite | `.venv/bin/python -m pytest -q` | **1798 passed, 6 skipped, 802 subtests passed** (174.6 s) — matches the documented counts |
| Fixture smoke (CI cannot run the tool-backed ones live) | `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke` | **5 passed, 1 skipped** (the device test, deselected without the flag), 0.99 s on a warm `work/.cache/`; minutes when cold |
| Device smoke (live dynamic stage) | `.venv/bin/python -m pytest -q -k TestDeviceSmoke --requires-device` | **FAILED — reproducible (×2)**; diagnosed below, no repo regression |
| Acceptance: green pipeline | `./sec-audit all --apk apks/sec-fixture-vuln.apk` | **exit 0**; stages `ok` (apkid, inventory, mobsf, report, sbom, static), `sca` `partial` (§6), `dynamic` intentionally not run by `all` |

### Device-smoke failure — diagnosis (recorded, not fixed here)

`TestDeviceSmoke` spawns `apks/sec-fixture-vuln.apk` under Frida for 12 s and
asserts ≥ 7 dynamic findings, ≥ 15 events, and two arbitration observations.
Observed on this host (twice): **5 findings / 15 events**, with
`frida call 'child-attach-…' did not return within 20s` and a `detach` timeout.
Diagnostic chain, from the saved `work/com.secaudit.fixture/dynamic/*`
artefacts:

1. Events stop ~0.2–0.3 s after spawn, exactly at WebView creation
   (`GraphicsEnvironment` / `WebViewFactory` log events, then silence) — the
   app's UI thread blocks inside `new WebView(this)` waiting for the WebView
   sandboxed process, which never finishes initializing.
2. **Instrumentation is the variable:** the same APK installed and launched
   with no Frida at all runs to completion on this emulator (`Log.d Session`,
   `Log.e Http` fire, activity resumed) — app and emulator are healthy.
3. **Not just child gating:** with `dynamic.enable_child_gating: false`
   (a temporary `--config config.local.json` overlay, deleted afterwards) the
   attach/detach timeouts disappear and the run completes (7 findings / 27
   events), but the WebView block persists — storage/log/WebView hooks still
   never fire, so the test's finding-composition assertions still fail.

Conclusion: **frida-server 17.26.2 instrumentation interferes with WebView
sandboxed-process startup on this emulator/image combination** (emulator
36.4.9.0, android-35 `google_apis/x86_64`). Apps that create a WebView during
launch will not reach their `onCreate` flow when instrumented on this host.
Consequences and options:

* Static pipeline, services, and `./sec-audit all` are **unaffected** — the
  acceptance criterion (§7, last row) holds.
* For dynamic runs on this host, expect reduced runtime coverage on
  WebView-creating apps. Re-baseline by changing one variable at a time: a
  different/newer system image, a newer frida-server, or a physical device —
  and update §2/§7 with the new known-good pair. The exact versions above are
  recorded precisely so the next operator can do that comparison.
* The dynamic stage itself behaved correctly throughout: failures were
  persisted (`dynamic/findings.json`), uninstrumented children were recorded
  as `DYN-COVERAGE-GAP` rather than dropped, and the app was cleaned up.

## 8. Host-specific troubleshooting (beyond README §Troubleshooting)

| Symptom | Cause / fix |
|---|---|
| `java -version` shows a different JDK than preflight reports | PATH `java` (`/usr/bin/java`, OpenJDK 25 here) is not what the toolkit uses — preflight resolves `JAVA_HOME`/`bin/java` (21.0.13.1 here). Export `JAVA_HOME` to a JDK 21 install |
| Preflight/adb disagree with SDK versions | `/usr/bin/adb` (distro package) may be older than `$ANDROID_HOME/platform-tools/adb`. Harmless — both speak the emulator; pin `PATH` if you care |
| Device smoke fails with ~5 findings / child-attach timeouts | The WebView-block diagnosis in §7 — a host/image/frida combination issue, not a pipeline bug |
| `sca` recorded `partial` | Expected on DEX-only apps (§6); an `error` would mean no usable report at all — see README §SCA |
