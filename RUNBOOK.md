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
| **JDK 21** via `JAVA_HOME` | apktool, dependency-check (java -jar), fixture builds (javac/keytool) | `JAVA_HOME`, **not** PATH `java`, is what the toolkit resolves — see §8 |
| **Android SDK** + emulator | `adb`, emulator/AVDs, `aapt`/`apksigner`, fixture builds (`ANDROID_HOME`/`ANDROID_SDK_ROOT`/standard paths) | platform-tools, build-tools, at least one system image |
| **A display or `-gpu host` for the emulator** | the emulator crashes headless with this toolkit's `-gpu guest` renderer (the emulator's own default mode is `auto`) | headless boots need `-gpu host`; windowed works either way (see §4) |
| **Docker** | the MobSF container (`./sec-audit start mobsf` creates it from config; no hand-written `docker run`) | loopback-only publication |
| **`unshare`** (optional) | kernel-level network namespaces for denied-network plugin children (`plugins.network_isolation: auto`) | absent, or both namespace forms refused (plain `--net` and the rootless `--user --map-root-user --net`), degrades to a once-per-run warning and convention-only enforcement — see audit/README.md → plugins |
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
| Python | 3.13.16 (system and `.venv`; CI's test job runs a 3.11/3.12/3.13 matrix, the other jobs stay on 3.13 — anything ≥ 3.11 works) |
| JDK | `JAVA_HOME=/usr/lib64/jvm/java-21-openjdk-21` → OpenJDK **21.0.13.1** (see the PATH caveat in §8) |
| Android SDK | `ANDROID_HOME` (= `ANDROID_SDK_ROOT`); `sdkmanager` **19.0**; platforms **android-34/35/36**; build-tools **28.0.3 / 34.0.0 / 35.0.0 / 36.0.0** (`aapt`/`apksigner` resolve from 36.0.0); platform-tools **37.0.0** |
| adb | SDK platform-tools adb 1.0.41/37.0.0; preflight resolved `/usr/bin/adb` (distro package, 1.0.41/35.0.2) — either works (§8) |
| System images | `system-images/android-35/google_apis/x86_64` and `.../google_apis_playstore/x86_64` (Android 15, API 35) |
| Emulator | **36.4.9.0** (build_id 14788078) |
| Docker | **29.7.2-ce** |
| MobSF image | digest-pinned in `audit/config.json: mobsf.image_digest` (`sha256:03343c04…`, measured 2026-12-18); a new engine is a deliberate digest bump — see audit/README.md → Tools; container `mobsf-audit`, published `127.0.0.1:8000` |
| Frida | **17.26.2** (`.venv` + cached `.frida/frida-server-17.26.2-android-x86_64`) |
| Vendored tools | apktool 3.0.3, jadx 1.5.6, dependency-check 13.0.0, ZAP 2.17.0 (`audit/tool_versions.json` is what preflight compares) |

GitHub repository security controls (enabled 2026-12-17): secret scanning, push protection, Dependabot security alerts + automated fixes, and private vulnerability reporting are **on**; non-provider secret patterns and validity checks are not offered by this plan (the API accepts the request but leaves them disabled — re-try if the plan gains them).

### Monthly dependency review (pip + actions)

Dependabot batches both update streams monthly (`python-pins` grouped PR over
the pinned requirement files, plus the SHA-pinned `github-actions` bumps), and
the weekly `pip-audit` workflow is the fast detector that fails ahead of the
fix delivery. Process one batch like this:

1. Review the pending `pip` + `github-actions` PRs. A `python-pins` PR must
   carry the matching `pyproject.toml` bump in the same change (the pin sets
   mirror the venv by hand; `TestSupplyChainMeta` keeps that true, and
   `python scripts/check_dep_pins.py` verifies the whole mirror mechanically
   — CI runs it on every push). The
   grouped PR may also carry `constraints.txt` — or `requirements-hashes.txt`
   — bumps if Dependabot picks one of the lock surfaces up as a manifest;
   never merge those blind: fold them into the regeneration checks in the
   next steps, so the recorded closure stays a verbatim fresh-venv freeze
   and the hashed surface stays a `build_wheelhouse.py` product rather than
   a hand- or bot-patched list.
2. **Regenerate `constraints.txt` in the same merge** — the transitive lock
   goes stale whenever a top-level pin moves ahead of it. Procedure (fresh
   venv, never the working `.venv` — the host checkout may carry extra
   packages that must not enter the lock):

   ```bash
   python3 -m venv /tmp/sa-lock && /tmp/sa-lock/bin/pip install \
       -r requirements.txt -r requirements-dev.txt
   /tmp/sa-lock/bin/pip freeze > /tmp/sa-lock-freeze.txt
   # rebuild constraints.txt as: its existing header comment, then the freeze
   ```

   Keep the header's generation date and interpreter line current. If any
   top-level pin moved, the header is the only thing you rewrite by hand —
   the pin list must stay a verbatim `pip freeze` of the fresh closure
   (`test_requirements_pins_mirror_pyproject` fails on any mismatch).
3. **Regenerate the hashed surface in the same merge** —
   `requirements-hashes.txt` (artifact SHA-256 per pin) and the wheelhouse
   it refers to must move with the lock, or the offline high-assurance
   install path and the lock drift apart
   (`tests/test_wheelhouse.py` fails on any pin drift):

   ```bash
   python scripts/build_wheelhouse.py build --dest wheelhouse
   # writes wheelhouse/manifest.json + rewrites requirements-hashes.txt;
   # every downloaded artifact is cross-checked against the digest the
   # index reports for it before anything is recorded
   python scripts/build_wheelhouse.py verify --wheelhouse wheelhouse/
   ```

   Then prove the offline install path once:

   ```bash
   python3 -m venv /tmp/sa-hashcheck && /tmp/sa-hashcheck/bin/pip install \
       --no-index --find-links wheelhouse/ --require-hashes \
       -r requirements-hashes.txt
   ```

   The wheelhouse is platform/interpreter-specific (the hashes cover the
   artifact set the generating environment resolved); rebuild it on the
   interpreter/platform class you will install on.
4. Sanity-check the lock before pushing:
   a. a fresh venv installed with `-c constraints.txt` must freeze back to
      exactly the lock's pin list;
   b. the lock must also resolve on the **lowest** supported interpreter
      (`requires-python = ">=3.11"` is the floor). The freeze is produced
      on the newest interpreter, which never evaluates requirement markers
      scoped to older Pythons — so a lock that resolves on 3.13 can still
      be unresolvable on 3.11 or 3.12, breaking the CI test job's older
      matrix legs at install time a month after the merge that produced it:

      ```bash
      python3.11 -m venv /tmp/sa-lock-311 && \
          /tmp/sa-lock-311/bin/pip install --dry-run \
          -r requirements.txt -r requirements-dev.txt -c constraints.txt
      ```

      `--dry-run` resolves fully and checks installability without
      installing, so it exercises exactly the resolution CI's constrained
      installs will perform on that leg.
   c. the top-level pin surfaces agree exactly — `pyproject.toml`
      (dependencies + `test`/`dev` extras), `requirements.txt`,
      `requirements-dev.txt` and `requirements-hashes.txt`:

      ```bash
      python scripts/check_dep_pins.py
      ```

      The check is stdlib-only and runs before any venv exists; CI executes
      the same command on every push. `requirements-pip-audit.txt` is
      deliberately out of scope (it pins the CI scanner environment, not
      the project venv).
5. Record the review (date, merged/rejected + reason) in this section's
   history or the commit message.

Review history — **2026-12-18**: packaging PR #11, certifi PR #9, and
charset-normalizer PR #8 were closed as superseded because `main` already
carried each proposed version in its requirement surface and lock. Mypy PR #6
was rejected as submitted: its unit-test matrix and coverage runs were red
because the deliberate toolchain-version test still required mypy 1.18.2; a
future checker major upgrade must update that pin and regenerate the lock in a
dedicated reviewed change. No GitHub Actions update PR was open at review time.
The lock was regenerated from a fresh CPython 3.13.16 venv and was unchanged; a
second fresh constrained install froze back to the same 27 pins, and the full
requirement set also resolved in a Python 3.11 dry run.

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

**Headless boots need `-gpu host`.** Headless boots (`-no-window`) with this
toolkit's `-gpu guest` renderer SIGSEGV this QEMU build — with or without
SELinux `user_execheap` (re-verified 2026-12-16, rc=139; the emulator's own
default mode is `auto`, and its documented modes are `auto`, `host`,
`software`, `lavapipe`, `swiftshader`, `swangle`). Passing **`-gpu host`**
fixes headless boots: verified 2026-12-16, the emulator reaches
`sys.boot_completed` in ~18 s windowless. Windowed boots work with either
renderer and remain the toolkit's default; `device.boot_emulator(...,
headless=True)` forces headless boots off `-gpu guest` onto `-gpu host`
itself — custom `opts` are merged, never allowed to drop that guarantee,
while an explicit software renderer (`swiftshader`/`software`/`lavapipe`)
in `opts` is honored. On a GPU-less host where `-gpu host` cannot render,
use a software renderer (`-gpu swiftshader`; check the modes your emulator
build documents). (Re-baseline note: `-gpu host` changes *only* the boot
crash — the §7 frida×WebView instrumentation block reproduces headless too.)

Give the emulator a couple of minutes after first boot before measuring
anything: a freshly booted image is busy with first-run system work.

## 5. Fresh-checkout bring-up

```bash
python3 -m venv .venv                                  # Python >= 3.11
.venv/bin/python -m pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt
python3 scripts/fetch_tools.py                         # install tools/ (pinned, digest-verified)
cp .env.example .env                                   # $EDITOR .env — see below
./sec-audit preflight                                  # fresh-clone shape is 14/18 PASS (§10); MobSF/ZAP/adb pass only after §6
```

`-c constraints.txt` resolves the transitive dependency closure to the locked
versions (the same constraint every CI install carries); it is regenerated
monthly with the Dependabot batch — see "Monthly dependency review" above.
On a host that must install with no network at all, build the hash-validated
wheelhouse once (networked, same monthly cadence) and install from it:
`python scripts/build_wheelhouse.py build --dest wheelhouse` then
`pip install --no-index --find-links wheelhouse/ --require-hashes -r
requirements-hashes.txt` — see audit/README.md → *Offline hash-validated
dependency install*.

Always drive everything through the `./sec-audit` wrapper (it is
`exec .venv/bin/python audit/audit.py "$@"`); the stage modules only import
`frida`/`frida_tools`/`requests` from `.venv`.

`.env` keys (git-ignored; existing environment variables win over the file):

* `MOBSF_API_KEY`, `ZAP_API_KEY` — optional; when unset the services generate
  and persist keys themselves (`.mobsf/api-key`, `.zap/api-key`, both `0600`).
* `NVD_API_KEY` — free key; refreshes the CVE cache for `sca`.  The toolkit
  passes it to dependency-check through a 0600 throwaway `--propertyfile`
  (`nvd.api.key=…`), never on argv.  To prime the cache by hand, follow the
  command block in README §SCA (a 0600 properties file, deleted after the
  run).
  The local (git-ignored) `tools/dependency-check/data/odc.mv.db` is primed on
  this host; a fresh clone re-populates it on the first `sca` run (or force a
  refresh with `--updateonly` as above). Re-run after a long gap.
* `SECAUDIT_FRIDA_SHA256` — optional pin for the frida-server download.

Optional analyzer CLIs (`apkid`, `semgrep`, …) resolve from
`.venv-analyzers/` (bootstrap: `./scripts/setup_analyzers.sh`), the host
`PATH` for system binaries, or the `secaudit-analyzers:latest` container
(`Dockerfile.analyzers`); anything absent reports an honest `unavailable`
and stays disabled by default. See README
[Tools](audit/README.md#tools).

## 6. Services, the fixture run, teardown

### Bring-up

```bash
./sec-audit start mobsf     # == ./sec-audit mobsf start; creates/starts the container from config
./sec-audit start zap       # == ./sec-audit zap start; passive-only daemon on 127.0.0.1:8090
./sec-audit mobsf status    # container state, API status, key origin
```

Both bind **loopback only**. If `mobsf status` reports HTTP 401, the container
was created by hand without the API key environment (the toolkit passes the
key via a 0600 `--env-file`, not `-e` on the command line): recreate it with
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
* The dynamic stage manages frida-server on the emulator itself (push, start)
  but does **not** stop it — stop a stale one manually (`adb shell pkill
  frida-server`). Close the emulator with its window or `adb emu kill`.
* `clean` never touches `reports/`, `.frida/` or `.mobsf/`, and `dynamic/`
  results survive it — see README §Disk usage.

## 7. Verification on this machine (2026-12-15; resolution 2026-12-17)

| Check | Command | Result |
|---|---|---|
| Fast suite | `.venv/bin/python -m pytest -q` | **1798 passed, 6 skipped, 802 subtests passed** (174.6 s) — the counts documented at that date; the current documented count is 3829 passed, 9 skipped (3838 collected; see `audit/README.md` → Verification) |
| Fixture smoke | `SECAUDIT_SMOKE=1 .venv/bin/python -m pytest -q -k Smoke` | **5 passed, 1 skipped** at that date (the device test, deselected without the flag), 0.99 s on a warm `work/.cache/`; minutes when cold. CI's smoke job now runs the four fixture smokes live; `-k Smoke` also collects the device and unit matches (18 collected) |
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

### Resolution (2026-12-17) — the diagnosis was wrong, the smoke is green

logcat under instrumentation showed the real failure: the WebView provider
itself aborted with `UnsatisfiedLinkError: dlopen failed: library
"libmonochrome_64.so" not found` → `ProcessInitException` — **not** a
frida-server/WebView interference. Two root causes, both fixed in-repo:

1. **`15_native_load.js` hooked caller-sensitive ART methods.**
   `System.load/loadLibrary` and `Runtime.load/loadLibrary` resolve the
   linker namespace through `VMStack.getStackClass1()` — the immediate
   caller's class. A Frida implementation replacement inserts a proxy frame,
   so the caller class became the Frida proxy and the Trichrome WebView's
   split-APK library (resolvable only through the WebView classloader
   namespace) failed to load, killing the app at WebView creation. Fixed by
   hooking only `Runtime.load0/loadLibrary0`, which take `fromClass` as an
   explicit argument (see the contract header in that file).
2. **Child-gating attach wedged on forked children.** With gating enabled,
   the `child-added` attach wedged frida-server's one-device dispatcher — for
   the isolated WebView renderer *and* for a plain app-uid fork — freezing
   the app for the rest of the window (verified live: `CHILD-ADDED pid=…
   identifier=None origin='fork' parent_pid=<app>`). Fixes: sandboxed
   renderers are resolved via `ps` and resumed uninstrumented (recorded as
   `DYN-COVERAGE-GAP`), and `dynamic.enable_child_gating` now defaults to
   `false` (opt-in on proven host+image pairs; checkpoint discovery still
   records children as coverage gaps).

A **frida-server 17.32.0 caveat** discovered while bisecting: its CModule
compiler cannot compile the frida-java-bridge's ART trampoline source
(`compilation failed: module.c:431: cannot take address of non-memory
expression` — server-side, independent of client version), which silently
kills ALL Java instrumentation. The venv is back on the pinned
`frida==17.26.2` / `frida-tools==14.13.1` (== requirements.txt/pyproject).
Re-test both sides of any future frida bump before trusting it.

Result: `pytest -k TestDeviceSmoke --requires-device` green twice
consecutively on this host (last run: 23 findings / 104 events at the
smoke's 12 s duration — asserts are ≥7/≥15 — with all composition
asserts passing: `CRYPTO-NOIV` refuted-by-observation, `WEB-SSL-ERROR`
corroborated, all three titled findings). §2/§7's frida pair (17.26.2 /
17.26.2) remains the known-good baseline.

## 8. Host-specific troubleshooting (beyond README §Troubleshooting)

| Symptom | Cause / fix |
|---|---|
| `java -version` shows a different JDK than preflight reports | PATH `java` (`/usr/bin/java`, OpenJDK 25 here) is not what the toolkit uses — preflight resolves `JAVA_HOME`/`bin/java` (21.0.13.1 here). Export `JAVA_HOME` to a JDK 21 install |
| Preflight/adb disagree with SDK versions | `/usr/bin/adb` (distro package) may be older than `$ANDROID_HOME/platform-tools/adb`. Harmless — both speak the emulator; pin `PATH` if you care |
| Device smoke fails with ~5 findings / child-attach timeouts | Historical (2026-12-15/16): the §7 diagnosis first blamed a host/image/frida combination; the §7 Resolution (2026-12-17) found the cause in-repo and the smoke is green |
| `sca` recorded `partial` | Expected on DEX-only apps (§6); an `error` would mean no usable report at all — see README §SCA |

## 9. Self-hosted runner for dynamic CI (spike, recorded 2026-12-16)

A nightly dynamic workflow runs on a **self-hosted** runner — GitHub hosted
runners have no emulator, no KVM and no persistent state. The device-smoke
workflow was committed 2026-12-17 (`.github/workflows/device-smoke.yml`, see
"Runner registration and the persistent workspace" and "What the nightly
workflow runs" below); `.github/workflows/` now carries `ci.yml`,
`device-smoke.yml`, `mutation-campaign.yml`, `perf-snapshot.yml`, and
`pip-audit.yml`. This section records what such a machine needs beyond
§1–§6, and what the spike proved on the host this file was recorded on.

### Host prerequisites (beyond §1–§6)

| Requirement | Verify | This host (2026-12-16) |
|---|---|---|
| **KVM acceleration** | `ls /dev/kvm`; CPU virtualization flags (`vmx`/`svm`) | `/dev/kvm` present, **40** VMX flags |
| AVDs per §3 (`Root` = `device.emulator_default`) | `./sec-audit preflight` → `emulator AVDs` | `Default`, `PlayStore`, `Root` |
| **Bootable emulator** (§4) | headless with `-gpu host`, or windowed | both verified — headless boots in ~18 s |
| frida-server cached (first download needs network **once**) | `ls .frida/` | `17.26.2` (known-good) + `17.32.0` cached; 17.32.0 cannot compile the java bridge — see §7 Resolution |
| MobSF container up (§6) | `./sec-audit mobsf status` | HTTP 200 |
| NVD cache warm (§5) | `tools/dependency-check/data/odc.mv.db` exists | primed |

### Runner registration and the persistent workspace

1. Register a GitHub **self-hosted** runner on this machine and give it the
   label `emulator` (the workflow requires `runs-on: [self-hosted, emulator]`).
2. The runner **workspace must persist** between runs (self-hosted default).
   Bring it up once per §5 — `.venv`, `python3 scripts/fetch_tools.py`,
   `.env` — because the workflow deliberately does **not** provision anything:
   fetching the toolchain from the private release would need
   `SECAUDIT_TOOLCHAIN_TOKEN` (a GitHub secret). **No GitHub secrets are
   required or read** — the run uses the workspace's local `.env` service
   keys (MobSF/ZAP, auto-generated when unset, §5) and the pre-provisioned
   `tools/`.
3. The emulator must already be booted (§4: headless works **only** with
   `-gpu host`) or bootable by the operator; `device.boot_emulator(...,
   headless=True)` forces headless boots onto `-gpu host` itself (custom
   `opts` are merged; an explicit software renderer in `opts` is honored).
4. The runner must be **repo-scoped** and must never execute `pull_request`
   jobs: its persistent workspace holds `.env` credentials, and the planned
   workflow's triggers are `workflow_dispatch` + nightly `cron` only — never
   `push`/`pull_request`. `workflow_dispatch` can target any ref, so the
   planned checkout step must pin the default branch
   (`ref: <default-branch>`, `clean: false` — the default `clean: true`
   would `git clean -ffdx` the persistent workspace and delete `tools/`,
   `.venv`, `.frida` and `.env` — and `persist-credentials: false`) so
   arbitrary-branch code never runs with workspace credentials available.

### What the nightly workflow runs (committed 2026-12-17: `.github/workflows/device-smoke.yml`)

`workflow_dispatch` + nightly `cron`, never `push`/`pull_request` — a flaky
device must never gate a push (mirrors the pip-audit trigger posture). Steps:
preflight → device smoke (`--requires-device`) → one bounded
`./sec-audit all --with-dynamic --duration 30 --apk apks/sec-fixture-vuln.apk`
→ upload **fixture-scoped** evidence as artifacts —
`work/com.secaudit.fixture*/run_manifest.json`, `work/com.secaudit.fixture*/dynamic/`
and the `reports/com.secaudit.fixture*` report files (`.md`/`.json`/`.html`/`.sarif`;
`SUMMARY.md` deliberately excluded — it aggregates whatever is present on the
persistent workspace, so a bare `reports/` glob would sweep unrelated output,
including any real client-app evidence the host has accumulated, into GitHub
artifacts) — (`if: always()`, so triage evidence lands on red runs too),
**60-minute**
timeout, single `concurrency` group (one emulator — a manual dispatch queues
behind the nightly). The checkout pins the default branch (`ref: main`) with
`clean: false` + `persist-credentials: false`, and no step reads a GitHub
secret.

### Spike results on this host (2026-12-16)

| Check | Command | Result |
|---|---|---|
| KVM | `ls /dev/kvm`; CPU flags | present; 40 VMX flags |
| Device smoke (2026-12-16, pre-fix) | `pytest -k TestDeviceSmoke --requires-device` | **FAILED — same signature as §7**: 5 findings / 17 hook events (asserts ≥ 7), 106.5 s. Environmental, not a regression |
| Bounded dynamic run (2026-12-16, pre-fix) | `./sec-audit all --with-dynamic --duration 30 --apk apks/sec-fixture-vuln.apk` | **exit 0**; `dynamic` stage `ok` (35.9 s incl. frida setup, budget 600 s), 8 findings / 28 hook events, 6 uninstrumented processes recorded as `DYN-COVERAGE-GAP`, report dedupe 64 → 57 |
| Device smoke (2026-12-17, post-fix) | same command | **PASSED twice consecutively** (15.1 s / 16.5 s; last run 23 findings / 104 hook events) — the §7 Resolution fixes landed |
| Bounded dynamic run (2026-12-17, post-fix) | same command | **exit 0**; 23 dynamic findings / 104 hook events, report rendered, dedupe 79 → 68 |

**Blocker recorded honestly (2026-12-16, superseded by the note below):** the
pipeline-with-dynamic is green on this host, but the *device smoke* is red
for the §7 WebView/frida reason, so the
workflow as specified would be born red on every scheduled run — and
`continue-on-error` is banned repo-wide. The §7 re-baseline (one variable at
a time: newer system image, newer frida-server, or a physical device) must
land and produce a green device smoke before the nightly can go up; the
acceptance criterion (two consecutive green scheduled runs) is measurable
only after that.

**Resolved 2026-12-17:** the smoke redness was in-repo (§7 Resolution), not
environmental — the device smoke is green, so Stage 2 (the workflow committed
in "What the nightly workflow runs" below) is unblocked. The §7 "newer frida-server" variable is
answered: frida-server 17.32.0 cannot compile the java bridge (see §7
Resolution); the known-good pair remains 17.26.2/17.26.2.

### Flake triage (for the first scheduled runs)

* A **cold-booted** emulator needs `adb wait-for-device` plus the §4
  first-boot busy period — a cold runner run is slower than a warm one; the
  60-minute timeout exists for exactly this.
* The dynamic stage pushes and starts frida-server itself but does **not**
  stop it afterwards — a running frida-server after a red run is the normal
  end state, not a leak to chase. Stop it manually before retrying
  (`adb shell pkill frida-server`).
* Device smoke failures matching §7's signature (5 findings / WebView
  silence) are the known environmental issue — check the
  `dynamic/findings.json` artefact for `DYN-COVERAGE-GAP` before suspecting
  the pipeline.

## 10. Fresh-clone reproduction drill (2026-12-18)

End-to-end bootstrap proved on a second checkout of the published repository:
clone → venv → pinned install → tokenless toolchain fetch → preflight →
`static` + `report` on the vulnerable fixture. Recorded so the next operator
knows the documented bring-up (§5) works from nothing but the repository's
public state, and what a fresh clone's preflight is *expected* to look like
before any host-specific service is pointed at it.

| Step | Command | Result |
|---|---|---|
| Clone | `git clone https://github.com/Alfrahi/SecAudit.git` | published `main` tip `f76896d`, clean tree, ~11 MiB pack |
| Venv | `python3 -m venv .venv` then `.venv/bin/pip install -r requirements.txt -r requirements-dev.txt -c constraints.txt` | 24 s (warm pip cache); `frida 17.26.2` / `requests 2.34.2` resolve through the lock |
| Toolchain | `python3 scripts/fetch_tools.py` | **tokenless** download from the public release, `sha256 verified (2026.12.15): c7a9b7d518878347…` (matches `audit/toolchain.json`), 240 files installed, 2 m 53 s |
| Preflight | `cp .env.example .env` then `./sec-audit preflight` | **14/18 PASS** (expected fresh-clone shape, below) |
| Static | `./sec-audit static --apk apks/sec-fixture-vuln.apk` | exit 0; cold decode+decompile 2.9 s; 40 findings (6 critical / 16 high / 11 medium / 2 low / 5 info) |
| Report | `./sec-audit report --apk apks/sec-fixture-vuln.apk` | exit 0; §1 primary population 27 (+12 potential leads); risk 5/100, rating critical; coverage honestly lists `sca, mobsf, dynamic, zap` as not run |

Host: the same machine as the §2 baseline (i9-12900H, openSUSE, Python
3.13.16); drill date 2026-12-18.

### Expected fresh-clone preflight state

The four FAILs are environment state, not bootstrap defects — each matches the
documented behaviour:

* `adb devices` — no emulator booted at drill time (the AVDs themselves were
  detected; §3 covers bring-up).
* `MobSF API` — HTTP **401**: the MobSF container running on this host was
  created from another checkout and carries that checkout's API key, which a
  fresh clone's empty `.env` cannot know. Give the clone its own container
  (`docker rm -f mobsf-audit && ./sec-audit mobsf start` from the clone) or
  copy the operator key into the clone's `.env` — README §Local services
  documents the 401 recovery.
* `ZAP API` / `ZAP proxy` — the ZAP daemon is per-checkout and the clone had
  not started one (`./sec-audit start zap`). TCP 8090 answered because another
  checkout's daemon was up; the API probe still failed without its key.

Also expected: `APKs present  4 apk(s)` — a clone carries exactly the four
tracked synthetic fixtures (real client APKs are git-ignored and never enter a
clone), and optional plugin readiness reflects only what the host provides
(4/13 here: exodus ships in-repo, three resolve through the analyzer
container, the rest are absent optional CLIs — an honest `unavailable`, not a
failure).

### Consistency with the committed observation baseline

`tests/observe/baseline.json` pins the vuln fixture's **full-pipeline** totals
(49 findings, 7 critical) from a run with MobSF and SCA up. A static+report
drill exercises only the static engine, and the numbers reconcile exactly:
static emitted 40 findings, of which the baseline attributes 33 to
`by_source.static` and 7 to `by_source.mobsf+static` (MobSF corroborated);
adding the baseline's 8 MobSF-only and 1 SCA rows reaches the pinned 49. The
fixture SHA-256 in the rendered report (`5003437e…`) matches the baseline's
`apk_sha256` pin, and all four fixture hashes in the clone match their pins.
An exact per-row comparison would need the full `all` run in the clone (MobSF
re-keyed to the clone plus a warm NVD cache); it was deliberately not run here
to avoid re-keying the shared container, and is the one path this drill did
not exercise.

### Frictions worth knowing

* GitHub egress on this network is slow and flaky (`api.github.com` ~11 s per
  call; the web endpoint timed out on first attempts; release asset ~850 KB/s).
  The tokenless fetch still succeeded in under three minutes — retry once on a
  timeout before suspecting the toolchain pin.
* The local checkout was one commit ahead of the published tip at drill time
  (a type-annotation-only promotion touching no pipeline path), so the drill
  reflects exactly what any machine cloning the repository receives today.

### Secondary toolchain copy (record a mirror, then test the restore)

The release asset is the single tracked anchor; a verified off-host copy is
the tested resilience path. Keep the two steps separate and do them after a
drill that already fetched the archive:

1. **Record the copy.** Keep the archive you downloaded (or copy it to an
   org-internal HTTPS location) and list it as a mirror in
   `audit/toolchain.json` — `"mirrors": [{"label": "org-copy", "url":
   "https://…/secaudit-toolchain-2026.12.15.tar.gz"}]`. The entry names a
   copy of the SAME pinned archive; the digest decides what installs, never
   the source.
2. **Test the restore from the copy** (no trust in the primary):

   ```bash
   # either from a manifest-listed mirror:
   python3 scripts/fetch_tools.py --mirror org-copy --dest /tmp/tc-restore
   # or from an ad-hoc HTTPS copy / a local off-host file:
   python3 scripts/fetch_tools.py --url https://…/secaudit-toolchain-2026.12.15.tar.gz --dest /tmp/tc-restore
   python3 scripts/fetch_tools.py --archive ~/backups/secaudit-toolchain-2026.12.15.tar.gz --dest /tmp/tc-restore
   ```

   Every path prints `sha256 verified (<version>)` before extracting; a copy
   whose bytes differ from the pin is refused with `digest mismatch` and
   installs nothing (that refusal is exactly the point — record it when a
   copy fails it). Re-run the restore whenever the toolchain pin is bumped,
   so the secondary copy and the new anchor move together.

## 11. Fixed performance host (design record, 2026-12-22)

The family performance gate (`.github/workflows/perf-snapshot.yml`) needs the
same kind of pre-provisioned self-hosted runner as the dynamic workflow (§9),
but with the label **`perf`** instead of `emulator` — a fixed machine whose
identity is what makes the committed baselines comparable. Register it exactly
as in §9 "Runner registration and the persistent workspace" (repo-scoped, `workflow_dispatch` + scheduled triggers only, never
`pull_request`), with `runs-on: [self-hosted, perf]` instead of the emulator
label, and keep the §5 workspace bring-up on it. It needs **no emulator and no
GitHub secrets**; the MobSF container (§6) must be up because the measured
pipeline includes the `mobsf` stage.

What the job runs, in order (see audit/README.md → "Continuous assessment"):

1. checkout of the default branch into the persistent workspace (`clean`
   disabled, credentials not persisted), then print the host/toolchain
   identity, then `./sec-audit preflight`;
2. `observe_snapshot.py --perf` — fresh four-fixture perf medians (runs the
   pipeline itself);
3. `observe_snapshot.py --check` — gates the artifacts against the committed
   snapshot (before the re-align step, which would otherwise make the check
   vacuous);
4. `observe_snapshot.py` — re-aligns the snapshot for the review artifact;
5. `perf_capture.py --out work/perf-fresh.json --against
   tests/performance/baseline.json` — the family capture (five cold + five
   warm runs per measured app in `tests/performance/manifest.json`) and the
   reviewed-regression gate (p95 beyond the baseline's proposed fraction, any
   new stage timeout, a config-budget violation), which refuses a
   host/toolchain/plan mismatch as a re-capture request (exit 2) instead of
   comparing across environments;
6. upload of the fresh measurement documents as a workflow artifact (red
   runs too).

Host-relative, by design: after changing the host, toolchain or the measured
app set, re-capture and commit the new baseline in a reviewed change —
`perf_capture.py` refuses to compare when the recorded identity
(cores/CPU/RAM/kernel/tool versions, iteration counts, manifest digest)
differs. Committed baselines carry that identity next to every number, and a
family without a measured baseline has no gate ("not armed", exit 0) — no
performance claim is made before measurement.

## 12. All-in-one container image

The root [`Dockerfile`](Dockerfile) packages SecAudit with its pinned Python
virtual environment, OpenJDK 21 (`JAVA_HOME=/usr/lib/jvm/secaudit-java21`), and
the SHA-256-verified analyzer toolchain (`tools/`, fetched via
`scripts/fetch_tools.py` from `audit/toolchain.json`). It runs as the non-root
`secaudit` user (UID/GID `1000`) with writable mount points at `/data/apks`,
`/data/work`, and `/data/reports` (wired via `SECAUDIT_WORK_DIR`,
`SECAUDIT_REPORTS_DIR`, and `/app/apks -> /data/apks`).

```bash
# Build (default base is digest-pinned python:3.12-slim with constraints.txt)
docker build -t secaudit:local .

# Build with strict pip hash verification (requires a digest-pinned CPython 3.13
# Linux x86_64 base matching requirements-hashes.txt)
docker build \
  --build-arg BASE_IMAGE=python:3.13-slim \
  --build-arg BASE_IMAGE_DIGEST=sha256:<index-digest> \
  --build-arg PIP_REQUIRE_HASHES=1 \
  -t secaudit:local .

# Run preflight or any stage command (pass --user if host dirs use another UID)
docker run --rm \
  --user "$(id -u):$(id -g)" \
  -v "$PWD/apks:/data/apks:ro" \
  -v "$PWD/work:/data/work" \
  -v "$PWD/reports:/data/reports" \
  secaudit:local preflight
```

If the toolchain release asset is hosted on a private repository, pass the
token as a BuildKit secret (`--secret id=toolchain_token,env=SECAUDIT_TOOLCHAIN_TOKEN`)
rather than an `ARG` or `ENV`.
