# SecAudit — Android App Security Audit Toolkit

Defensive, client-side security assessment of Android apps (local shops,
e-wallets, official portals) using OWASP **MASVS v2 / MASTG** criteria.

Everything runs locally. **No active traffic is ever sent to any third-party
service.** ZAP runs passive-only, and dynamic testing uses apps installed on
your own emulator with test accounts you own.

```bash
./sec-audit preflight               # verify environment
./sec-audit all                     # full pipeline
./sec-audit report                  # render reports
./sec-audit dynamic --duration 30   # Frida runtime analysis
```

## Layout

```
apks/            drop the target APKs here
audit/
  audit.py       CLI entry point
  config.json    tool paths, device policy, MobSF/ZAP settings
  baseline.json  accepted risks excluded from the score (no secrets)
  lib/           modules (static / sca / dynamic / mobsf / zap / report / clean)
  frida/         Frida hook scripts (01..11), injected lazily
  fixtures/      synthetic vulnerable APK + build script (pipeline smoke test)
  README.md      this file
work/<package>/  per-app intermediate artefacts (apktool, jadx, findings)
reports/          rendered reports (SUMMARY.md + per-app markdown/JSON)
.frida/           cached frida-server binaries
.dependency-check-data/   OWASP dependency-check CVE cache
.mobsf/           MobSF container data
tools/            apktool, dependency-check, jadx, zap, Docker (MobSF)
```

## Tools

| Tool | Where | Used for |
|---|---|---|
| apktool 3.0.3 | `tools/apktool` | manifest + resources decode |
| jadx 1.5.6 | `tools/jadx` | Java decompilation |
| OWASP dependency-check 13 | `tools/dependency-check` | CVE matching for bundled libs |
| MobSF 4.6.2 | Docker `127.0.0.1:8000` | second static engine + component inventory |
| Frida 17.26.2 | `.venv` + `.frida/frida-server` | runtime instrumentation |
| ZAP 2.17.0 | `tools/zap` | **passive** traffic inspection |
| Android SDK / emulator | auto-detected (`ANDROID_HOME`, `ANDROID_SDK_ROOT`, standard SDK paths) | devices |

## Commands

| Command | Purpose |
|---|---|
| `preflight` | Checks every tool, device, MobSF and ZAP |
| `inventory [--apk X]` | SHA-256, signer cert, aapt badging, SDK levels |
| `static [--apk X] [--no-decompile]` | apktool + jadx + 71 MASVS rules (Java, native `.so`, smali fallback) |
| `sca [--apk X]` | dependency-check (needs internet for the NVD feed) |
| `mobsf [--apk X]` | MobSF upload/scan/report via REST API |
| `dynamic --duration 30 [--spoof] [--hide-root] [--unpin]` | Frida hooks on device |
| `zap start` / `zap export [--out DIR] [--apk X]` | Start passive proxy / dump findings |
| `report [--apk X] [--fail-on SEV]` | Markdown + JSON per app, plus SUMMARY |
| `clean [--apk X] [--yes]` | Reclaim work/ disk; keeps every JSON result |
| `all [--skip X] [--with-dynamic]` | Everything except `dynamic` |

`--spoof` / `--hide-root` / `--unpin` are **only** for apps that refuse to run
in the emulator; they are recorded in the report as environment controls so the
reader can judge the result.  `zap start` launches ZAP in `safe` mode (ZAP has
no `passive` mode; passive scanning is enabled separately and active scanners
are disabled), and `zap export` writes `work/zap/zap_passive.json`.  Alerts
produced by a *manual* proxy session are attributed to an app with
`zap export --apk <apk>`, which writes into `work/<package>/dynamic/zap/` so
`report` merges them; the report warns when an unattributed export is found.

`report --fail-on high` exits with status 3 when any surviving finding is at or
above that severity (after cross-engine dedupe and baseline suppression), so a
pipeline can gate on the result.  `all` never runs `dynamic` by itself because
it needs a device; `all --with-dynamic [--duration 30] [--proxy]` opts in.

## Static coverage

`static` scans three surfaces: jadx-decompiled Java/Kotlin (the 57-rule code
set, including SDK-gated rules such as `IPC-RECEIVER-UNEXPORTED` on
targetSdk 34+), the ASCII strings of bundled `lib/<abi>/*.so` (endpoints and
secret literals), and — when jadx yields no sources — apktool smali as a
fallback so code coverage is never silently zero.  Rules whose regexes cross
statement boundaries use a `min_target_sdk` gate decided by the decoded
manifest's `targetSdkVersion`, not by guesswork.

Notable recent additions:

* `NET-TLS-VERSION` — legacy protocol strings left negotiable by
  `setEnabledProtocols(...)` or `SSLContext.getInstance(...)` (SSL, SSLv2/v3,
  TLSv1, TLSv1.1).  Modern protocols (`"TLS"`, `TLSv1.2`, `TLSv1.3`) never
  match, and the lookahead rejects `TLSv1.0`-style variants.
* `MANIFEST-FILEPROVIDER-PATHS` — FileProvider `<paths>` resources
  (matched by their root element, not the `*_paths.xml` filename) that grant
  `root-path`/`external-path` access or a path that escapes its directory,
  cross-referenced against the provider that declares
  `FILE_PROVIDER_PATHS`.  This is about the granted directory tree and is
  distinct from `MANIFEST-EXPORTED-PROVIDER-PATH`, which is about the
  component declaration itself.
* `NATIVE-SECRET` now recognises full GitHub (`ghp_`/`gho_`/`ghs_`/`ghu_`,
  `github_pat_`), Slack (`xox[baprs]-`) and Google `AIza` token shapes in
  addition to AWS/Stripe; every shape carries its full suffix length so a bare
  prefix in documentation text cannot match.  These shapes also became
  `common.redact()` patterns, so a detected token never reaches a report.

## Framework fingerprinting

`static.detect_framework()` fingerprints the decoded tree for the runtimes
whose application logic is **not Java** - Flutter, React Native, Unity,
Xamarin, Cordova/Ionic and Capacitor - from markers such as
`assets/flutter_assets/`, `assets/index.android.bundle`,
`assets/capacitor.config.json` and `lib/<abi>/libflutter.so` (checked in
specificity order, so an incidental JNI library never masquerades as a
framework).  When a runtime is found, the report header names it together with
the markers it was derived from, §6 Limitations states that code-level rules
covered the Android platform layer only, and an informational
`MANIFEST-FRAMEWORK` finding (MASVS-RESILIENCE-1, severity `info`) records the
same statement in JSON - which keeps it out of the risk score.  A plain Java app
that merely bundles a JNI library is reported as `native`, which the native
`.so` rule surface already covers.  The fingerprint is persisted in
`static.json` and `inventory.json`, so it survives `clean` and
`--no-decompile` re-runs, and `report` falls back to whichever file survives.

## Dynamic analysis notes (important)

* **Java bridge.** Frida 17 no longer injects the `Java` bridge into scripts.
  The toolkit embeds `frida_tools/bridges/java.js` so hooks work.  If you
  reinstall Frida and hooks stop firing, check that this file still resolves.
* **Attach strategy.** Hooks are installed in a *suspended spawn* and only fire
  once ART is up, so `Activity.onCreate` runs fully instrumented.
* **Process naming.** On Android 15, `frida` enumerates processes by app *label*
  (e.g. "Vuln Fixture"), not package name.  Always attach by PID from
  `adb shell pidof <package>`.
* **frida-server staleness.** If the app disappears from frida's process list,
  kill and re-push frida-server — `ensure_running()` handles this automatically
  but a long-lived server can go stale.

## Privacy and auth hooks (10_privacy.js)

A tenth hook observes the privacy/authentication surface that static rules can
only guess at: clipboard **reads**, `BiometricPrompt.authenticate` (both the
crypto-bound and the presence-only overload), the legacy
`FingerprintManager.authenticate`, `AccountManager.getAuthToken` and
installed-app enumeration.  Findings land in `DYN-*` rules that merge with
their static counterparts where they describe the same issue:

| Event | Rule | Severity | Notes |
|---|---|---|---|
| `clipboard_read` | `DYN-PRIV-CLIPBOARD` | medium | complements the write-side `IPC-CLIPBOARD-LEAK` |
| `biometric_authenticate` without `CryptoObject` | `DYN-AUTH-BIOMETRIC` | medium | merges into `AUTH-BIOMETRIC-NO-CRYPTO` |
| `biometric_authenticate` with `CryptoObject` | `DYN-AUTH-BIOMETRIC-BOUND` | info | the intended use; deliberately not aliased |
| `account_token` | `DYN-AUTH-TOKEN` | medium | token *type* and account type, never the value |
| `installed_packages_query` | `DYN-PRIV-PACKAGE-QUERY` | info | merges into `PRIV-APP-VISIBILITY` (MASVS-PRIVACY-2), not the manifest permission rule |

The hook reports **flags, never secret values**: clipboard contents become a
length and a keyword hit, tokens become an account/token type.  Hook order is
`config.json: frida.hooks`, with the same list as the fallback in
`dynamic.run()` — keep the two in sync.

Three java-bridge realities, all confirmed on an emulator rather than assumed:

* **`__safe(fn)` calls `fn()` with no receiver.** A callback that reads `this`
  (for example `self.getPrimaryClip()`) throws and is swallowed as `null`, so
  those hooks capture `var self = this` first.  Hooks that only read parameters
  (02_storage.js) never hit this.
* **Java *field* reads return a `Java.Field` proxy**, so `String()` on them
  prints `Java.Field{holder: …}` rather than the value; unwrap with `.value`.
* **These classes load later than the installer runs.** A plain `Java.use()`
  fails silently for anything the app calls from its own code, so
  `10_privacy.js` retries (`install(name, attempts, apply)`) and reports
  `hook_unavailable` when a class never appears.  The practical consequence:
  APIs called within the first ~50 ms of process start can still be missed, so
  the app must be re-exercised after the hooks settle (`--duration` should
  exceed that window; an app that only calls an API during a cold start needs a
  second run).
* **frida-server downloads.** Server binaries are fetched over HTTPS only and
  verified against the SHA-256 digest published by the GitHub release API (or
  `frida.checksums` / `SECAUDIT_FRIDA_SHA256`) before decompression.  A missing
  checksum aborts the download; the tool never remounts `/` just to start
  frida-server from `/data/local/tmp`.

## Device privacy hooks (11_deviceprivacy.js)

An eleventh hook observes the device-privacy surface that static rules only
pattern-match: `TelephonyManager` identifier getters, `SmsManager` sends and
`LocationManager` requests.  Like `10_privacy.js` it reports **flags, never
values** — the method name for identifier reads, the destination *length* for
SMS (the body is never read), the provider name for location requests — and
every class goes through the retrying `install(name, attempts, apply)`:

| Event | Rule | Severity | Merges into |
|---|---|---|---|
| `device_id_read` | `DYN-PRIV-DEVICE-ID` | medium | `PRIV-DEVICE-ID` |
| `sms_send` | `DYN-PRIV-SMS` | high | `PRIV-SMS` |
| `location_request` | `DYN-PRIV-LOCATION` | medium | `PRIV-LOCATION` |

Repeated runtime events of the same rule are collapsed into one finding with
an `occurrences` count (mirroring the static scanner), so a polled location
API does not flood the score.  `_util` events are surfaced too: a hook whose
class never loads becomes an informational `DYN-COVERAGE-GAP`, and installer
failures a low `DYN-HOOK-ERROR` — a failed hook is visible in the report, not
silently dropped.

The static counterparts cover the same issues in decompiled code:
`CODE-DESERIALIZE` (`ObjectInputStream.readObject`), `PRIV-DEVICE-ID`,
`PRIV-SMS`, `PRIV-LOCATION`, `CRYPTO-WEAK-CIPHER` (bare `"DES"`/`"RC4"` cipher
names, which default to ECB+PKCS5), `CRYPTO-KEYSTORE-NO-AUTH` (a
`KeyGenParameterSpec.Builder` chain without `setUserAuthenticationRequired`),
`PLAT-OVERLAY-WINDOW` (overlay window types) and the positive control
`NET-CERT-PINNING`.  On the manifest side, `MANIFEST-ACCESSIBILITY-SERVICE`
flags any `<service>` bound with `BIND_ACCESSIBILITY_SERVICE`.

## Emulator notes

* Headless (`-no-window`) boots **crash** this emulator build (SIGSEGV in QEMU,
  with or without SELinux `user_execheap`).  Boots with a window are reliable,
  so the toolkit always boots windowed.  If you want headless, containerise the
  emulator or use Xvfb.
* `Root` AVD = `adb root` works (userdebug image), used for Frida + storage
  inspection.  `Default` AVD for apps that detect root.
* Physical devices are only used when the target refuses to run in an emulator
  (Play Integrity hardware attestation etc.).

## Confidence & honesty policy

* Every finding carries a `confidence` field: `confirmed` (proved by evidence in
  code or a runtime event), `likely`, or `potential` (pattern match needing
  review).  Dynamic findings are graded per event type; a heuristic such as
  "key outside Keystore" is not automatically `confirmed`.
* Pattern matches (e.g. `SECRET-ASSIGN`) are meant to be triaged by a human;
  they are labelled `potential` and the values are redacted.
* Opaque frameworks (Flutter, React Native, native `.so`) are only partially
  covered; MobSF plus Frida network/crypto hooks are the best partial coverage.

## Reports, duplicates and scoring

* Findings from different engines are canonicalised before scoring.  Known
  MobSF keys map onto the equivalent local rule (for example
  `MOBSF-android_aes_ecb` -> `CRYPTO-ECB`), and duplicates keep the strongest
  severity/confidence plus a `sources` list.
* The risk score uses per-severity caps with diminishing returns, so a long list
  of repeated findings cannot saturate it to 0.  Informational inventory items
  and positive controls do not reduce the score.
* Every manifest/code finding carries `cwe`, `description`, `impact`,
  `remediation` and `verify` metadata in JSON and Markdown reports.
* Reports include a coverage-by-MASVS-control table (worst severity and verdict
  per control) and the engagement metadata from `config.json: project`.

## Stage coverage (what actually ran)

`report` never claims work that did not happen.  `audit/lib/coverage.py`
derives a per-app **Stage coverage** table (§1.1 of every report) from the
result JSON files themselves — `inventory.json`, `static.json`, `sca.json`,
`mobsf.json`, `dynamic/findings.json`, `dynamic/zap/zap_passive.json` — all of
which `clean` preserves, so coverage stays truthful after intermediates are
reclaimed.  Each row shows whether the stage **ran**, the age of its result
(**stale** when older than `config.json: report.stale_after_days`, default 30),
the findings it contributed and the surfaces it speaks for.  `SUMMARY.md`
carries a per-app coverage column plus a "Stage coverage notes" list, and
`report --fail-on` prints an extra warning when gating on incomplete or stale
results (additive only — the exit status still depends purely on severity).

## Accepted risks (baseline)

`audit/baseline.json` records risks the client formally accepted.  A suppressed
`rule_id` is removed from the risk score and the severity tables but is still
listed — with its reason and sign-off — in a dedicated report section, so
nothing is hidden:

```json
{
  "version": 1,
  "suppressions": [
    {"rule_id": "MANIFEST-LEGACY-STORAGE", "package": "com.example",
     "reason": "accepted: only non-sensitive cache data", "by": "owner", "date": "2026-01-10"}
  ]
}
```

Omit `package` to suppress the rule for every audited app.  Like `config.json`,
this file carries identifiers and sign-off information only — never credentials.

## Disk usage

`work/<package>/` holds the apktool tree, the jadx sources, SCA scratch and Frida
events - hundreds of MB per app on real targets.  `audit clean [--apk X] --yes`
deletes those intermediates (apktool, jadx, mobsf, dc-apk, jars, dc-jars, plus
the `dynamic/events.json` scratch file) and keeps every result (`static.json`,
`sca.json`, `mobsf.json`, `findings.all.json`, `dynamic/findings.json`,
`dynamic/zap/`, `inventory.json`, the `apk.path` marker), so `report` keeps
working and `static` re-decodes on demand.

## Secrets and host-specific paths

`config.json` intentionally contains no API keys and no machine-specific
absolute paths.  All credentials are read from `.env` (git-ignored) or the
process environment at startup; the tracked `.env.example` carries only
placeholders:

```bash
cp .env.example .env
$EDITOR .env        # add MOBSF_API_KEY, ZAP_API_KEY, NVD_API_KEY, ...
```

Loaded keys: `MOBSF_API_KEY`, `ZAP_API_KEY`, `NVD_API_KEY`, and the optional
`SECAUDIT_FRIDA_SHA256`.  Existing environment variables take precedence over
`.env`.  Tool paths are project-relative or resolved from `PATH`, `JAVA_HOME`,
`ANDROID_HOME`/`ANDROID_SDK_ROOT` and the standard SDK locations.

Every text that reaches a report passes through `common.redact()`, whose
patterns live in `audit/lib/common.py` (`_redact_patterns`) and cover
assignment-style secrets, key specs, Stripe/AWS/Google/GitHub/Slack tokens and
JWTs.  Prefix-bearing token shapes keep their prefix so the reader can tell
*which* kind of credential leaked, never the secret itself — so a new
detection rule whose matches can carry a secret must add its shape there
**and** list the rule id in `rules_code.REDACT_RULES`.

## Fixture app

`audit/fixtures/build_testapk.sh` builds a deliberately vulnerable APK
(no gradle, no Studio; aapt2 + d8 + apksigner only) into `apks/`:

* debuggable, allowBackup, cleartext traffic, user-CA trust anchors
* exported activity/service/receiver/provider + deep link
* ECB and static-IV crypto, MD5, key material from a string literal
* plaintext SharedPreferences, external-storage writes, token in logcat
* WebView JS bridge + file access + `onReceivedSslError.proceed()`
* DexClassLoader, `Runtime.exec("su")`, trust-all TLS, unvalidated Intent extras
* plus `assets/commons-collections-3.2.1.jar` so the SCA stage has a real target

`./sec-audit all` on it should yield several critical/high findings and a
non-zero risk score.  Exact counts vary with MobSF availability because
cross-engine duplicates are merged before scoring - a good smoke test after
any change.

## SCA (dependency-check)

The CVE database lives beside the tool at
`tools/dependency-check/data/odc.mv.db` and is primed from the NVD API:

```bash
# put this in .env (see .env.example), not in config.json:
# NVD_API_KEY=<free key: https://nvd.nist.gov/developers/request-an-api-key>
tools/dependency-check/bin/dependency-check.sh --updateonly --nvdApiKey "$NVD_API_KEY"
```

* Re-run after a long gap; the incremental download takes about a minute.
* The toolkit reads the key only from `NVD_API_KEY` in `.env`/environment (no secret on disk or in config).
* **Verifying a primed database:** a stale `odc.mv.db` copied from elsewhere makes
  the NVD analyzer do zero work while still printing "Analysis Complete". Scan a
  known-vulnerable jar as a smoke test - `commons-collections-3.2.1.jar` must
  report `CVE-2015-6420` (CVSS 9.8):
  ```bash
  curl -sO https://repo1.maven.org/maven2/commons-collections/commons-collections/3.2.1/commons-collections-3.2.1.jar
  ./sec-audit sca  # after placing the jar inside a test APK
  ```
* Most Android apps are DEX-only, so there is nothing for CPE matching to bite
  on and the stage will honestly say so. It earns its keep when the app bundles
  `.aar`/`.jar`, ships plugin jars under `assets/`, or includes native
  `lib/<abi>/*.so` (NVD has CPE entries for bundled OpenSSL and friends). The
  test fixture bundles such a jar on purpose.
