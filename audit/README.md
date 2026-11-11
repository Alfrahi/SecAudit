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
  lib/           modules (static / sca / dynamic / mobsf / zap / report)
  frida/         Frida hook scripts (01..09), injected lazily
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
| `static [--apk X] [--no-decompile]` | apktool + jadx + 32 MASVS rules |
| `sca [--apk X]` | dependency-check (needs internet for the NVD feed) |
| `mobsf [--apk X]` | MobSF upload/scan/report via REST API |
| `dynamic --duration 30 [--spoof] [--hide-root] [--unpin]` | Frida hooks on device |
| `zap start\|export` | Start passive proxy / dump findings |
| `report [--apk X]` | Markdown + JSON per app, plus SUMMARY |
| `all [--skip X]` | Everything except `dynamic` |

`--spoof` / `--hide-root` / `--unpin` are **only** for apps that refuse to run
in the emulator; they are recorded in the report as environment controls so the
reader can judge the result.  `zap start` launches ZAP in `safe` mode (ZAP has
no `passive` mode; passive scanning is enabled separately and active scanners
are disabled), and `zap export` writes `work/zap/zap_passive.json`.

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
* **frida-server downloads.** Server binaries are fetched over HTTPS only and
  verified against the SHA-256 digest published by the GitHub release API (or
  `frida.checksums` / `SECAUDIT_FRIDA_SHA256`) before decompression.  A missing
  checksum aborts the download; the tool never remounts `/` just to start
  frida-server from `/data/local/tmp`.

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
