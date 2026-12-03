# Security Assessment Report — com.secaudit.fixture.obfuscated

**Target:** com.secaudit.fixture.obfuscated (1.0)
**APK:** `apks/sec-fixture-obfuscated.apk`
**SHA-256:** `146a30145eba5b31c16a91d36a0a226f28b73b0b60debae770903ed386a7baab`
**Assessed:** 2026-01-01T00:00:00+0000
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

**Engagement:** Local Services Android App Audit

_Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 4 potential lead(s) are itemised in Appendix B and cannot gate the build._

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 1 |
| High | 7 |
| Medium | 6 |
| Low | 1 |
| Informational | 2 |
| Heuristic leads (Appendix B) | 4 |

**Risk score: 5/100** — critical

### 1.1 Stage coverage

| Stage | Result | Age | Findings | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 21 | code, manifest, resource and native .so rules |
| sca | **not run** | — | 0 | bundled library CVEs |
| mobsf | **not run** | — | 0 | second static engine cross-check |
| dynamic | **not run** | — | 0 | runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location) |
| zap | **not run** | — | 0 | passive proxy traffic alerts |

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._
### 1.2 Control coverage (MASVS v2.1.0)

| Control | Group | Status | Weaknesses | Findings | Evidence Rules |
|---|---|---|---|---|---|
| MASVS-STORAGE-1 | MASVS-STORAGE | `not_run` | 4/4 | 2 | `DYN-STORE-EXTERNAL`, `DYN-STORE-FILE-MODE`, `DYN-STORE-READBACK` (+19) |
| MASVS-STORAGE-2 | MASVS-STORAGE | `not_tested` | 14/15 | 1 | `KT-COMPANION-SECRET`, `NATIVE-SECRET`, `SECRET-ASSIGN` (+13) |
| MASVS-CRYPTO-1 | MASVS-CRYPTO | `not_tested` | 6/7 | 1 | `CRYPTO-ATTESTATION-CHALLENGE`, `CRYPTO-ECB`, `CRYPTO-HARDCODED-KEY` (+12) |
| MASVS-CRYPTO-2 | MASVS-CRYPTO | `not_tested` | 12/13 | 1 | `CRYPTO-DEVICE-LOCK-CHECK`, `CRYPTO-GCM-IV-REUSE`, `CRYPTO-LEGACY` (+13) |
| MASVS-AUTH-1 | MASVS-AUTH | `not_tested` | 2/3 | 0 | `AUTH-AUTOFILL-BLOCKED`, `AUTH-CREDENTIAL-AUTOFILL`, `DYN-AUTH-TOKEN` |
| MASVS-AUTH-2 | MASVS-AUTH | `not_run` | 4/4 | 0 | `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK`, `AUTH-BIOMETRIC-NO-CRYPTO`, `CRYPTO-BIOMETRIC-INVALIDATION` (+3) |
| MASVS-AUTH-3 | MASVS-AUTH | `not_tested` | 3/5 | 0 | — |
| MASVS-NETWORK-1 | MASVS-NETWORK | `not_tested` | 3/4 | 3 | `DYN-NET-CLEARTEXT`, `DYN-NET-OBS`, `DYN-WEB-OBS` (+17) |
| MASVS-NETWORK-2 | MASVS-NETWORK | `not_run` | 1/1 | 1 | `DYN-SSL-CUSTOM-TM`, `DYN-SSL-OBS`, `DYN-SSL-PINNING-ACTIVE` (+14) |
| MASVS-PLATFORM-1 | MASVS-PLATFORM | `not_tested` | 4/5 | 1 | `CHAIN-EXPORTED-PROVIDER-TRAVERSAL`, `DYN-CONTENT-RESOLVER`, `DYN-EXEC` (+10) |
| MASVS-PLATFORM-2 | MASVS-PLATFORM | `not_run` | 4/4 | 5 | `DYN-WEB-INTENT-REDIRECT`, `DYN-WEBVIEW`, `DYN-WEBVIEW-BRIDGE` (+17) |
| MASVS-PLATFORM-3 | MASVS-PLATFORM | `not_run` | 6/6 | 1 | `CHAIN-PENDINGINTENT-HIJACK`, `DYN-IPC-EXTRAS`, `DYN-IPC-PENDING` (+21) |
| MASVS-CODE-1 | MASVS-CODE | `partial` | 3/3 | 1 | `MANIFEST-SDK` |
| MASVS-CODE-2 | MASVS-CODE | `not_run` | 1/1 | 0 | `CODE-ENFORCED-UPDATE`, `DYN-CODE-ENFORCED-UPDATE` |
| MASVS-CODE-3 | MASVS-CODE | `not_tested` | 3/5 | 0 | `SCA-CVE` |
| MASVS-CODE-4 | MASVS-CODE | `not_run` | 7/7 | 0 | `CODE-DESERIALIZE`, `CODE-ZIP-SLIP`, `DYN-NATIVE-LOAD` (+10) |
| MASVS-RESILIENCE-1 | MASVS-RESILIENCE | `not_tested` | 3/4 | 1 | `DYN-DETECTOR`, `DYN-DETECTOR-VERDICT`, `DYN-RES-EMULATOR-DETECT` (+12) |
| MASVS-RESILIENCE-2 | MASVS-RESILIENCE | `partial` | 4/4 | 0 | `IPC-DYNAMIC-LOAD`, `NATIVE-JNI-EXPORT`, `RES-APP-INTEGRITY-CHECK` (+1) |
| MASVS-RESILIENCE-3 | MASVS-RESILIENCE | `not_tested` | 3/4 | 0 | `CODE-STRICTMODE-LEAK`, `DYN-RES-STRICTMODE`, `NATIVE-HARDENING-NOT-STRIPPED` (+2) |
| MASVS-RESILIENCE-4 | MASVS-RESILIENCE | `not_run` | 5/5 | 0 | `DYN-RES-DEBUGGER-DETECT`, `RES-DEBUGGER-DETECTION` |
| MASVS-PRIVACY-1 | MASVS-PRIVACY | `not_run` | 2/2 | 2 | `DYN-LOG-SENSITIVE`, `DYN-PRIV-CLIPBOARD`, `DYN-PRIV-CLIPBOARD-WRITE` (+9) |
| MASVS-PRIVACY-2 | MASVS-PRIVACY | `not_tested` | 3/5 | 0 | `DYN-PRIV-ANALYTICS`, `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-LOCATION` (+9) |
| MASVS-PRIVACY-3 | MASVS-PRIVACY | `not_tested` | 1/4 | 0 | — |
| MASVS-PRIVACY-4 | MASVS-PRIVACY | `not_tested` | 0/3 | 0 | — |

_Control coverage (24 controls, pessimistic roll-up): `not_tested`: 13, `not_run`: 9, `partial`: 2._

### 1.3 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-NO-PERM` | High | 4 | 4 |
| `SECRET-STRIPE-KEY` | Critical | 1 | 1 |
| `CRYPTO-ECB` | High | 1 | 1 |
| `MANIFEST-CLEARTEXT` | High | 1 | 1 |
| `MANIFEST-DEBUGGABLE` | High | 1 | 1 |
| `MANIFEST-NETSEC-CFG` | High | 1 | 1 |
| `NET-CLEARTEXT` | High | 1 | 1 |
| `CRYPTO-LEGACY` | Medium | 1 | 1 |
| `MANIFEST-ALLOWBACKUP` | Medium | 1 | 1 |
| `MANIFEST-DEEPLINK` | Medium | 1 | 1 |
| `STORE-EXTERNAL` | Medium | 1 | 1 |
| `MANIFEST-SDK` | Low | 1 | 1 |
| `MANIFEST-EXPORTED-COMPONENTS` | Informational | 1 | 1 |
| `MANIFEST-SIGNING-MODERN` | Informational | 1 | 1 |


## 2. Coverage by MASVS control

| Control | Findings | Worst severity | Result | Examples |
|---|---|---|---|---|
| MASVS-CODE-1 | 1 | Low | fail | Weak SDK levels or missing latest-platform protections |
| MASVS-CRYPTO-1 | 1 | High | fail | Weak cipher mode (ECB / no IV) |
| MASVS-CRYPTO-2 | 1 | Medium | fail | Legacy/deprecated cipher or hash |
| MASVS-NETWORK-1 | 3 | High | fail | Cleartext HTTP endpoint in code; android:usesCleartextTraffic=true; network_security_config weaknesses |
| MASVS-NETWORK-2 | 1 | Informational | info | No certificate pinning declared |
| MASVS-PLATFORM-1 | 1 | High | fail | Shell command execution from app code |
| MASVS-PLATFORM-2 | 5 | High | fail | Exported component inventory; Exported component without permission guard |
| MASVS-PLATFORM-3 | 1 | Medium | fail | Deep link / App Link handler on exported component |
| MASVS-PRIVACY-1 | 2 | Medium | fail | No FLAG_SECURE protection on activity; Sensitive data broadcast without permission |
| MASVS-RESILIENCE-1 | 1 | High | fail | Application declares android:debuggable=true |
| MASVS-STORAGE-1 | 2 | Medium | fail | External storage used for app data; android:allowBackup=true (data extractable via backup transport) |
| MASVS-STORAGE-2 | 1 | Critical | fail | Hardcoded Stripe live secret key |

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

- APK signed with modern signature schemes (v2/v3+) — APK is signed with modern signature schemes: v2 scheme (APK Signature Scheme v2), v3 scheme (APK Signature Scheme v3)

## 4. Findings

### 1. Hardcoded Stripe live secret key

- **ID:** SECRET-STRIPE-KEY
- **Severity:** Critical
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `res/values/strings.xml:3`
- **Evidence:** Hardcoded credential in resource file (Hardcoded Stripe live secret key); surface: resource
- **CWE:** CWE-798
- **Description:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Impact:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Remediation:** Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **Verification:** Confirm no sk_live_* tokens exist in decompiled code.
```text
<string name="api_key">[REDACTED]</string>
```

### 2. Application declares android:debuggable=true

- **ID:** MANIFEST-DEBUGGABLE
- **Severity:** High
- **MASVS:** MASVS-RESILIENCE-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** ``
- **Evidence:** android:debuggable="true"
- **CWE:** CWE-489
- **Description:** A debuggable APK can be attached to by any app holding DEBUG_APPLICATION and exposes run-as, JDWP and relaxed hardening.
- **Impact:** Trivial instrumentation with debuggers/Frida, relaxed self-integrity, and easier tampering.
- **Remediation:** Ensure release builds set android:debuggable=false (default) and ship minified/obfuscated release variants.
- **Verification:** `apktool d` decoded AndroidManifest.xml -> android:debuggable="true".

### 3. android:usesCleartextTraffic=true

- **ID:** MANIFEST-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** ``
- **Evidence:** android:usesCleartextTraffic="true"
- **CWE:** CWE-319
- **Description:** The app accepts plaintext HTTP for all destinations, exposing traffic to on-path interception.
- **Impact:** Session cookies, tokens and PII readable on hostile networks; credential capture.
- **Remediation:** Set usesCleartextTraffic=false and use a network_security_config with per-domain exceptions.
- **Verification:** Decoded AndroidManifest.xml carries android:usesCleartextTraffic="true".

### 4. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** service .SyncService is exported and declares no android:permission [runtime call: com.secaudit.fixture.obfuscated.SyncService]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported service reachable by any third-party app without permission guard)

### 5. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** provider .LeakyProvider is exported and declares no android:permission [runtime call: com.secaudit.fixture.obfuscated.LeakyProvider]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported provider reachable by any third-party app without permission guard)

### 6. network_security_config weaknesses

- **ID:** MANIFEST-NETSEC-CFG
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** `apktool/res/xml/network_security_config.xml`
- **Evidence:** base-config cleartextTrafficPermitted=true (apktool/res/xml/network_security_config.xml); domain-config cleartextTrafficPermitted=true (apktool/res/xml/network_security_config.xml); trusts user-installed CAs (apktool/res/xml/network_security_config.xml)
- **CWE:** CWE-16
- **Description:** Cleartext domains, user-trust anchors, or missing certificate pinning in the app's network security config. Sections the platform honours only in debuggable builds (debug-overrides and the user trust anchors they add) are downgraded to info on release-signed builds, where they are inert.
- **Impact:** Some or all traffic remains interceptable despite a modern TLS configuration.
- **Remediation:** cleartextTrafficPermitted=false globally, pin-set for critical hosts, and no user-trust anchors.
- **Verification:** decoded res/xml/network_security_config*.xml

### 7. Cleartext HTTP endpoint in code

- **ID:** NET-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** likely
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:81`
- **Evidence:** 1 occurrence(s) in smali; impact: Plain HTTP exposes traffic to interception on hostile networks. [runtime call: callApi]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:81`
- **CWE:** CWE-319
- **Description:** Plain HTTP exposes traffic to interception on hostile networks.
- **Impact:** Plain HTTP exposes traffic to interception on hostile networks.
- **Remediation:** Replace http:// endpoints with https:// and remove cleartext exceptions from network_security_config.
- **Verification:** Search sources for http:// literals and confirm network_security_config permits cleartext only where unavoidable.
```text
const-string v1, "http://api.sec-fixture.test/v1/balance"
```

### 8. Weak cipher mode (ECB / no IV)

- **ID:** CRYPTO-ECB
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** likely
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:138`
- **Evidence:** 1 occurrence(s) in smali; impact: ECB leaks plaintext structure; identical blocks map to identical ciphertext. [runtime call: encryptEcb]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:138`
- **CWE:** CWE-327
- **Description:** ECB leaks plaintext structure; identical blocks map to identical ciphertext.
- **Impact:** ECB leaks plaintext structure; identical blocks map to identical ciphertext.
- **Remediation:** Use an authenticated cipher mode such as AES/GCM/NoPadding with a fresh random IV/nonce per message.
- **Verification:** Confirm Cipher.getInstance no longer requests */ECB/* and that each encryption call passes a fresh IvParameterSpec/GCMParameterSpec.
```text
const-string v0, "AES/ECB/PKCS5Padding"
```

### 9. android:allowBackup=true (data extractable via backup transport)

- **ID:** MANIFEST-ALLOWBACKUP
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** ``
- **Evidence:** android:allowBackup="true"
- **CWE:** CWE-530
- **Description:** Backup-enabled apps can have their private data exported by a malicious backup transport on the device.
- **Impact:** Extraction of tokens/sessions from app storage without root.
- **Remediation:** Set android:allowBackup=false, or restrict it with androidx.androidx backup rules; exclude sensitive files explicitly.
- **Verification:** Decoded AndroidManifest.xml carries android:allowBackup="true".

### 10. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity .SecretActivity is exported and declares no android:permission [runtime call: com.secaudit.fixture.obfuscated.SecretActivity]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard)

### 11. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** receiver .BootReceiver is exported and declares no android:permission [runtime call: com.secaudit.fixture.obfuscated.BootReceiver]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported receiver reachable by any third-party app without permission guard)

### 12. Deep link / App Link handler on exported component

- **ID:** MANIFEST-DEEPLINK
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-3
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** .MainActivity <- secureaudit://login
- **CWE:** CWE-939
- **Description:** URL schemes handled by exported components are attacker-reachable from a browser or another app.
- **Impact:** Parameter tampering, open redirect, forced WebView loads, prompt-injection into loaded content.
- **Remediation:** Validate origin of the caller (Android App Links with autoVerify), whitelist hosts and sanitize every parameter.
- **Verification:** Decoded AndroidManifest.xml <intent-filter> with <data android:scheme>.
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard)

### 13. Legacy/deprecated cipher or hash

- **ID:** CRYPTO-LEGACY
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** likely
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:377`
- **Evidence:** 1 occurrence(s) in smali; impact: MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info. [runtime call: legacyDigest]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:377`
- **CWE:** CWE-327
- **Description:** MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.
- **Impact:** MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.
- **Remediation:** Replace MD5/SHA-1 and DES/RC4-family primitives with SHA-256+ or AES/GCM as appropriate for the use case.
- **Verification:** Search decompiled sources for MessageDigest.getInstance("MD5"/"SHA-1") and DES-family Cipher instances.
```text
const-string v0, "MD5"
```

### 14. External storage used for app data

- **ID:** STORE-EXTERNAL
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** likely
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:568`
- **Evidence:** 1 occurrence(s) in smali; impact: Files on shared external storage are readable by other apps with storage permissions. [runtime call: storeExternalImage]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:568`
- **CWE:** CWE-522
- **Description:** Files on shared external storage are readable by other apps with storage permissions.
- **Impact:** Files on shared external storage are readable by other apps with storage permissions.
- **Remediation:** Keep app data in app-private storage or getExternalFilesDir with scoped storage; never write sensitive data to world-readable external storage.
- **Verification:** Check FileOutputStream/getExternalStorageDirectory usage for sensitive paths and permissions.
```text
invoke-static {}, Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;
```

### 15. Weak SDK levels or missing latest-platform protections

- **ID:** MANIFEST-SDK
- **Severity:** Low
- **MASVS:** MASVS-CODE-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** ``
- **Evidence:** targetSdkVersion=30
- **CWE:** CWE-1104
- **Description:** minSdk/targetSdk levels that leave the app on outdated platform hardening.
- **Impact:** Legacy permission model, cleartext defaults, and unpatched platform behaviors.
- **Remediation:** Raise targetSdk to a current level and retire support for legacy Android versions.
- **Verification:** Decoded AndroidManifest.xml uses-sdk.

### 16. Exported component inventory

- **ID:** MANIFEST-EXPORTED-COMPONENTS
- **Severity:** Informational
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity:.MainActivity(launcher-exempt); activity:.SecretActivity; service:.SyncService; receiver:.BootReceiver; provider:.LeakyProvider
- **CWE:** CWE-926
- **Description:** Full inventory of exported components and whether they are permission-guarded or launcher-exempt.
- **Impact:** Inventory finding for triage of the dynamic component-probing stage.
- **Remediation:** Review each entry and confirm it is intentional.
- **Verification:** Decoded AndroidManifest.xml export analysis.
- **Reachability:** `any_app` — (5 any app; 0 unresolved edge(s))

### 17. APK signed with modern signature schemes (v2/v3+)

- **ID:** MANIFEST-SIGNING-MODERN
- **Severity:** Informational
- **MASVS:** MASVS-RESILIENCE-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** `APK signature`
- **Evidence:** APK is signed with modern signature schemes: v2 scheme (APK Signature Scheme v2), v3 scheme (APK Signature Scheme v3)
- **CWE:** CWE-345
- **Description:** The APK is signed with modern APK Signature Scheme v2/v3, protecting both archive contents and ZIP metadata against modification.
- **Impact:** Positive control: APK is protected by full-archive cryptographic signing schemes against tampering and Janus attacks.
- **Remediation:** Maintain modern APK signature scheme v2 and v3/v4 signing in build and release pipelines.
- **Verification:** Run `apksigner verify --verbose <apk>` and confirm v2/v3/v4 schemes are verified.



### Component Reachability & WebView Trust Boundaries

| Component | Type | Exported | Guard / Permission | Reachability | Entry Points / Extras |
|---|---|---|---|---|---|
| `.BootReceiver` | receiver | yes | none | `any_app` | android.intent.action.BOOT_COMPLETED |
| `.LeakyProvider` | provider | yes | none | `any_app` | content://com.secaudit.fixture.leaky |
| `.MainActivity` | activity | yes | none | `any_app` | secureaudit://login, android.intent.action.VIEW |
| `.SecretActivity` | activity | yes | none | `any_app` | — |
| `.SyncService` | service | yes | none | `any_app` | — |

- **Graph summary:** 5 component(s), 5 exported, 0 unresolved edge(s).

## 5. Methodology

1. Inventory: certificate + manifest metadata (`audit inventory`).
2. Static: apktool decode + jadx decompile + MASVS-aligned rule scan.
3. Native: ASCII strings of bundled `lib/<abi>/*.so` for endpoints and secrets.
4. Dependency scan: OWASP dependency-check against bundled libraries.
5. Static cross-check: MobSF rule engine (Docker, REST API).
6. Dynamic: Frida hooks on a local emulator — crypto, storage, network, TLS
   trust, WebView, IPC, logging.
7. Proxy: ZAP in **passive** mode only; no active scanning of third parties.
   Observation scope: **observed hosts** — every host contacted by the app under test on the authorised device/emulator, not a pre-declared target list.
8. Binary/SDK triage (optional plugin): APKiD invoked strictly via subprocess
   (`apkid -j`) when installed and enabled (`analyzers.apkid.enabled`);
   GPL-3.0-or-later / Commercial dual-license (rules are not bundled or imported).

## 6. Limitations

- Client-side assessment: server-side behaviour was not attacked or probed.
- Native libraries (`.so`) and non-Java frameworks (Flutter/React Native)
  yield partial coverage.
- Runtime testing was performed with test accounts owned by the operator.
- Static coverage limitation: jadx produced no Java sources; fell back to smali scan.

## Software Bill of Materials (SBOM)

SCA stage was not run; bundled library inventory not assessed.

## Appendix B — Analyst triage (unverified leads)

**Count:** 4

_Potential findings represent heuristic leads that carry reduced weight (0.35) in the risk score and cannot gate the build._

### 1. Shell command execution from app code

- **ID:** IPC-EXEC
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-1
- **Confidence:** potential
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:485`
- **Evidence:** 1 occurrence(s) in smali; impact: Runtime.exec / ProcessBuilder shells out from the app; review arguments for attacker-controlled input. [runtime call: runRootCheck]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:485`
- **CWE:** CWE-78
- **Description:** Runtime.exec / ProcessBuilder shells out from the app; review arguments for attacker-controlled input.
- **Impact:** Runtime.exec / ProcessBuilder shells out from the app; review arguments for attacker-controlled input.
- **Remediation:** Avoid Runtime.exec/ProcessBuilder where possible; if required, use fixed commands with allowlisted arguments and no user input.
- **Verification:** Review every Runtime/ProcessBuilder call for attacker-controlled command or argument construction.
```text
invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec([Ljava/lang/String;)Ljava/lang/Process;
```

### 2. Sensitive data broadcast without permission

- **ID:** PRIV-BROADCAST
- **Severity:** Medium
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Source:** static
- **Location:** `smali/com/secaudit/fixture/VulnApp.smali:65`
- **Evidence:** 1 occurrence(s) in smali; impact: Unprotected broadcasts are visible to any receiver-declaring app. [runtime call: broadcastToken]
**More:** `smali/com/secaudit/fixture/VulnApp.smali:65`
- **CWE:** CWE-927
- **Description:** Unprotected broadcasts are visible to any receiver-declaring app.
- **Impact:** Unprotected broadcasts are visible to any receiver-declaring app.
- **Remediation:** Use LocalBroadcastManager or protect sendBroadcast with a signature permission and validate extras; avoid broadcasting sensitive data.
- **Verification:** List sendBroadcast* call sites and confirm receiver permissions/scope.
```text
invoke-virtual {p1, v0}, Landroid/content/Context;->sendBroadcast(Landroid/content/Intent;)V
```

### 3. No certificate pinning declared

- **ID:** MANIFEST-NO-PINNING
- **Severity:** Informational
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** potential
- **Source:** static
- **Location:** ``
- **Evidence:** no pin-set in network_security_config and no CertificatePinner in code
- **CWE:** CWE-295
- **Description:** No pin-set / CertificatePinner evidence found in config or code.
- **Impact:** TLS interception with any CA cert would succeed where the client trusts it.
- **Remediation:** Pin public keys for high-value hosts (with a backup pin) using the standard OkHttp CertificatePinner or network_security_config pin-set.
- **Verification:** Absence of pin-set in res/xml/*.xml and CertificatePinner in decompiled code.

### 4. No FLAG_SECURE protection on activity

- **ID:** MANIFEST-FLAG-SECURE
- **Severity:** Informational
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Source:** static
- **Location:** ``
- **Evidence:** no FLAG_SECURE in decompiled sources; sensitive activities without screen-capture protection: .SecretActivity
- **CWE:** CWE-200
- **Description:** No window FLAG_SECURE usage found in code.
- **Impact:** Screenshots and screen-recording of sensitive screens are possible.
- **Remediation:** Call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) on screens rendering credentials or financial data.
- **Verification:** Absence of FLAG_SECURE in decompiled sources.

