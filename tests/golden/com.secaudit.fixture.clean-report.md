# Security Assessment Report — com.secaudit.fixture.clean

**Target:** com.secaudit.fixture.clean (1.0)
**APK:** `apks/sec-fixture-clean.apk`
**SHA-256:** `22eee1124d4d656cc1dda6505415cf05f5946855ae4319305524ff7e9a78b834`
**Assessed:** 2026-01-01T00:00:00+0000
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

**Engagement:** Local Services Android App Audit

_Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 1 potential lead(s) are itemised in Appendix B and cannot gate the build._

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 5 |
| Heuristic leads (Appendix B) | 1 |

**Risk score: 100/100** — no material findings

### 1.1 Stage coverage

| Stage | Result | Age | Findings | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 6 | code, manifest, resource and native .so rules |
| sca | **not run** | — | 0 | bundled library CVEs |
| mobsf | **not run** | — | 0 | second static engine cross-check |
| dynamic | **not run** | — | 0 | runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location) |
| zap | **not run** | — | 0 | passive proxy traffic alerts |

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._
### 1.2 Control coverage (MASVS v2.1.0)

| Control | Group | Status | Weaknesses | Findings | Evidence Rules |
|---|---|---|---|---|---|
| MASVS-STORAGE-1 | MASVS-STORAGE | `not_run` | 4/4 | 0 | `DYN-STORE-EXTERNAL`, `DYN-STORE-FILE-MODE`, `DYN-STORE-READBACK` (+19) |
| MASVS-STORAGE-2 | MASVS-STORAGE | `not_tested` | 14/15 | 0 | `KT-COMPANION-SECRET`, `NATIVE-SECRET`, `SECRET-ASSIGN` (+13) |
| MASVS-CRYPTO-1 | MASVS-CRYPTO | `not_tested` | 6/7 | 1 | `CRYPTO-ATTESTATION-CHALLENGE`, `CRYPTO-ECB`, `CRYPTO-HARDCODED-KEY` (+12) |
| MASVS-CRYPTO-2 | MASVS-CRYPTO | `not_tested` | 12/13 | 0 | `CRYPTO-DEVICE-LOCK-CHECK`, `CRYPTO-GCM-IV-REUSE`, `CRYPTO-LEGACY` (+13) |
| MASVS-AUTH-1 | MASVS-AUTH | `not_tested` | 2/3 | 0 | `AUTH-AUTOFILL-BLOCKED`, `AUTH-CREDENTIAL-AUTOFILL`, `DYN-AUTH-TOKEN` |
| MASVS-AUTH-2 | MASVS-AUTH | `not_run` | 4/4 | 0 | `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK`, `AUTH-BIOMETRIC-NO-CRYPTO`, `CRYPTO-BIOMETRIC-INVALIDATION` (+3) |
| MASVS-AUTH-3 | MASVS-AUTH | `not_tested` | 3/5 | 0 | — |
| MASVS-NETWORK-1 | MASVS-NETWORK | `not_tested` | 3/4 | 0 | `DYN-NET-CLEARTEXT`, `DYN-NET-OBS`, `DYN-WEB-OBS` (+17) |
| MASVS-NETWORK-2 | MASVS-NETWORK | `not_run` | 1/1 | 0 | `DYN-SSL-CUSTOM-TM`, `DYN-SSL-OBS`, `DYN-SSL-PINNING-ACTIVE` (+14) |
| MASVS-PLATFORM-1 | MASVS-PLATFORM | `not_tested` | 4/5 | 0 | `CHAIN-EXPORTED-PROVIDER-TRAVERSAL`, `DYN-CONTENT-RESOLVER`, `DYN-EXEC` (+10) |
| MASVS-PLATFORM-2 | MASVS-PLATFORM | `not_run` | 4/4 | 1 | `DYN-WEB-INTENT-REDIRECT`, `DYN-WEBVIEW`, `DYN-WEBVIEW-BRIDGE` (+17) |
| MASVS-PLATFORM-3 | MASVS-PLATFORM | `not_run` | 6/6 | 0 | `CHAIN-PENDINGINTENT-HIJACK`, `DYN-IPC-EXTRAS`, `DYN-IPC-PENDING` (+21) |
| MASVS-CODE-1 | MASVS-CODE | `tested_no_finding` | 3/3 | 0 | `MANIFEST-SDK` |
| MASVS-CODE-2 | MASVS-CODE | `not_run` | 1/1 | 0 | `CODE-ENFORCED-UPDATE`, `DYN-CODE-ENFORCED-UPDATE` |
| MASVS-CODE-3 | MASVS-CODE | `not_tested` | 3/5 | 0 | `SCA-CVE` |
| MASVS-CODE-4 | MASVS-CODE | `not_run` | 7/7 | 0 | `CODE-DESERIALIZE`, `CODE-ZIP-SLIP`, `DYN-NATIVE-LOAD` (+10) |
| MASVS-RESILIENCE-1 | MASVS-RESILIENCE | `not_tested` | 3/4 | 0 | `DYN-DETECTOR`, `DYN-DETECTOR-VERDICT`, `DYN-RES-EMULATOR-DETECT` (+12) |
| MASVS-RESILIENCE-2 | MASVS-RESILIENCE | `partial` | 4/4 | 0 | `IPC-DYNAMIC-LOAD`, `NATIVE-JNI-EXPORT`, `RES-APP-INTEGRITY-CHECK` (+1) |
| MASVS-RESILIENCE-3 | MASVS-RESILIENCE | `not_tested` | 3/4 | 0 | `CODE-STRICTMODE-LEAK`, `DYN-RES-STRICTMODE`, `NATIVE-HARDENING-NOT-STRIPPED` (+2) |
| MASVS-RESILIENCE-4 | MASVS-RESILIENCE | `not_run` | 5/5 | 0 | `DYN-RES-DEBUGGER-DETECT`, `RES-DEBUGGER-DETECTION` |
| MASVS-PRIVACY-1 | MASVS-PRIVACY | `not_run` | 2/2 | 0 | `DYN-LOG-SENSITIVE`, `DYN-PRIV-CLIPBOARD`, `DYN-PRIV-CLIPBOARD-WRITE` (+9) |
| MASVS-PRIVACY-2 | MASVS-PRIVACY | `not_tested` | 3/5 | 0 | `DYN-PRIV-ANALYTICS`, `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-LOCATION` (+9) |
| MASVS-PRIVACY-3 | MASVS-PRIVACY | `not_tested` | 1/4 | 0 | — |
| MASVS-PRIVACY-4 | MASVS-PRIVACY | `not_tested` | 0/3 | 0 | — |

_Control coverage (24 controls, pessimistic roll-up): `not_tested`: 13, `not_run`: 9, `partial`: 1, `tested_no_finding`: 1._

### 1.3 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-COMPONENTS` | Informational | 1 | 1 |
| `MANIFEST-PINNING` | Informational | 1 | 1 |
| `MANIFEST-SIGNING-MODERN` | Informational | 1 | 1 |
| `PLAT-SCREEN-PROTECTION` | Informational | 1 | 1 |
| `SECRET-GOOGLE-API` | Informational | 1 | 1 |


## 2. Coverage by MASVS control

| Control | Findings | Worst severity | Result | Examples |
|---|---|---|---|---|
| MASVS-CRYPTO-1 | 1 | Informational | info | Symmetric cipher used without an IV |
| MASVS-NETWORK-2 | 0 | Informational | positive | — |
| MASVS-PLATFORM-2 | 1 | Informational | info | Exported component inventory |
| MASVS-PRIVACY-1 | 0 | Informational | positive | — |
| MASVS-RESILIENCE-1 | 0 | Informational | positive | — |
| MASVS-STORAGE-2 | 0 | Informational | positive | — |

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

- Certificate pinning configured in network_security_config — api.example.com
- APK signed with modern signature schemes (v2/v3+) — APK is signed with modern signature schemes: v2 scheme (APK Signature Scheme v2), v3 scheme (APK Signature Scheme v3)
- Screen capture and recents snapshot protection enabled — 1 occurrence(s) across 1 file(s); impact: Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface.
- Hardcoded Google API key — Hardcoded public_client_key in resource file (Google API key; public client key, verify restrictions in Google Cloud Console); surface: resource

## 4. Findings

### 1. Exported component inventory

- **ID:** MANIFEST-EXPORTED-COMPONENTS
- **Severity:** Informational
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity:.MainActivity(launcher-exempt)
- **CWE:** CWE-926
- **Description:** Full inventory of exported components and whether they are permission-guarded or launcher-exempt.
- **Impact:** Inventory finding for triage of the dynamic component-probing stage.
- **Remediation:** Review each entry and confirm it is intentional.
- **Verification:** Decoded AndroidManifest.xml export analysis.
- **Reachability:** `launcher` — (1 internal, 1 launcher; 0 unresolved edge(s))

### 2. Certificate pinning configured in network_security_config

- **ID:** MANIFEST-PINNING
- **Severity:** Informational
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `res/xml/`
- **Evidence:** api.example.com
- **CWE:** CWE-295
- **Description:** At least one <domain-config> declares a <pin-set> with certificate pins, binding the app to specific CAs or keys.
- **Impact:** Positive control: pinning raises the bar for on-path interception on pinned hosts. Note pins carry an expiration date that must be maintained.
- **Remediation:** No action - this is a strength. Keep pin sets and their expiration dates maintained, and ship a backup pin.
- **Verification:** Decoded res/xml/network_security_config.xml contains a <pin-set> under the relevant <domain-config>.

### 3. APK signed with modern signature schemes (v2/v3+)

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

### 4. Screen capture and recents snapshot protection enabled

- **ID:** PLAT-SCREEN-PROTECTION
- **Severity:** Informational
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** `com/secaudit/fixture/clean/MainActivity.java:84`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface. [runtime call: onCreate]
**More:** `com/secaudit/fixture/clean/MainActivity.java:84`
- **CWE:** CWE-200
- **Description:** Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface.
- **Impact:** Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface.
- **Remediation:** Maintain FLAG_SECURE, setRecentsScreenshotEnabled(false), and SecureFlagPolicy.SecureOn across all authentication, payment, and secret screens.
- **Verification:** Confirm sensitive activities and dialogs retain FLAG_SECURE / setRecentsScreenshotEnabled(false) and test task switcher thumbnails.
```text
getWindow().setFlags(8192, 8192);
```

### 5. Hardcoded Google API key

- **ID:** SECRET-GOOGLE-API
- **Severity:** Informational
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** likely
- **Source:** static
- **Location:** `res/values/strings.xml:4`
- **Evidence:** Hardcoded public_client_key in resource file (Google API key; public client key, verify restrictions in Google Cloud Console); surface: resource
- **CWE:** CWE-798
- **Description:** Hardcoded Google API key found in source code; public client key, verify restrictions in Google Cloud Console.
- **Impact:** Hardcoded Google API key found in source code; public client key, verify restrictions in Google Cloud Console.
- **Remediation:** Restrict the Google API key in Google Cloud Console by Android package name and SHA-1 signing certificate fingerprint.
- **Verification:** Check Google Cloud Console credentials page to ensure application and API restrictions are active.
```text
<string name="google_api_key">[REDACTED]</string>
```



### Component Reachability & WebView Trust Boundaries

| Component | Type | Exported | Guard / Permission | Reachability | Entry Points / Extras |
|---|---|---|---|---|---|
| `.MainActivity` | activity | yes | none | `launcher` | — |
| `.CleanService` | service | no | none | `internal` | — |

- **Graph summary:** 2 component(s), 1 exported, 0 unresolved edge(s).

#### WebView Trust-Boundary Model

| Class | Verdict | Content Origins | Bridge / Settings |
|---|---|---|---|
| `com.secaudit.fixture.clean.MainActivity` | `clean_disabled` | none statically observed | js=false |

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

## Software Bill of Materials (SBOM)

SCA stage was not run; bundled library inventory not assessed.

## Appendix B — Analyst triage (unverified leads)

**Count:** 1

_Potential findings represent heuristic leads that carry reduced weight (0.35) in the risk score and cannot gate the build._

### 1. Symmetric cipher used without an IV

- **ID:** CRYPTO-NOIV
- **Severity:** Informational
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/clean/MainActivity.java:74`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec. [runtime call: encryptWithKeystore]
**More:** `com/secaudit/fixture/clean/MainActivity.java:74`
- **CWE:** CWE-329
- **Description:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Impact:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Remediation:** Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.
- **Verification:** Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
```

