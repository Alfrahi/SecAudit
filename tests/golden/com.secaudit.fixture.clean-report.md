# Security Assessment Report — com.secaudit.fixture.clean

**Target:** com.secaudit.fixture.clean ()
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
| Informational | 4 |
| Heuristic leads (Appendix B) | 1 |

**Risk score: 100/100** — no material findings

### 1.1 Stage coverage

| Stage | Result | Age | Findings | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 5 | code, manifest, resource and native .so rules |
| sca | **not run** | — | 0 | bundled library CVEs |
| mobsf | **not run** | — | 0 | second static engine cross-check |
| dynamic | **not run** | — | 0 | runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location) |
| zap | **not run** | — | 0 | passive proxy traffic alerts |

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._
### 1.2 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-COMPONENTS` | Informational | 1 | 1 |
| `MANIFEST-PINNING` | Informational | 1 | 1 |
| `MANIFEST-SIGNING-MODERN` | Informational | 1 | 1 |
| `SECRET-GOOGLE-API` | Informational | 1 | 1 |


## 2. Coverage by MASVS control

| Control | Findings | Worst severity | Result | Examples |
|---|---|---|---|---|
| MASVS-CRYPTO-1 | 1 | Informational | info | Symmetric cipher used without an IV |
| MASVS-NETWORK-2 | 0 | Informational | positive | — |
| MASVS-PLATFORM-2 | 1 | Informational | info | Exported component inventory |
| MASVS-RESILIENCE-1 | 0 | Informational | positive | — |
| MASVS-STORAGE-2 | 0 | Informational | positive | — |

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `EncryptedSharedPreferences` in use)._

## 3. Positive controls / public configuration

- Certificate pinning configured in network_security_config — api.example.com
- APK signed with modern signature schemes (v2/v3+) — APK is signed with modern signature schemes: v1 (JAR), v2+ (APK Sig Block)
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
- **Evidence:** APK is signed with modern signature schemes: v1 (JAR), v2+ (APK Sig Block)
- **CWE:** CWE-345
- **Description:** The APK is signed with modern APK Signature Scheme v2/v3, protecting both archive contents and ZIP metadata against modification.
- **Impact:** Positive control: APK is protected by full-archive cryptographic signing schemes against tampering and Janus attacks.
- **Remediation:** Maintain modern APK signature scheme v2 and v3/v4 signing in build and release pipelines.
- **Verification:** Run `apksigner verify --verbose <apk>` and confirm v2/v3/v4 schemes are verified.

### 4. Hardcoded Google API key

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
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
**More:** `com/secaudit/fixture/clean/MainActivity.java:74`
- **CWE:** CWE-329
- **Description:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Impact:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Remediation:** Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.
- **Verification:** Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
```

