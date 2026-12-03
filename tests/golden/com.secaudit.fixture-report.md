# Security Assessment Report — com.secaudit.fixture

**Target:** com.secaudit.fixture (1.0)
**APK:** `apks/sec-fixture-vuln.apk`
**SHA-256:** `5003437ec217ff43e6ceb837a8e396b35f9862898d64ccdc1cceb4df41e7c301`
**Assessed:** 2026-01-01T00:00:00+0000
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

**Engagement:** Local Services Android App Audit

_Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 12 potential lead(s) are itemised in Appendix B and cannot gate the build._

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 5 |
| High | 12 |
| Medium | 7 |
| Low | 1 |
| Informational | 2 |
| Heuristic leads (Appendix B) | 12 |

**Risk score: 5/100** — critical

### 1.1 Stage coverage

| Stage | Result | Age | Findings | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 39 | code, manifest, resource and native .so rules |
| sca | **not run** | — | 0 | bundled library CVEs |
| mobsf | **not run** | — | 0 | second static engine cross-check |
| dynamic | **not run** | — | 0 | runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location) |
| zap | **not run** | — | 0 | passive proxy traffic alerts |

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._
### 1.2 Control coverage (MASVS v2.1.0)

| Control | Group | Status | Weaknesses | Findings | Evidence Rules |
|---|---|---|---|---|---|
| MASVS-STORAGE-1 | MASVS-STORAGE | `not_run` | 4/4 | 3 | `DYN-STORE-EXTERNAL`, `DYN-STORE-FILE-MODE`, `DYN-STORE-READBACK` (+19) |
| MASVS-STORAGE-2 | MASVS-STORAGE | `not_tested` | 14/15 | 4 | `KT-COMPANION-SECRET`, `NATIVE-SECRET`, `SECRET-ASSIGN` (+13) |
| MASVS-CRYPTO-1 | MASVS-CRYPTO | `not_tested` | 6/7 | 4 | `CRYPTO-ATTESTATION-CHALLENGE`, `CRYPTO-ECB`, `CRYPTO-HARDCODED-KEY` (+12) |
| MASVS-CRYPTO-2 | MASVS-CRYPTO | `not_tested` | 12/13 | 2 | `CRYPTO-DEVICE-LOCK-CHECK`, `CRYPTO-GCM-IV-REUSE`, `CRYPTO-LEGACY` (+13) |
| MASVS-AUTH-1 | MASVS-AUTH | `not_tested` | 2/3 | 0 | `AUTH-AUTOFILL-BLOCKED`, `AUTH-CREDENTIAL-AUTOFILL`, `DYN-AUTH-TOKEN` |
| MASVS-AUTH-2 | MASVS-AUTH | `not_run` | 4/4 | 0 | `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK`, `AUTH-BIOMETRIC-NO-CRYPTO`, `CRYPTO-BIOMETRIC-INVALIDATION` (+3) |
| MASVS-AUTH-3 | MASVS-AUTH | `not_tested` | 3/5 | 0 | — |
| MASVS-NETWORK-1 | MASVS-NETWORK | `not_tested` | 3/4 | 3 | `DYN-NET-CLEARTEXT`, `DYN-NET-OBS`, `DYN-WEB-OBS` (+17) |
| MASVS-NETWORK-2 | MASVS-NETWORK | `not_run` | 1/1 | 3 | `DYN-SSL-CUSTOM-TM`, `DYN-SSL-OBS`, `DYN-SSL-PINNING-ACTIVE` (+14) |
| MASVS-PLATFORM-1 | MASVS-PLATFORM | `not_tested` | 4/5 | 1 | `CHAIN-EXPORTED-PROVIDER-TRAVERSAL`, `DYN-CONTENT-RESOLVER`, `DYN-EXEC` (+10) |
| MASVS-PLATFORM-2 | MASVS-PLATFORM | `not_run` | 4/4 | 9 | `DYN-WEB-INTENT-REDIRECT`, `DYN-WEBVIEW`, `DYN-WEBVIEW-BRIDGE` (+17) |
| MASVS-PLATFORM-3 | MASVS-PLATFORM | `not_run` | 6/6 | 3 | `CHAIN-PENDINGINTENT-HIJACK`, `DYN-IPC-EXTRAS`, `DYN-IPC-PENDING` (+21) |
| MASVS-CODE-1 | MASVS-CODE | `partial` | 3/3 | 1 | `MANIFEST-SDK` |
| MASVS-CODE-2 | MASVS-CODE | `not_run` | 1/1 | 0 | `CODE-ENFORCED-UPDATE`, `DYN-CODE-ENFORCED-UPDATE` |
| MASVS-CODE-3 | MASVS-CODE | `not_tested` | 3/5 | 0 | `SCA-CVE` |
| MASVS-CODE-4 | MASVS-CODE | `not_run` | 7/7 | 0 | `CODE-DESERIALIZE`, `CODE-ZIP-SLIP`, `DYN-NATIVE-LOAD` (+10) |
| MASVS-RESILIENCE-1 | MASVS-RESILIENCE | `not_tested` | 3/4 | 1 | `DYN-DETECTOR`, `DYN-DETECTOR-VERDICT`, `DYN-RES-EMULATOR-DETECT` (+12) |
| MASVS-RESILIENCE-2 | MASVS-RESILIENCE | `partial` | 4/4 | 1 | `IPC-DYNAMIC-LOAD`, `NATIVE-JNI-EXPORT`, `RES-APP-INTEGRITY-CHECK` (+1) |
| MASVS-RESILIENCE-3 | MASVS-RESILIENCE | `not_tested` | 3/4 | 0 | `CODE-STRICTMODE-LEAK`, `DYN-RES-STRICTMODE`, `NATIVE-HARDENING-NOT-STRIPPED` (+2) |
| MASVS-RESILIENCE-4 | MASVS-RESILIENCE | `not_run` | 5/5 | 0 | `DYN-RES-DEBUGGER-DETECT`, `RES-DEBUGGER-DETECTION` |
| MASVS-PRIVACY-1 | MASVS-PRIVACY | `not_run` | 2/2 | 3 | `DYN-LOG-SENSITIVE`, `DYN-PRIV-CLIPBOARD`, `DYN-PRIV-CLIPBOARD-WRITE` (+9) |
| MASVS-PRIVACY-2 | MASVS-PRIVACY | `not_tested` | 3/5 | 0 | `DYN-PRIV-ANALYTICS`, `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-LOCATION` (+9) |
| MASVS-PRIVACY-3 | MASVS-PRIVACY | `not_tested` | 1/4 | 0 | — |
| MASVS-PRIVACY-4 | MASVS-PRIVACY | `not_tested` | 0/3 | 0 | — |

_Control coverage (24 controls, pessimistic roll-up): `not_tested`: 13, `not_run`: 9, `partial`: 2._

### 1.3 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-NO-PERM` | High | 4 | 4 |
| `STORE-PLAINTEXT` | Medium | 1 | 4 |
| `CRYPTO-HARDCODED-KEY` | Critical | 1 | 3 |
| `SECRET-STRIPE-KEY` | Critical | 2 | 2 |
| `IPC-DYNAMIC-LOAD` | High | 1 | 2 |
| `SECRET-JWT-TOKEN` | High | 1 | 2 |
| `WEB-FILE-ACCESS` | High | 1 | 2 |
| `NET-TRUST-ALL` | Critical | 1 | 1 |
| `WEB-SSL-ERROR` | Critical | 1 | 1 |
| `CRYPTO-ECB` | High | 1 | 1 |
| `MANIFEST-CLEARTEXT` | High | 1 | 1 |
| `MANIFEST-DEBUGGABLE` | High | 1 | 1 |
| `MANIFEST-NETSEC-CFG` | High | 1 | 1 |
| `NET-CLEARTEXT` | High | 1 | 1 |
| `WEB-JS-BRIDGE` | High | 1 | 1 |
| `WEB-UNIVERSAL-FILE-ACCESS` | High | 1 | 1 |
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
| MASVS-CRYPTO-1 | 4 | Critical | fail | Hardcoded symmetric key in code; Key material stored outside Android Keystore; Symmetric cipher used without an IV |
| MASVS-CRYPTO-2 | 2 | High | fail | Hardcoded IV / salt in crypto setup; Legacy/deprecated cipher or hash |
| MASVS-NETWORK-1 | 3 | High | fail | Cleartext HTTP endpoint in code; android:usesCleartextTraffic=true; network_security_config weaknesses |
| MASVS-NETWORK-2 | 3 | Critical | fail | No certificate pinning declared; TLS trust manager accepts any certificate; WebView proceeds through TLS errors |
| MASVS-PLATFORM-1 | 1 | High | fail | Runtime command execution |
| MASVS-PLATFORM-2 | 9 | High | fail | Exported component inventory; Exported component without permission guard; JavaScript bridge exposed to WebView |
| MASVS-PLATFORM-3 | 3 | Medium | fail | Deep link / App Link handler on exported component; Task hijacking exposure (taskAffinity/launchMode/reparenting); Untrusted Intent extra consumed without validation |
| MASVS-PRIVACY-1 | 3 | Medium | fail | No FLAG_SECURE protection on activity; Possibly sensitive data written to logcat; Sensitive data broadcast without permission |
| MASVS-RESILIENCE-1 | 1 | High | fail | Application declares android:debuggable=true |
| MASVS-RESILIENCE-2 | 1 | High | fail | Dynamic code loading (DexClassLoader) |
| MASVS-STORAGE-1 | 3 | Medium | fail | Data written to external storage; Sensitive value written to SharedPreferences, DataStore, or private file without encryption; android:allowBackup=true (data extractable via backup transport) |
| MASVS-STORAGE-2 | 4 | Critical | fail | Hardcoded JSON Web Token (JWT); Hardcoded Stripe live secret key; Hardcoded credential-shaped literal |

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

- APK signed with modern signature schemes (v2/v3+) — APK is signed with modern signature schemes: v2 scheme (APK Signature Scheme v2), v3 scheme (APK Signature Scheme v3)

## 4. Findings

### 1. TLS trust manager accepts any certificate

- **ID:** NET-TRUST-ALL
- **Severity:** Critical
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:52`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Non-throwing checkServerTrusted body or SSLContext.init with a trust-all manager disables PKI validation entirely; bodies that throw on failure are the secure pattern and are excluded. [runtime call: badTrustManager]
**More:** `com/secaudit/fixture/VulnApp.java:52`
- **CWE:** CWE-295
- **Description:** Non-throwing checkServerTrusted body or SSLContext.init with a trust-all manager disables PKI validation entirely; bodies that throw on failure are the secure pattern and are excluded.
- **Impact:** Non-throwing checkServerTrusted body or SSLContext.init with a trust-all manager disables PKI validation entirely; bodies that throw on failure are the secure pattern and are excluded.
- **Remediation:** Delete empty/custom trust managers that return from checkServerTrusted; rely on the platform PKIX validation.
- **Verification:** Inspect every X509TrustManager implementation: checkServerTrusted must validate the chain and throw on failure.
```text
public void checkServerTrusted(X509Certificate[] x509CertificateArr, String str) {
                }
```

### 2. WebView proceeds through TLS errors

- **ID:** WEB-SSL-ERROR
- **Severity:** Critical
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:82`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Ignoring certificate errors permits silent MITM. [runtime call: configureWebView]
**More:** `com/secaudit/fixture/VulnApp.java:82`
- **CWE:** CWE-295
- **Description:** Ignoring certificate errors permits silent MITM.
- **Impact:** Ignoring certificate errors permits silent MITM.
- **Remediation:** Never call SslErrorHandler.proceed(); cancel the load and surface an error to the user.
- **Verification:** Inspect onReceivedSslError overrides for handler.proceed() calls.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
public void onReceivedSslError(WebView webView2, SslErrorHandler sslErrorHandler, SslError sslError) {
                sslErrorHandler.proceed();
```

### 3. Hardcoded symmetric key in code

- **ID:** CRYPTO-HARDCODED-KEY
- **Severity:** Critical
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** confirmed
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:90`
- **Occurrences:** 3
- **Evidence:** 3 occurrence(s) across 1 file(s); impact: Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation. [runtime call: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:90`, `com/secaudit/fixture/VulnApp.java:98`, `com/secaudit/fixture/VulnApp.java:104`
- **CWE:** CWE-321
- **Description:** Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation.
- **Impact:** Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation.
- **Remediation:** Generate and store symmetric keys inside AndroidKeyStore with KeyGenParameterSpec; never embed key bytes in code.
- **Verification:** Confirm SecretKeySpec is not initialized from byte arrays or string literals.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"));
```

### 4. Hardcoded Stripe live secret key

- **ID:** SECRET-STRIPE-KEY
- **Severity:** Critical
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:30`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Stripe live secret key grants full access to merchant payment processing and customer records. [runtime call: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:30`
- **CWE:** CWE-798
- **Description:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Impact:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Remediation:** Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **Verification:** Confirm no sk_live_* tokens exist in decompiled code.
```text
public static final String API_KEY = "[REDACTED]";
```

### 5. Hardcoded Stripe live secret key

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

### 6. Application declares android:debuggable=true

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

### 7. android:usesCleartextTraffic=true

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

### 8. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** service .SyncService is exported and declares no android:permission [runtime call: com.secaudit.fixture.SyncService]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported service reachable by any third-party app without permission guard)

### 9. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** provider .LeakyProvider is exported and declares no android:permission [runtime call: com.secaudit.fixture.LeakyProvider]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported provider reachable by any third-party app without permission guard)

### 10. network_security_config weaknesses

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

### 11. Weak cipher mode (ECB / no IV)

- **ID:** CRYPTO-ECB
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:89`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: ECB mode (and bare Cipher.getInstance("AES"), which defaults to ECB/PKCS5 on Android) leaks plaintext structure; identical blocks map to identical ciphertext. [runtime call: encryptEcb]
**More:** `com/secaudit/fixture/VulnApp.java:89`
- **CWE:** CWE-327
- **Description:** ECB mode (and bare Cipher.getInstance("AES"), which defaults to ECB/PKCS5 on Android) leaks plaintext structure; identical blocks map to identical ciphertext.
- **Impact:** ECB mode (and bare Cipher.getInstance("AES"), which defaults to ECB/PKCS5 on Android) leaks plaintext structure; identical blocks map to identical ciphertext.
- **Remediation:** Use an authenticated cipher mode such as AES/GCM/NoPadding with a fresh random IV/nonce per message.
- **Verification:** Confirm Cipher.getInstance no longer requests */ECB/* and that each encryption call passes a fresh IvParameterSpec/GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
```

### 12. Cleartext HTTP endpoint in code

- **ID:** NET-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:71`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Plain HTTP exposes traffic to interception on hostile networks. [runtime call: callApi]
**More:** `com/secaudit/fixture/VulnApp.java:71`
- **CWE:** CWE-319
- **Description:** Plain HTTP exposes traffic to interception on hostile networks.
- **Impact:** Plain HTTP exposes traffic to interception on hostile networks.
- **Remediation:** Replace http:// endpoints with https:// and remove cleartext exceptions from network_security_config.
- **Verification:** Search sources for http:// literals and confirm network_security_config permits cleartext only where unavoidable.
```text
new URL("http://api.sec-fixture.test/v1/balance").openConnection();
```

### 13. JavaScript bridge exposed to WebView

- **ID:** WEB-JS-BRIDGE
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:79`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Injected objects are reachable by any page the WebView loads. [runtime call: configureWebView]
**More:** `com/secaudit/fixture/VulnApp.java:79`
- **CWE:** CWE-749
- **Description:** Injected objects are reachable by any page the WebView loads.
- **Impact:** Injected objects are reachable by any page the WebView loads.
- **Remediation:** Remove addJavascriptInterface or expose only a minimal, validated @JavascriptInterface API to trusted origins.
- **Verification:** Enumerate addJavascriptInterface targets and confirm each exposed method validates input and is not reachable from arbitrary remote content.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
webView.addJavascriptInterface(new Bridge(), "nativeBridge");
```

### 14. WebView file/universal access from file URLs enabled

- **ID:** WEB-FILE-ACCESS
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:77`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s); impact: Allows file:// pages to reach local data and other origins. [runtime call: configureWebView]
**More:** `com/secaudit/fixture/VulnApp.java:77`, `com/secaudit/fixture/VulnApp.java:78`
- **CWE:** CWE-79
- **Description:** Allows file:// pages to reach local data and other origins.
- **Impact:** Allows file:// pages to reach local data and other origins.
- **Remediation:** Set setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false), and setAllowUniversalAccessFromFileURLs(false).
- **Verification:** Confirm all three WebView file-access settings are false in every WebView configuration path.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setAllowFileAccessFromFileURLs(true);
```

### 15. Dynamic code loading (DexClassLoader)

- **ID:** IPC-DYNAMIC-LOAD
- **Severity:** High
- **MASVS:** MASVS-RESILIENCE-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:16`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s); impact: Runtime-loaded code cannot be statically audited and is a common hiding place. [runtime call: loadPlugin]
**More:** `com/secaudit/fixture/VulnApp.java:16`, `com/secaudit/fixture/VulnApp.java:125`
- **CWE:** CWE-470
- **Description:** Runtime-loaded code cannot be statically audited and is a common hiding place.
- **Impact:** Runtime-loaded code cannot be statically audited and is a common hiding place.
- **Remediation:** Remove DexClassLoader/PathClassLoader/InMemoryDexClassLoader usage unless there is a reviewed reason; ship code in the APK.
- **Verification:** List all dynamic class loading call sites and confirm the source path/class bytes are trusted and integrity-checked.
```text
import dalvik.system.DexClassLoader;
```

### 16. Hardcoded JSON Web Token (JWT)

- **ID:** SECRET-JWT-TOKEN
- **Severity:** High
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:31`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s); impact: Hardcoded JWT found in APK; may grant persistent session privileges or bypass authentication. [runtime call: logSession]
**More:** `com/secaudit/fixture/VulnApp.java:31`, `com/secaudit/fixture/VulnApp.java:130`
- **CWE:** CWE-798
- **Description:** Hardcoded JWT found in APK; may grant persistent session privileges or bypass authentication.
- **Impact:** Hardcoded JWT found in APK; may grant persistent session privileges or bypass authentication.
- **Remediation:** Remove hardcoded JWT tokens from code; request dynamic tokens from your OAuth/OIDC authorization server.
- **Verification:** Search sources for eyJ* tokens and verify tokens are obtained via runtime network authentication.
```text
public static final String AUTH_TOKEN = "[REDACTED]";
```

### 17. WebView universal file access enabled

- **ID:** WEB-UNIVERSAL-FILE-ACCESS
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:78`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: file:// content may then request any origin, letting local files be read by injected script. [runtime call: configureWebView]
**More:** `com/secaudit/fixture/VulnApp.java:78`
- **CWE:** CWE-79
- **Description:** file:// content may then request any origin, letting local files be read by injected script.
- **Impact:** file:// content may then request any origin, letting local files be read by injected script.
- **Remediation:** Keep setAllowUniversalAccessFromFileURLs(false) (the default) and serve page assets over https.
- **Verification:** Search WebSettings setup code for setAllowUniversalAccessFromFileURLs(true).
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setAllowUniversalAccessFromFileURLs(true);
```

### 18. android:allowBackup=true (data extractable via backup transport)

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

### 19. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity .SecretActivity is exported and declares no android:permission [runtime call: com.secaudit.fixture.SecretActivity]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard)

### 20. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** receiver .BootReceiver is exported and declares no android:permission [runtime call: com.secaudit.fixture.BootReceiver]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported receiver reachable by any third-party app without permission guard)

### 21. Deep link / App Link handler on exported component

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
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard; consumes extras: callback, extra)

### 22. Legacy/deprecated cipher or hash

- **ID:** CRYPTO-LEGACY
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:121`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info. [runtime call: legacyDigest]
**More:** `com/secaudit/fixture/VulnApp.java:121`
- **CWE:** CWE-327
- **Description:** MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.
- **Impact:** MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.
- **Remediation:** Replace MD5/SHA-1 and DES/RC4-family primitives with SHA-256+ or AES/GCM as appropriate for the use case.
- **Verification:** Search decompiled sources for MessageDigest.getInstance("MD5"/"SHA-1") and DES-family Cipher instances.
```text
return MessageDigest.getInstance("MD5").digest(str.getBytes());
```

### 23. Sensitive value written to SharedPreferences, DataStore, or private file without encryption

- **ID:** STORE-PLAINTEXT
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:148`
- **Occurrences:** 4
- **Evidence:** 4 occurrence(s) across 1 file(s); impact: Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available. [runtime call: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:156`
- **CWE:** CWE-312
- **Description:** Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available.
- **Impact:** Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available.
- **Remediation:** Encrypt sensitive values using Jetpack DataStore with Google Tink AEAD backed by AndroidKeyStore before persisting keys or files.
- **Verification:** Confirm token/password/secret keys are written only through Tink/AndroidKeyStore-encrypted DataStore or equivalent.
```text
context.getSharedPreferences("creds", 0).edit().putString("auth_token", [REDACTED]).putString("user_pin", [REDACTED]).putString("password", [REDACTED]).commit();
```

### 24. Data written to external storage

- **ID:** STORE-EXTERNAL
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** likely
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:156`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: External storage is globally readable by peer apps on most devices. [runtime call: storeExternalImage]
**More:** `com/secaudit/fixture/VulnApp.java:156`
- **CWE:** CWE-312
- **Description:** External storage is globally readable by peer apps on most devices.
- **Impact:** External storage is globally readable by peer apps on most devices.
- **Remediation:** Keep app data in app-private storage or getExternalFilesDir with scoped storage; never write sensitive data to world-readable external storage.
- **Verification:** Check FileOutputStream/getExternalStorageDirectory usage for sensitive paths and permissions.
```text
new FileOutputStream(String.valueOf(Environment.getExternalStorageDirectory()) + "/secret.jpg").write(bArr);
```

### 25. Weak SDK levels or missing latest-platform protections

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

### 26. Exported component inventory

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

### 27. APK signed with modern signature schemes (v2/v3+)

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
| `.MainActivity` | activity | yes | none | `any_app` | secureaudit://login, android.intent.action.VIEW; extras: callback, extra |
| `.SecretActivity` | activity | yes | none | `any_app` | — |
| `.SyncService` | service | yes | none | `any_app` | — |

- **Graph summary:** 5 component(s), 5 exported, 0 unresolved edge(s).

#### WebView Trust-Boundary Model

| Class | Verdict | Content Origins | Bridge / Settings |
|---|---|---|---|
| `com.secaudit.fixture.VulnApp` | `unverified_origin` | none statically observed | bridges: nativeBridge; universalFromFileURLs=true; js=true; sslProceed |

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
- Static coverage limitation: jadx partial decompilation: 1 source file(s) had decompilation errors.
- Static coverage limitation: resource scan skipped 1 binary or NUL-byte file(s).

## Software Bill of Materials (SBOM)

SCA stage was not run; bundled library inventory not assessed.

## Appendix B — Analyst triage (unverified leads)

**Count:** 12

_Potential findings represent heuristic leads that carry reduced weight (0.35) in the risk score and cannot gate the build._

### 1. Hardcoded IV / salt in crypto setup

- **ID:** CRYPTO-STATICIV
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:104`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Static IV/salt defeats semantic security; must be random per record. [runtime call: encryptStaticIv]
**More:** `com/secaudit/fixture/VulnApp.java:104`
- **CWE:** CWE-1204
- **Description:** Static IV/salt defeats semantic security; must be random per record.
- **Impact:** Static IV/salt defeats semantic security; must be random per record.
- **Remediation:** Never hardcode IVs or salts; generate them with SecureRandom and store only the per-record IV with the ciphertext.
- **Verification:** Inspect crypto setup for byte[] constants passed to IvParameterSpec/Arrays.copyOf.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}));
```

### 2. Key material stored outside Android Keystore

- **ID:** CRYPTO-KEYSTORE
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:90`
- **Occurrences:** 3
- **Evidence:** 3 occurrence(s) across 1 file(s); impact: Keys derived from string literals live in the APK and are extractable. [runtime call: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:90`, `com/secaudit/fixture/VulnApp.java:98`, `com/secaudit/fixture/VulnApp.java:104`
- **CWE:** CWE-922
- **Description:** Keys derived from string literals live in the APK and are extractable.
- **Impact:** Keys derived from string literals live in the APK and are extractable.
- **Remediation:** Create keys inside AndroidKeyStore (KeyGenParameterSpec) or derive them from a keystore-held master key; never build SecretKeySpec from a literal.
- **Verification:** Confirm SecretKeySpec is not constructed from hardcoded bytes and Cipher.init uses a KeyStore key.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"));
```

### 3. Runtime command execution

- **ID:** IPC-EXEC
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:142`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Native execution widens impact of any code-exec flaw. [runtime call: runRootCheck]
**More:** `com/secaudit/fixture/VulnApp.java:142`
- **CWE:** CWE-78
- **Description:** Native execution widens impact of any code-exec flaw.
- **Impact:** Native execution widens impact of any code-exec flaw.
- **Remediation:** Avoid Runtime.exec/ProcessBuilder where possible; if required, use fixed commands with allowlisted arguments and no user input.
- **Verification:** Review every Runtime/ProcessBuilder call for attacker-controlled command or argument construction.
```text
Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
```

### 4. Hardcoded credential-shaped literal

- **ID:** SECRET-ASSIGN
- **Severity:** High
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** potential
- **Source:** static
- **Location:** `assets/config.json:3`
- **Evidence:** Hardcoded credential in resource file (High-entropy (3.91 bits/char) credential literal assigned to sensitive key 'client_secret'); surface: resource
- **CWE:** CWE-798
- **Description:** Credential-shaped literal assigned to a sensitive key name; verify whether key is restricted or public configuration.
- **Impact:** Credential-shaped literal assigned to a sensitive key name; verify whether key is restricted or public configuration.
- **Remediation:** Move credentials out of source/APK into server-issued tokens, Android Keystore, or build-time injection excluded from artifacts; rotate any exposed value.
- **Verification:** Manually triage each match to confirm whether it is a real secret; rotate confirmed secrets.
```text
"client_secret": "[REDACTED]"
```

### 5. Task hijacking exposure (taskAffinity/launchMode/reparenting)

- **ID:** MANIFEST-TASKAFFINITY
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-3
- **Confidence:** potential
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** Activities with explicit allowTaskReparenting, or a custom taskAffinity combined with a single-task launch mode, are task-hijacking targets: .SecretActivity(mode=singleTask,affinity=com.secaudit.fixture.hijack,reparenting=true)
- **CWE:** CWE-1021
- **Description:** A custom taskAffinity combined with launchMode=singleTask/singleInstance or allowTaskReparenting lets a foreign task adopt the activity and overlay it (StrandHogg-style hijack); activities that merely inherit the package default affinity are not reported.
- **Impact:** Fake login overlays stealing credentials by hijacking the task stack.
- **Remediation:** Remove the custom taskAffinity (or set android:taskAffinity=""), drop allowTaskReparenting and singleTask/singleInstance launch modes on sensitive activities, and set FLAG_SECURE on credential screens.
- **Verification:** Decoded AndroidManifest.xml: custom taskAffinity combined with reparenting or a single-task launch mode.

### 6. Possibly sensitive data written to logcat

- **ID:** LOG-SENSITIVE
- **Severity:** Medium
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:129`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Logcat is readable by any app with READ_LOGS on older platforms. [runtime call: logSession]
**More:** `com/secaudit/fixture/VulnApp.java:129`
- **CWE:** CWE-532
- **Description:** Logcat is readable by any app with READ_LOGS on older platforms.
- **Impact:** Logcat is readable by any app with READ_LOGS on older platforms.
- **Remediation:** Remove sensitive values from Log.* calls or gate them behind a debug-only, redacted logger.
- **Verification:** Search Log.* calls for tokens/passwords/PII and confirm release builds disable verbose logging.
```text
Log.d("Session", "token=" + str);
```

### 7. Untrusted Intent extra consumed without validation

- **ID:** IPC-EXPLICIT-INTENT
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-3
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:111`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s); impact: Intent extras from exported components are attacker-controlled. [runtime call: handleIntent]
**More:** `com/secaudit/fixture/VulnApp.java:111`, `com/secaudit/fixture/VulnApp.java:113`
- **CWE:** CWE-20
- **Description:** Intent extras from exported components are attacker-controlled.
- **Impact:** Intent extras from exported components are attacker-controlled.
- **Remediation:** Validate type, action, package, and every extra of incoming Intents; reject unexpected extras and verify caller permissions on exported components.
- **Verification:** Trace getStringExtra/getParcelableExtra/getSerializableExtra values to their use; confirm exported components check permissions and input.
```text
String stringExtra = intent.getStringExtra("callback");
```

### 8. Sensitive data broadcast without permission

- **ID:** PRIV-BROADCAST
- **Severity:** Medium
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:67`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Unprotected broadcasts are visible to any receiver-declaring app. [runtime call: broadcastToken]
**More:** `com/secaudit/fixture/VulnApp.java:67`
- **CWE:** CWE-927
- **Description:** Unprotected broadcasts are visible to any receiver-declaring app.
- **Impact:** Unprotected broadcasts are visible to any receiver-declaring app.
- **Remediation:** Use LocalBroadcastManager or protect sendBroadcast with a signature permission and validate extras; avoid broadcasting sensitive data.
- **Verification:** List sendBroadcast* call sites and confirm receiver permissions/scope.
```text
context.sendBroadcast(intent);
```

### 9. JavaScript enabled in WebView

- **ID:** WEB-JS-ENABLED
- **Severity:** Low
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:76`
- **Evidence:** 1 occurrence(s) across 1 file(s); impact: Only an issue when combined with remote content or bridges. [runtime call: configureWebView]
**More:** `com/secaudit/fixture/VulnApp.java:76`
- **CWE:** CWE-749
- **Description:** Only an issue when combined with remote content or bridges.
- **Impact:** Only an issue when combined with remote content or bridges.
- **Remediation:** Disable JavaScript unless required; when enabled, restrict file access, avoid bridges, and validate all navigations.
- **Verification:** Confirm setJavaScriptEnabled(true) is paired with safe file/URL access settings and no JS bridge.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setJavaScriptEnabled(true);
```

### 10. No certificate pinning declared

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

### 11. No FLAG_SECURE protection on activity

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

### 12. Symmetric cipher used without an IV

- **ID:** CRYPTO-NOIV
- **Severity:** Informational
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:95`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s); impact: CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec. [runtime call: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:95`, `com/secaudit/fixture/VulnApp.java:103`
- **CWE:** CWE-329
- **Description:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Impact:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Remediation:** Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.
- **Verification:** Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
```

