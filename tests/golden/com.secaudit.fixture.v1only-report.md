# Security Assessment Report — com.secaudit.fixture.v1only

**Target:** com.secaudit.fixture.v1only (1.0)
**APK:** `apks/sec-fixture-v1only.apk`
**SHA-256:** `9fca83cbe061b7065bc3423b841f57b42ef69edb1abe9ef34a58c132b8b40eb8`

**Run:** `run-goldenfixed0000`
**Toolkit:** 2026.12.1
**Assessed:** 2026-01-01T00:00:00+0000
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

_Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 18 potential lead(s) are itemised in Appendix B and cannot fail the --fail-on severity gate unless --fail-on-confidence potential is selected (a new lead can still trip --fail-on-regression)._

## Executive summary

**Risk posture:** risk score 5/100 — critical (posture grade E). Highest CVSS base score among the reported findings: 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`).

_0 = critical risk, 100 = secure posture; the grade reflects unresolved findings._

**Priority actions:**

- **[Hardcoded Stripe live secret key](#2-hardcoded-stripe-live-secret-key)** (SECRET-STRIPE-KEY) — Critical severity, confirmed confidence, CVSS 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) — `com/secaudit/fixture/KotlinSample.java:17` — Remediation: Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **[Hardcoded Stripe live secret key](#3-hardcoded-stripe-live-secret-key)** (SECRET-STRIPE-KEY) — Critical severity, confirmed confidence, CVSS 9.8 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) — `res/values/strings.xml:3` — Remediation: Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **[Hardcoded symmetric key in code](#1-hardcoded-symmetric-key-in-code)** (CRYPTO-HARDCODED-KEY) — Critical severity, confirmed confidence, CVSS 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) — `com/secaudit/fixture/VulnApp.java:90` — Remediation: Generate and store symmetric keys inside AndroidKeyStore with KeyGenParameterSpec; never embed key bytes in code.
- **[TLS trust manager accepts any certificate](#4-tls-trust-manager-accepts-any-certificate)** (NET-TRUST-ALL) — Critical severity, likely confidence, CVSS 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) — `com/secaudit/fixture/VulnApp.java:52` — Remediation: Delete empty/custom trust managers that return from checkServerTrusted; rely on the platform PKIX validation.
- **[WebView proceeds through TLS errors](#5-webview-proceeds-through-tls-errors)** (WEB-SSL-ERROR) — Critical severity, likely confidence, CVSS 9.1 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`) — `com/secaudit/fixture/KotlinSample.java:21` — Remediation: Never call SslErrorHandler.proceed(); cancel the load and surface an error to the user.

_26 further finding(s) are itemised in §4._

**MASVS domain readiness:**

| Domain | Defects | Worst severity | Controls observed |
|---|---|---|---|
| MASVS-NETWORK | 8 | Critical | 1 |
| MASVS-STORAGE | 6 | Critical | 0 |
| MASVS-CRYPTO | 4 | Critical | 0 |
| MASVS-PLATFORM | 9 | High | 0 |
| MASVS-RESILIENCE | 3 | High | 0 |
| MASVS-CODE | 1 | Low | 0 |

_Readiness is per observed domain only: a domain with no defect was not proven safe, and domains absent here were not exercised by this assessment (see §2 for the per-control detail)._

**Assessment coverage:** 2 of 6 assessment stages ran (inventory, static); not run: dynamic — the app was not exercised at runtime, so behaviour that only appears while it runs was not observed; mobsf — the second static engine's independent cross-check did not run; sca — bundled libraries were not checked against known vulnerability databases; zap — network traffic was not observed through the passive proxy. A stage that did not run leaves its surfaces untested — the absence of findings there is not evidence of safety.

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 5 |
| High | 14 |
| Medium | 9 |
| Low | 1 |
| Informational | 2 |
| Heuristic leads (Appendix B) | 18 |

**Risk score: 5/100** — critical — posture grade E

_0 = critical risk, 100 = secure posture; the grade reflects unresolved findings._
_Population: §1 counts primary defects only (31 above); the risk score additionally weighs heuristic leads (Appendix B) and third-party SDK findings at `scan.thirdparty_weight` = 0.5 — 44 scorable finding(s) consumed. Positive controls, suppressed, and arbitrated-downgraded findings never move the score. This 0–100 rating is SecAudit's aggregate summary score (distinct from per-finding CVSS 3.1/4.0 base scores)._

```text
Score: 5 (critical)
Base: 100 - total_penalty(148.0287) -> raw_score=5
  critical: count=6 total_weight=4.8500 weight=40.0 cap=80.0 penalty=72.9218
  high: count=19 total_weight=13.5000 weight=18.0 cap=50.0 penalty=49.6125
  medium: count=17 total_weight=10.8000 weight=6.0 cap=25.0 penalty=23.1282
  low: count=2 total_weight=1.3500 weight=2.0 cap=10.0 penalty=2.3662
Clamp: critical >= 2 or (critical == 1 and score < 30) -> <= 29
```

### 1.1 Stage coverage

| Stage | Result | Age | Raw items | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 50 | code, manifest, resource and native .so rules |
| sca | **not run** | — | 0 | bundled library CVEs |
| mobsf | **not run** | — | 0 | second static engine cross-check |
| dynamic | **not run** | — | 0 | runtime crypto/storage/network/TLS/WebView/IPC/logs/device privacy (IDs, SMS, location) |
| zap | **not run** | — | 0 | passive proxy traffic alerts |

_Stages marked **not run** (or stale) were not part of this result; absent
evidence is not evidence of absence._ _Raw items counts entries in each
stage's result file before cross-engine dedupe and §1 partitioning, so it can
legitimately exceed §1's totals; inventory carries metadata only and counts 0._
### 1.2 Control coverage (MASVS v2.1.0)

| Control | Group | Status | Weaknesses | Findings | Evidence Rules |
|---|---|---|---|---|---|
| MASVS-STORAGE-1 | MASVS-STORAGE | `not_run` | 3/4 | 3 | `DYN-STORE-EXTERNAL`, `DYN-STORE-FILE-MODE`, `DYN-STORE-READBACK` (+20) |
| MASVS-STORAGE-2 | MASVS-STORAGE | `not_run` | 7/15 (+1 gaps) | 3 | `KT-COMPANION-SECRET`, `NATIVE-SECRET`, `SECRET-ASSIGN` (+13) |
| MASVS-CRYPTO-1 | MASVS-CRYPTO | `not_run` | 4/7 (+1 gaps) | 3 | `CHAIN-UNTRUSTED-KEY-MATERIAL`, `CRYPTO-ATTESTATION-CHALLENGE`, `CRYPTO-ECB` (+13) |
| MASVS-CRYPTO-2 | MASVS-CRYPTO | `not_run` | 7/13 (+1 gaps) | 1 | `CRYPTO-DEVICE-LOCK-CHECK`, `CRYPTO-GCM-IV-REUSE`, `CRYPTO-LEGACY` (+13) |
| MASVS-AUTH-1 | MASVS-AUTH | `not_run` | 1/3 (+1 gaps) | 0 | `AUTH-AUTOFILL-BLOCKED`, `AUTH-CREDENTIAL-AUTOFILL`, `DYN-AUTH-TOKEN` |
| MASVS-AUTH-2 | MASVS-AUTH | `not_run` | 3/4 | 0 | `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK`, `AUTH-BIOMETRIC-NO-CRYPTO`, `CRYPTO-BIOMETRIC-INVALIDATION` (+3) |
| MASVS-AUTH-3 | MASVS-AUTH | `not_run` | 1/5 (+2 gaps) | 0 | — |
| MASVS-NETWORK-1 | MASVS-NETWORK | `not_run` | 1/4 (+1 gaps) | 5 | `DYN-NET-CLEARTEXT`, `DYN-NET-OBS`, `DYN-WEB-OBS` (+18) |
| MASVS-NETWORK-2 | MASVS-NETWORK | `not_run` | 0/1 | 3 | `DYN-SSL-CUSTOM-TM`, `DYN-SSL-OBS`, `DYN-SSL-PINNING-ACTIVE` (+15) |
| MASVS-PLATFORM-1 | MASVS-PLATFORM | `not_run` | 2/5 (+1 gaps) | 0 | `CHAIN-EXPORTED-PROVIDER-TRAVERSAL`, `DYN-CONTENT-RESOLVER`, `DYN-EXEC` (+10) |
| MASVS-PLATFORM-2 | MASVS-PLATFORM | `not_run` | 3/4 | 8 | `DYN-WEB-INTENT-REDIRECT`, `DYN-WEBVIEW`, `DYN-WEBVIEW-BRIDGE` (+18) |
| MASVS-PLATFORM-3 | MASVS-PLATFORM | `not_run` | 3/6 | 1 | `CHAIN-EXPORTED-INPUT-SINK`, `CHAIN-PENDINGINTENT-HIJACK`, `DYN-IPC-EXTRAS` (+22) |
| MASVS-CODE-1 | MASVS-CODE | `partial` | 3/3 | 1 | `MANIFEST-SDK` |
| MASVS-CODE-2 | MASVS-CODE | `not_run` | 0/1 | 0 | `CODE-ENFORCED-UPDATE`, `DYN-CODE-ENFORCED-UPDATE` |
| MASVS-CODE-3 | MASVS-CODE | `not_run` | 2/5 (+2 gaps) | 0 | `SCA-CVE` |
| MASVS-CODE-4 | MASVS-CODE | `not_run` | 5/7 | 0 | `CODE-DESERIALIZE`, `CODE-ZIP-SLIP`, `DYN-NATIVE-LOAD` (+10) |
| MASVS-RESILIENCE-1 | MASVS-RESILIENCE | `not_run` | 1/4 (+1 gaps) | 2 | `DYN-DETECTOR`, `DYN-DETECTOR-VERDICT`, `DYN-RES-EMULATOR-DETECT` (+12) |
| MASVS-RESILIENCE-2 | MASVS-RESILIENCE | `partial` | 4/4 | 1 | `IPC-DYNAMIC-LOAD`, `NATIVE-JNI-EXPORT`, `RES-APP-INTEGRITY-CHECK` (+1) |
| MASVS-RESILIENCE-3 | MASVS-RESILIENCE | `not_run` | 1/4 (+1 gaps) | 0 | `CODE-STRICTMODE-LEAK`, `DYN-RES-STRICTMODE`, `NATIVE-HARDENING-NOT-STRIPPED` (+2) |
| MASVS-RESILIENCE-4 | MASVS-RESILIENCE | `not_run` | 1/5 | 0 | `DYN-RES-DEBUGGER-DETECT`, `RES-DEBUGGER-DETECTION` |
| MASVS-PRIVACY-1 | MASVS-PRIVACY | `not_run` | 0/2 | 0 | `DYN-LOG-SENSITIVE`, `DYN-PRIV-CLIPBOARD`, `DYN-PRIV-CLIPBOARD-WRITE` (+9) |
| MASVS-PRIVACY-2 | MASVS-PRIVACY | `not_run` | 1/5 (+2 gaps) | 0 | `DYN-PRIV-ANALYTICS`, `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-LOCATION` (+9) |
| MASVS-PRIVACY-3 | MASVS-PRIVACY | `not_run` | 0/4 (+3 gaps) | 0 | — |
| MASVS-PRIVACY-4 | MASVS-PRIVACY | `not_automated` | 0/3 (+3 gaps) | 0 | — |

_Control coverage (24 controls, pessimistic roll-up): `not_run`: 21, `not_automated`: 1, `partial`: 2._

### 1.3 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-NO-PERM` | High | 4 | 4 |
| `STORE-PLAINTEXT` | Medium | 1 | 4 |
| `CRYPTO-HARDCODED-KEY` | Critical | 1 | 3 |
| `SECRET-STRIPE-KEY` | Critical | 2 | 3 |
| `WEB-SSL-ERROR` | Critical | 2 | 3 |
| `NET-CLEARTEXT` | High | 2 | 3 |
| `IPC-DYNAMIC-LOAD` | High | 1 | 2 |
| `SECRET-JWT-TOKEN` | High | 1 | 2 |
| `WEB-FILE-ACCESS` | High | 1 | 2 |
| `STORE-EXTERNAL` | Medium | 1 | 2 |
| `NET-TRUST-ALL` | Critical | 1 | 1 |
| `CRYPTO-ECB` | High | 1 | 1 |
| `MANIFEST-CLEARTEXT` | High | 1 | 1 |
| `MANIFEST-DEBUGGABLE` | High | 1 | 1 |
| `MANIFEST-NETSEC-CFG` | High | 1 | 1 |
| `WEB-JS-BRIDGE` | High | 1 | 1 |
| `WEB-UNIVERSAL-FILE-ACCESS` | High | 1 | 1 |
| `CRYPTO-LEGACY` | Medium | 1 | 1 |
| `MANIFEST-ALLOWBACKUP` | Medium | 1 | 1 |
| `MANIFEST-DEEPLINK` | Medium | 1 | 1 |
| `MANIFEST-V1-ONLY-SIGNING` | Medium | 1 | 1 |
| `NATIVE-CLEARTEXT` | Medium | 1 | 1 |
| `MANIFEST-SDK` | Low | 1 | 1 |
| `MANIFEST-EXPORTED-COMPONENTS` | Informational | 1 | 1 |
| `NATIVE-KEYSTORE` | Informational | 1 | 1 |


## 2. Coverage by MASVS control

| Control | Findings | Worst severity | Result | Examples |
|---|---|---|---|---|
| MASVS-CODE-1 | 1 | Low | fail | Weak SDK levels or missing latest-platform protections |
| MASVS-CRYPTO-1 | 3 | Critical | fail | Hardcoded symmetric key in code; Hardware keystore integration indicator in native library; Weak cipher mode (ECB / no IV) |
| MASVS-CRYPTO-2 | 1 | Medium | fail | Legacy/deprecated cipher or hash |
| MASVS-NETWORK-1 | 5 | High | fail | Cleartext HTTP endpoint in Kotlin coroutine / suspending call; Cleartext HTTP endpoint in code; Cleartext HTTP endpoint in native code |
| MASVS-NETWORK-2 | 3 | Critical | fail | Insecure WebViewClient object expression in Kotlin; TLS trust manager accepts any certificate; WebView proceeds through TLS errors |
| MASVS-PLATFORM-2 | 8 | High | fail | Exported component inventory; Exported component without permission guard; JavaScript bridge exposed to WebView |
| MASVS-PLATFORM-3 | 1 | Medium | fail | Deep link / App Link handler on exported component |
| MASVS-RESILIENCE-1 | 2 | High | fail | APK signed with legacy v1 JAR scheme only; Application declares android:debuggable=true |
| MASVS-RESILIENCE-2 | 1 | High | fail | Dynamic code loading (DexClassLoader) |
| MASVS-STORAGE-1 | 3 | Medium | fail | Data written to world-readable external storage; Sensitive value written to SharedPreferences, DataStore, or private file without encryption; android:allowBackup=true (data extractable via backup transport) |
| MASVS-STORAGE-2 | 3 | Critical | fail | Hardcoded JSON Web Token (JWT); Hardcoded Stripe live secret key |

_Population: primary defects (`confirmed`/`likely`), positive controls, and arbitration-downgraded first-party findings (rendered as `refuted`, not counted as defects; excluding Appendix B potential leads and third-party SDK findings; suppressed-only controls appear as `accepted risk`)._

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

- Certificate pinning indicator in native library — 1 literal(s) in 1 library(ies); impact: Positive control: certificate or public key pinning indicator detected in native code.

## 4. Findings

### 1. Hardcoded symmetric key in code

- **ID:** CRYPTO-HARDCODED-KEY
- **Severity:** Critical
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** confirmed
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:90`
- **Occurrences:** 3
- **Evidence:** 3 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.VulnApp] (CVSS 9.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:90`, `com/secaudit/fixture/VulnApp.java:98`, `com/secaudit/fixture/VulnApp.java:104`
  - `com/secaudit/fixture/VulnApp.java:98`: `cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(bArr));`
  - `com/secaudit/fixture/VulnApp.java:104`: `cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8,`
- **CWE:** CWE-321
- **Description:** Symmetric cryptographic keys hardcoded as byte arrays or string literals can be extracted by decompilation.
- **Remediation:** Generate and store symmetric keys inside AndroidKeyStore with KeyGenParameterSpec; never embed key bytes in code.
- **Verification:** Confirm SecretKeySpec is not initialized from byte arrays or string literals.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"));
```

**Remediation example (Java):** insecure vs. secure pattern. — Keys derived from string or byte literals ship inside the APK; AndroidKeyStore generates and uses keys without exposing the raw material.

Insecure pattern:
```java
// Key material recoverable from the APK by decompilation.
byte[] keyBytes = "0123456789abcdef".getBytes();
SecretKey key = new SecretKeySpec(keyBytes, "AES");
```

Secure pattern:
```java
// Generated inside AndroidKeyStore; the raw key bytes never enter the process.
KeyGenerator generator = KeyGenerator.getInstance(
        KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
generator.init(new KeyGenParameterSpec.Builder("session_key",
        KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
        .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
        .build());
SecretKey key = generator.generateKey();
```

### 2. Hardcoded Stripe live secret key

- **ID:** SECRET-STRIPE-KEY
- **Severity:** Critical
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** confirmed
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:17`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 2 file(s) (CVSS 9.8, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
**More:** `com/secaudit/fixture/KotlinSample.java:17`, `com/secaudit/fixture/VulnApp.java:30`
  - `com/secaudit/fixture/VulnApp.java:30`: `public static final String API_KEY = "[REDACTED]";`
- **CWE:** CWE-798
- **Description:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Remediation:** Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **Verification:** Confirm no sk_live_* tokens exist in decompiled code.
```text
public static final String API_SECRET_TOKEN = "[REDACTED]";
```

**Remediation example (Java):** insecure vs. secure pattern. — Stripe secret keys must never ship in a mobile app: revoke the exposed live key, use only the publishable key on the client, and create PaymentIntents on your server.

Insecure pattern:
```java
// A live secret key in the client grants full merchant-account access.
paymentClient = new PaymentClient(bundledSecretKey);
```

Secure pattern:
```java
// Publishable key in the app; the PaymentIntent is created server-side.
PaymentSheet sheet = new PaymentSheet(activity, publishableKey);
sheet.present(checkoutSession.getClientSecret());
```

### 3. Hardcoded Stripe live secret key

- **ID:** SECRET-STRIPE-KEY
- **Severity:** Critical
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** confirmed
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `res/values/strings.xml:3`
- **Evidence:** Hardcoded credential in resource file (Hardcoded Stripe live secret key); surface: resource (CVSS 9.8, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`)
- **CWE:** CWE-798
- **Description:** Stripe live secret key grants full access to merchant payment processing and customer records.
- **Remediation:** Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.
- **Verification:** Confirm no sk_live_* tokens exist in decompiled code.
```text
<string name="api_key">[REDACTED]</string>
```

**Remediation example (Java):** insecure vs. secure pattern. — Stripe secret keys must never ship in a mobile app: revoke the exposed live key, use only the publishable key on the client, and create PaymentIntents on your server.

Insecure pattern:
```java
// A live secret key in the client grants full merchant-account access.
paymentClient = new PaymentClient(bundledSecretKey);
```

Secure pattern:
```java
// Publishable key in the app; the PaymentIntent is created server-side.
PaymentSheet sheet = new PaymentSheet(activity, publishableKey);
sheet.present(checkoutSession.getClientSecret());
```

### 4. TLS trust manager accepts any certificate

- **ID:** NET-TRUST-ALL
- **Severity:** Critical
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:52`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: badTrustManager] (CVSS 9.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:52`
- **CWE:** CWE-295
- **Description:** Non-throwing checkServerTrusted body or SSLContext.init with a trust-all manager disables PKI validation entirely; bodies that throw on failure are the secure pattern and are excluded.
- **Remediation:** Delete empty/custom trust managers that return from checkServerTrusted; rely on the platform PKIX validation.
- **Verification:** Inspect every X509TrustManager implementation: checkServerTrusted must validate the chain and throw on failure.
```text
public void checkServerTrusted(X509Certificate[] x509CertificateArr, String str) {
```

**Remediation example (Java):** insecure vs. secure pattern. — An empty checkServerTrusted body disables all PKI validation; use the platform trust managers, or pin expected keys with an explicit pin set.

Insecure pattern:
```java
// Accepts every presented chain: a man-in-the-middle needs no valid certificate.
TrustManager permissive = new X509TrustManager() {
    public void checkClientTrusted(X509Certificate[] chain, String authType) { }
    public void checkServerTrusted(X509Certificate[] chain, String authType) { }
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
};
```

Secure pattern:
```java
// Platform default trust managers validate the full PKIX chain.
SSLContext ctx = SSLContext.getInstance("TLS");
ctx.init(null, null, null);
```

### 5. WebView proceeds through TLS errors

- **ID:** WEB-SSL-ERROR
- **Severity:** Critical
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:21`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 2 file(s) [static call site: configureWebView] (CVSS 9.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:21`, `com/secaudit/fixture/VulnApp.java:82`
  - `com/secaudit/fixture/VulnApp.java:82`: `public void onReceivedSslError(WebView webView2, SslErrorHandler sslErrorHandler, SslError sslError) {`
- **CWE:** CWE-295
- **Description:** Ignoring certificate errors permits silent MITM.
- **Remediation:** Never call SslErrorHandler.proceed(); cancel the load and surface an error to the user.
- **Verification:** Inspect onReceivedSslError overrides for handler.proceed() calls.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
```

**Remediation example (Java):** insecure vs. secure pattern. — handler.proceed() accepts expired, self-signed, and wrong-host certificates; cancelling keeps every TLS error fatal.

Insecure pattern:
```java
// Proceeds through every certificate error: silent man-in-the-middle.
public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
    handler.proceed();
}
```

Secure pattern:
```java
public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
    handler.cancel(); // TLS failures stay fatal, as the platform intends
}
```

### 6. android:usesCleartextTraffic=true

- **ID:** MANIFEST-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** android:usesCleartextTraffic="true" (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
- **CWE:** CWE-319
- **Description:** The app accepts plaintext HTTP for all destinations, exposing traffic to on-path interception.
- **Impact:** Session cookies, tokens and PII readable on hostile networks; credential capture.
- **Remediation:** Set usesCleartextTraffic=false and use a network_security_config with per-domain exceptions.
- **Verification:** Decoded AndroidManifest.xml carries android:usesCleartextTraffic="true".

**Remediation example (XML):** insecure vs. secure pattern. — The manifest switch is all-or-nothing; keep it false and express any unavoidable exception per-domain in a network security config.

Insecure pattern:
```xml
<application
    android:usesCleartextTraffic="true" ... >
```

Secure pattern:
```xml
<application
    android:usesCleartextTraffic="false" ... >
```

### 7. Application declares android:debuggable=true

- **ID:** MANIFEST-DEBUGGABLE
- **Severity:** High
- **MASVS:** MASVS-RESILIENCE-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** android:debuggable="true" (CVSS 7.8, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)
- **CWE:** CWE-489
- **Description:** A debuggable APK can be attached to by any app holding DEBUG_APPLICATION and exposes run-as, JDWP and relaxed hardening.
- **Impact:** Trivial instrumentation with debuggers/Frida, relaxed self-integrity, and easier tampering.
- **Remediation:** Ensure release builds set android:debuggable=false (default) and ship minified/obfuscated release variants.
- **Verification:** `apktool d` decoded AndroidManifest.xml -> android:debuggable="true".

**Remediation example (XML):** insecure vs. secure pattern. — A debuggable release build exposes run-as/JDWP access; leave the flag unset (default false) in release variants and verify the merged manifest.

Insecure pattern:
```xml
<application
    android:name=".App"
    android:debuggable="true" ... >
```

Secure pattern:
```xml
<!-- Release builds: debuggable defaults to false; never set it explicitly. -->
<application
    android:name=".App" ... >
```

### 8. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** service .SyncService is exported and declares no android:permission [static class: com.secaudit.fixture.v1only.SyncService] (CVSS 7.1, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported service reachable by any third-party app without permission guard)

**Remediation example (XML):** insecure vs. secure pattern. — Export only components that must be reachable; when one must be, guard it with a signature-level android:permission and validate every incoming Intent.

Insecure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="true" ... />
```

Secure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="false" ... />
```

### 9. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** provider .LeakyProvider is exported and declares no android:permission [static class: com.secaudit.fixture.v1only.LeakyProvider] (CVSS 7.1, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`)
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported provider reachable by any third-party app without permission guard)

**Remediation example (XML):** insecure vs. secure pattern. — Export only components that must be reachable; when one must be, guard it with a signature-level android:permission and validate every incoming Intent.

Insecure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="true" ... />
```

Secure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="false" ... />
```

### 10. network_security_config weaknesses

- **ID:** MANIFEST-NETSEC-CFG
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `apktool/res/xml/network_security_config.xml`
- **Evidence:** base-config cleartextTrafficPermitted=true (apktool/res/xml/network_security_config.xml); domain-config cleartextTrafficPermitted=true (apktool/res/xml/network_security_config.xml); trusts user-installed CAs (apktool/res/xml/network_security_config.xml)
- **CWE:** CWE-16
- **Description:** Cleartext domains, user-trust anchors, or missing certificate pinning in the app's network security config. Sections the platform honours only in debuggable builds (debug-overrides and the user trust anchors they add) are downgraded to info on release-signed builds, where they are inert.
- **Impact:** Some or all traffic remains interceptable despite a modern TLS configuration.
- **Remediation:** cleartextTrafficPermitted=false globally, pin-set for critical hosts, and no user-trust anchors.
- **Verification:** decoded res/xml/network_security_config*.xml

**Remediation example (XML):** insecure vs. secure pattern. — Cleartext domains and user-installed trust anchors keep traffic interceptable despite TLS; forbid cleartext globally, trust system anchors only, and pin critical hosts where pinning is required.

Insecure pattern:
```xml
<network-security-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">example.net</domain>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </domain-config>
</network-security-config>
```

Secure pattern:
```xml
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
```

### 11. Weak cipher mode (ECB / no IV)

- **ID:** CRYPTO-ECB
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:89`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: encryptEcb] (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:89`
- **CWE:** CWE-327
- **Description:** ECB mode (and bare Cipher.getInstance("AES"), which defaults to ECB/PKCS5 on Android) leaks plaintext structure; identical blocks map to identical ciphertext.
- **Remediation:** Use an authenticated cipher mode such as AES/GCM/NoPadding with a fresh random IV/nonce per message.
- **Verification:** Confirm Cipher.getInstance no longer requests */ECB/* and that each encryption call passes a fresh IvParameterSpec/GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
```

**Remediation example (Java):** insecure vs. secure pattern. — Identical plaintext blocks encrypt to identical ciphertext under ECB; GCM keeps blocks indistinguishable and adds integrity.

Insecure pattern:
```java
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, key);
```

Secure pattern:
```java
// Authenticated encryption with a fresh random nonce per message.
byte[] nonce = new byte[12];
new SecureRandom().nextBytes(nonce);
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
```

### 12. Dynamic code loading (DexClassLoader)

- **ID:** IPC-DYNAMIC-LOAD
- **Severity:** High
- **MASVS:** MASVS-RESILIENCE-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:16`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static call site: loadPlugin] (CVSS 7.8, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)
**More:** `com/secaudit/fixture/VulnApp.java:16`, `com/secaudit/fixture/VulnApp.java:125`
  - `com/secaudit/fixture/VulnApp.java:125`: `new DexClassLoader(str, null, null, null);`
- **CWE:** CWE-470
- **Description:** Runtime-loaded code cannot be statically audited and is a common hiding place.
- **Remediation:** Remove DexClassLoader/PathClassLoader/InMemoryDexClassLoader usage unless there is a reviewed reason; ship code in the APK.
- **Verification:** List all dynamic class loading call sites and confirm the source path/class bytes are trusted and integrity-checked.
```text
import dalvik.system.DexClassLoader;
```

**Remediation example (Java):** insecure vs. secure pattern. — Runtime-loaded DEX code hides behaviour from static analysis and is a common hiding place for malicious payloads; remove dynamic loading unless there is a reviewed, integrity-checked reason.

Insecure pattern:
```java
// Code downloaded at runtime cannot be statically audited.
DexClassLoader loader = new DexClassLoader(downloadedDexPath, optimizedDir, null, getClassLoader());
Class<?> plugin = loader.loadClass("com.example.Plugin");
```

Secure pattern:
```java
// Ship reviewed code in the APK and reference it directly.
Class<?> plugin = com.example.Plugin.class;
```

### 13. Cleartext HTTP endpoint in Kotlin coroutine / suspending call

- **ID:** NET-CLEARTEXT
- **Also Reported As:** KT-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:28`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.KotlinSample] (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:28`
- **CWE:** CWE-319
- **Description:** Cleartext HTTP or WebSocket endpoint used within Kotlin coroutine or suspending function.
- **Remediation:** Use HTTPS for all network endpoints invoked within Kotlin coroutines and suspending functions.
- **Verification:** Search Kotlin coroutine and network call sites for cleartext http:// or ws:// URLs.
```text
public final Object fetchExternalData(Continuation<? super String> continuation) {
```

**Remediation example (Java):** insecure vs. secure pattern. — Plain HTTP and WS endpoints expose every byte to on-path observers; move the endpoint to TLS instead of relying on a permissive network security config.

Insecure pattern:
```java
HttpURLConnection conn = (HttpURLConnection) new URL(
        "http://api.internal.example.net/v1/status").openConnection();
```

Secure pattern:
```java
HttpURLConnection conn = (HttpURLConnection) new URL(
        "https://api.internal.example.net/v1/status").openConnection();
```

### 14. Cleartext HTTP endpoint in code

- **ID:** NET-CLEARTEXT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:29`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 2 file(s) (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:29`, `com/secaudit/fixture/VulnApp.java:71`
  - `com/secaudit/fixture/VulnApp.java:71`: `new URL("http://api.sec-fixture.test/v1/balance").openConnection();`
- **CWE:** CWE-319
- **Description:** Plain HTTP exposes traffic to interception on hostile networks.
- **Remediation:** Replace http:// endpoints with https:// and remove cleartext exceptions from network_security_config.
- **Verification:** Search sources for http:// literals and confirm network_security_config permits cleartext only where unavoidable.
```text
URL url = new URL("http://api.insecure.org/feed");
```

**Remediation example (Java):** insecure vs. secure pattern. — Plain HTTP and WS endpoints expose every byte to on-path observers; move the endpoint to TLS instead of relying on a permissive network security config.

Insecure pattern:
```java
HttpURLConnection conn = (HttpURLConnection) new URL(
        "http://api.internal.example.net/v1/status").openConnection();
```

Secure pattern:
```java
HttpURLConnection conn = (HttpURLConnection) new URL(
        "https://api.internal.example.net/v1/status").openConnection();
```

### 15. Hardcoded JSON Web Token (JWT)

- **ID:** SECRET-JWT-TOKEN
- **Severity:** High
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:31`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static call site: logSession] (CVSS 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:31`, `com/secaudit/fixture/VulnApp.java:130`
  - `com/secaudit/fixture/VulnApp.java:130`: `Log.e("Http", "Authorization: Bearer [REDACTED_JWT]");`
- **CWE:** CWE-798
- **Description:** Hardcoded JWT found in APK; may grant persistent session privileges or bypass authentication.
- **Remediation:** Remove hardcoded JWT tokens from code; request dynamic tokens from your OAuth/OIDC authorization server.
- **Verification:** Search sources for eyJ* tokens and verify tokens are obtained via runtime network authentication.
```text
public static final String AUTH_TOKEN = "[REDACTED]";
```

**Remediation example (Java):** insecure vs. secure pattern. — Hardcoded JWTs grant persistent session privileges to anyone extracting the APK; obtain short-lived tokens from your authorization server at runtime and rotate anything exposed.

Insecure pattern:
```java
// A baked-in session token keeps working for every install of this build.
String bundledSession = "header.payload.signature";
```

Secure pattern:
```java
// Fresh token from the OAuth/OIDC authorization server for this session.
String sessionToken = authServer.exchangeCodeForToken(authorizationCode);
```

### 16. WebView file/universal access from file URLs enabled

- **ID:** WEB-FILE-ACCESS
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:77`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static call site: configureWebView] (CVSS 8.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:77`, `com/secaudit/fixture/VulnApp.java:78`
  - `com/secaudit/fixture/VulnApp.java:78`: `settings.setAllowUniversalAccessFromFileURLs(true);`
- **CWE:** CWE-79
- **Description:** Allows file:// pages to reach local data and other origins.
- **Remediation:** Set setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false), and setAllowUniversalAccessFromFileURLs(false).
- **Verification:** Confirm all three WebView file-access settings are false in every WebView configuration path.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setAllowFileAccessFromFileURLs(true);
```

**Remediation example (Java):** insecure vs. secure pattern. — File access from file URLs crosses origin boundaries; WebViewAssetLoader serves local content under a normal https:// origin with standard origin rules.

Insecure pattern:
```java
// file:// pages may read local files and cross origin boundaries.
WebSettings settings = webView.getSettings();
settings.setAllowFileAccess(true);
settings.setAllowFileAccessFromFileURLs(true);
settings.setAllowUniversalAccessFromFileURLs(true);
```

Secure pattern:
```java
// Bundled content is served under an https:// origin via WebViewAssetLoader.
WebSettings settings = webView.getSettings();
settings.setAllowFileAccess(false);
settings.setAllowFileAccessFromFileURLs(false);
settings.setAllowUniversalAccessFromFileURLs(false);
```

### 17. JavaScript bridge exposed to WebView

- **ID:** WEB-JS-BRIDGE
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:79`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: configureWebView] (CVSS 8.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:79`
- **CWE:** CWE-749
- **Description:** Injected objects are reachable by any page the WebView loads.
- **Remediation:** Remove addJavascriptInterface or expose only a minimal, validated @JavascriptInterface API to trusted origins.
- **Verification:** Enumerate addJavascriptInterface targets and confirm each exposed method validates input and is not reachable from arbitrary remote content.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
webView.addJavascriptInterface(new Bridge(), "nativeBridge");
```

**Remediation example (Java):** insecure vs. secure pattern. — Any page loaded in the WebView can call a bridged object; keep the surface minimal, annotate every exposed method, and never attach a bridge to untrusted content.

Insecure pattern:
```java
// Every public method of the object is callable from any loaded page.
webView.addJavascriptInterface(legacyBridge, "Native");
```

Secure pattern:
```java
// Only annotated methods are exposed, and only to first-party content.
public class AuditedBridge {
    @JavascriptInterface
    public String readPublicStatus() { return statusProvider.publicSummary(); }
}
webView.addJavascriptInterface(new AuditedBridge(), "Native");
```

### 18. Insecure WebViewClient object expression in Kotlin

- **ID:** WEB-SSL-ERROR
- **Also Reported As:** KT-WEBVIEW-CLIENT
- **Severity:** High
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:19`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.KotlinSample] (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:19`
- **CWE:** CWE-295
- **Description:** Kotlin WebViewClient object expression proceeds through SSL errors unconditionally.
- **Remediation:** Reject invalid SSL certificates in onReceivedSslError by calling handler.cancel().
- **Verification:** Inspect Kotlin WebViewClient implementations to ensure handler.proceed() is not called on SSL errors.
- **Trust Boundary:** `remote_or_untrusted_no_bridge` — remote/dynamic URL or TLS/redirect handler without addJavascriptInterface bridge
```text
private final WebViewClient client = new WebViewClient() { // from class: com.secaudit.fixture.KotlinSample$client$1
```

**Remediation example (Java):** insecure vs. secure pattern. — handler.proceed() accepts expired, self-signed, and wrong-host certificates; cancelling keeps every TLS error fatal.

Insecure pattern:
```java
// Proceeds through every certificate error: silent man-in-the-middle.
public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
    handler.proceed();
}
```

Secure pattern:
```java
public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
    handler.cancel(); // TLS failures stay fatal, as the platform intends
}
```

### 19. WebView universal file access enabled

- **ID:** WEB-UNIVERSAL-FILE-ACCESS
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:78`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: configureWebView] (CVSS 8.1, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:78`
- **CWE:** CWE-79
- **Description:** file:// content may then request any origin, letting local files be read by injected script.
- **Remediation:** Keep setAllowUniversalAccessFromFileURLs(false) (the default) and serve page assets over https.
- **Verification:** Search WebSettings setup code for setAllowUniversalAccessFromFileURLs(true).
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setAllowUniversalAccessFromFileURLs(true);
```

**Remediation example (Java):** insecure vs. secure pattern. — Keep universal access from file URLs off (the default) and serve page assets over https:// (for example via WebViewAssetLoader) instead of file URLs.

Insecure pattern:
```java
// file:// content may then request any origin, exposing local files to injected script.
webSettings.setAllowUniversalAccessFromFileURLs(true);
```

Secure pattern:
```java
webSettings.setAllowUniversalAccessFromFileURLs(false);
```

### 20. android:allowBackup=true (data extractable via backup transport)

- **ID:** MANIFEST-ALLOWBACKUP
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** android:allowBackup="true" (CVSS 4.6, `CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
- **CWE:** CWE-530
- **Description:** Backup-enabled apps can have their private data exported by a malicious backup transport on the device.
- **Impact:** Extraction of tokens/sessions from app storage without root.
- **Remediation:** Set android:allowBackup=false, or restrict it with androidx.androidx backup rules; exclude sensitive files explicitly.
- **Verification:** Decoded AndroidManifest.xml carries android:allowBackup="true".

**Remediation example (XML):** insecure vs. secure pattern. — Backup transports can export app data off-device; disable backup or exclude sensitive files via dataExtractionRules (API 31+) and fullBackupContent.

Insecure pattern:
```xml
<application
    android:allowBackup="true" ... >
```

Secure pattern:
```xml
<application
    android:allowBackup="false"
    android:dataExtractionRules="@xml/data_extraction_rules"
    android:fullBackupContent="@xml/backup_rules" ... >
```

### 21. Deep link / App Link handler on exported component

- **ID:** MANIFEST-DEEPLINK
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-3
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** .MainActivity <- secureaudit://login (CVSS 5.4, `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N`)
- **CWE:** CWE-939
- **Description:** URL schemes handled by exported components are attacker-reachable from a browser or another app.
- **Impact:** Parameter tampering, open redirect, forced WebView loads, prompt-injection into loaded content.
- **Remediation:** Validate origin of the caller (Android App Links with autoVerify), whitelist hosts and sanitize every parameter.
- **Verification:** Decoded AndroidManifest.xml <intent-filter> with <data android:scheme>.
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard; consumes extras: callback, extra)

**Remediation example (XML):** insecure vs. secure pattern. — Custom schemes have no owner verification; prefer verified App Links for sensitive flows and validate every incoming parameter before use.

Insecure pattern:
```xml
<intent-filter>
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="myapp" android:host="open" />
</intent-filter>
```

Secure pattern:
```xml
<!-- App Links: autoVerify binds the host through the assetlinks statement. -->
<intent-filter android:autoVerify="true">
    <action android:name="android.intent.action.VIEW" />
    <category android:name="android.intent.category.DEFAULT" />
    <category android:name="android.intent.category.BROWSABLE" />
    <data android:scheme="https" android:host="app.example.net" />
</intent-filter>
```

### 22. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity .SecretActivity is exported and declares no android:permission [static class: com.secaudit.fixture.v1only.SecretActivity]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported activity reachable by any third-party app without permission guard)

**Remediation example (XML):** insecure vs. secure pattern. — Export only components that must be reachable; when one must be, guard it with a signature-level android:permission and validate every incoming Intent.

Insecure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="true" ... />
```

Secure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="false" ... />
```

### 23. Exported component without permission guard

- **ID:** MANIFEST-EXPORTED-NO-PERM
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** receiver .BootReceiver is exported and declares no android:permission [static class: com.secaudit.fixture.v1only.BootReceiver]
- **CWE:** CWE-926
- **Description:** Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).
- **Impact:** Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.
- **Remediation:** Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.
- **Verification:** Decoded AndroidManifest.xml: exported="true" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).
- **Reachability:** `any_app` — (Exported receiver reachable by any third-party app without permission guard)

**Remediation example (XML):** insecure vs. secure pattern. — Export only components that must be reachable; when one must be, guard it with a signature-level android:permission and validate every incoming Intent.

Insecure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="true" ... />
```

Secure pattern:
```xml
<service
    android:name=".SyncService"
    android:exported="false" ... />
```

### 24. APK signed with legacy v1 JAR scheme only

- **ID:** MANIFEST-V1-ONLY-SIGNING
- **Severity:** Medium
- **MASVS:** MASVS-RESILIENCE-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `APK signature`
- **Evidence:** APK is signed with legacy v1 JAR scheme only; missing v2/v3 signature schemes (schemes: v1 scheme (JAR signing)) (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:N`)
- **CWE:** CWE-345
- **Description:** The APK is signed only with the legacy v1 JAR signing scheme without APK Signature Scheme v2/v3 protection. v1 signatures do not protect ZIP metadata and are vulnerable to Janus (CVE-2017-13156) and APK tampering.
- **Impact:** An attacker can modify APK archive contents or exploit Janus vulnerability to execute code without invalidating the v1 signature on older platforms.
- **Remediation:** Sign release builds with apksigner using both v2 and v3 signing schemes (--v2-signing-enabled true --v3-signing-enabled true).
- **Verification:** Run `apksigner verify --verbose <apk>` and confirm 'Verified using v2 scheme: true' or 'v3 scheme: true'.

### 25. Legacy/deprecated cipher or hash

- **ID:** CRYPTO-LEGACY
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:121`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: legacyDigest] (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:121`
- **CWE:** CWE-327
- **Description:** MD5/SHA-1, HmacMD5, SHA1withRSA, and DES-family primitives are unsuitable for cryptographic security; non-security contexts (cache keys, filenames, download hashes) are downgraded to info.
- **Remediation:** Replace MD5/SHA-1 and DES/RC4-family primitives with SHA-256+ or AES/GCM as appropriate for the use case.
- **Verification:** Search decompiled sources for MessageDigest.getInstance("MD5"/"SHA-1") and DES-family Cipher instances.
```text
return MessageDigest.getInstance("MD5").digest(str.getBytes());
```

**Remediation example (Java):** insecure vs. secure pattern. — MD5 and SHA-1 are collision-broken, and the DES/RC4 family plus HmacMD5 are unsuitable for security purposes; use SHA-256+ and modern primitives.

Insecure pattern:
```java
byte[] integrity = MessageDigest.getInstance("MD5").digest(data);
```

Secure pattern:
```java
byte[] integrity = MessageDigest.getInstance("SHA-256").digest(data);
```

### 26. Cleartext HTTP endpoint in native code

- **ID:** NATIVE-CLEARTEXT
- **Severity:** Medium
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: Plain HTTP inside a native library exposes traffic to interception on hostile networks. (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-319
- **Description:** Plain HTTP inside a native library exposes traffic to interception on hostile networks.
- **Remediation:** Move the endpoint to https:// and rebuild the native library; enforce TLS at the platform network stack.
- **Verification:** Run `strings` on lib/<abi>/*.so and confirm no http:// endpoints remain.
```text
http://192.168.1.50:8080/data
```

### 27. Data written to world-readable external storage

- **ID:** STORE-EXTERNAL
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:150`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.VulnApp] (CVSS 5.5, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:150`, `com/secaudit/fixture/VulnApp.java:156`
  - `com/secaudit/fixture/VulnApp.java:156`: `new FileOutputStream(String.valueOf(Environment.getExternalStorageDirectory()) + "/secret.jpg").write(bArr);`
- **CWE:** CWE-312
- **Description:** Legacy shared-storage paths are world-readable by peer apps on most devices.
- **Remediation:** Keep app data in app-private storage or getExternalFilesDir with scoped storage; never write sensitive data to world-readable external storage.
- **Verification:** Check FileOutputStream/getExternalStorageDirectory usage for sensitive paths and permissions.
```text
new FileOutputStream("/sdcard/audit_dump.txt").write(str.getBytes());
```

**Remediation example (Java):** insecure vs. secure pattern. — Legacy public external storage is readable by other apps and desktop hosts; use app-private storage (or app-scoped directories for shareable files) and encrypt sensitive payloads regardless of location.

Insecure pattern:
```java
// World-readable legacy external path: peer apps and USB hosts can read it.
File exported = new File(Environment.getExternalStorageDirectory(), "exports/session.json");
```

Secure pattern:
```java
// App-scoped external directory: no permission needed, other apps cannot reach it.
File exported = new File(getExternalFilesDir(null), "exports/session.json");
```

### 28. Sensitive value written to SharedPreferences, DataStore, or private file without encryption

- **ID:** STORE-PLAINTEXT
- **Severity:** Medium
- **MASVS:** MASVS-STORAGE-1
- **Confidence:** likely
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:148`
- **Occurrences:** 4
- **Evidence:** 4 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.VulnApp] (CVSS 5.5, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:148`, `com/secaudit/fixture/VulnApp.java:156`
  - `com/secaudit/fixture/VulnApp.java:148`: `context.getSharedPreferences("creds", 0).edit().putString("auth_token", [REDACTED]).putString("user_pin", [REDACTED]).pu`
  - `com/secaudit/fixture/VulnApp.java:156`: `new FileOutputStream(String.valueOf(Environment.getExternalStorageDirectory()) + "/secret.jpg").write(bArr);`
- **CWE:** CWE-312
- **Description:** Plaintext credentials/PII in app-private SharedPreferences, unencrypted Jetpack DataStore, or files; readable when backup or root is available.
- **Remediation:** Encrypt sensitive values using Jetpack DataStore with Google Tink AEAD backed by AndroidKeyStore before persisting keys or files.
- **Verification:** Confirm token/password/secret keys are written only through Tink/AndroidKeyStore-encrypted DataStore or equivalent.
```text
context.getSharedPreferences("creds", 0).edit().putString("auth_token", [REDACTED]).putString("user_pin", [REDACTED]).putString("password", [REDACTED]).commit();
```

**Remediation example (Java):** insecure vs. secure pattern. — App-private storage is not encryption: backups, lost devices, and root access expose plaintext preferences; seal values with a Keystore-backed key (e.g. Tink AEAD) or keep them in the Keystore.

Insecure pattern:
```java
// Session state persisted as plaintext; backup or root can read it.
prefs.edit().putString(KEY_SESSION_STATE, sessionJson).apply();
```

Secure pattern:
```java
// Seal the payload with a Keystore-backed key before persisting.
byte[] sealed = aead.encrypt(sessionJson.getBytes(StandardCharsets.UTF_8),
        associatedData);
prefs.edit().putString(KEY_SESSION_STATE,
        Base64.encodeToString(sealed, Base64.NO_WRAP)).apply();
```

### 29. Weak SDK levels or missing latest-platform protections

- **ID:** MANIFEST-SDK
- **Severity:** Low
- **MASVS:** MASVS-CODE-1
- **Confidence:** confirmed
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** targetSdkVersion=29 (CVSS 2.9, `CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N`)
- **CWE:** CWE-1104
- **Description:** minSdk/targetSdk levels that leave the app on outdated platform hardening.
- **Impact:** Legacy permission model, cleartext defaults, and unpatched platform behaviors.
- **Remediation:** Raise targetSdk to a current level and retire support for legacy Android versions.
- **Verification:** Decoded AndroidManifest.xml uses-sdk.

**Remediation example (XML):** insecure vs. secure pattern. — Legacy min/target SDK levels leave the app on old platform hardening (legacy permissions, cleartext defaults, unpatched behaviours); raise targetSdk to a current level and retire unsupported Android versions.

Insecure pattern:
```xml
<uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
```

Secure pattern:
```xml
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35" />
```

### 30. Exported component inventory

- **ID:** MANIFEST-EXPORTED-COMPONENTS
- **Severity:** Informational
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** confirmed
- **Kind:** `observation`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Exploitability:** `not_applicable`
- **Source:** static
- **Location:** `AndroidManifest.xml`
- **Evidence:** activity:.MainActivity(launcher-exempt); activity:.SecretActivity; service:.SyncService; receiver:.BootReceiver; provider:.LeakyProvider
- **CWE:** CWE-926
- **Description:** Full inventory of exported components and whether they are permission-guarded or launcher-exempt.
- **Impact:** Inventory finding for triage of the dynamic component-probing stage.
- **Remediation:** Review each entry and confirm it is intentional.
- **Verification:** Decoded AndroidManifest.xml export analysis.
- **Reachability:** `any_app` — (5 any app; 0 unresolved edge(s))

### 31. Hardware keystore integration indicator in native library

- **ID:** NATIVE-KEYSTORE
- **Severity:** Informational
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** confirmed
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: Informational: Android KeyStore or hardware-backed keystore integration referenced in native library.
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-922
- **Description:** Informational: Android KeyStore or hardware-backed keystore integration referenced in native library.
- **Remediation:** Informational: use Android KeyStore or Keymaster/Keymint TEE for cryptographic key protection.
- **Verification:** Confirm cryptographic operations delegate to hardware-backed keystore implementations.
```text
AndroidKeyStore
```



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
| `com.secaudit.fixture.KotlinSample` | `remote_or_untrusted_no_bridge` | none statically observed | js=false; sslProceed |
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
- Static coverage limitation: native scan skipped ELF hardening on 1 non-ELF or truncated .so file(s): lib/arm64-v8a/libnative-test.so.
- Static coverage limitation: resource scan skipped 1 binary or NUL-byte file(s).

## Software Bill of Materials (SBOM)

SCA stage was not run; bundled library inventory not assessed.

## Appendix B — Analyst triage (unverified leads)

**Count:** 18

_Potential findings represent heuristic leads that carry reduced weight (0.35) in the risk score and cannot fail `--fail-on` unless `--fail-on-confidence potential` is selected; a new lead can still trip `--fail-on-regression`._

### B1. Hardcoded credential-shaped literal

- **ID:** SECRET-ASSIGN
- **Severity:** Critical
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:17`
- **Occurrences:** 4
- **Evidence:** 4 occurrence(s) across 2 file(s)
**More:** `com/secaudit/fixture/KotlinSample.java:17`, `com/secaudit/fixture/VulnApp.java:30`, `com/secaudit/fixture/VulnApp.java:31`, `com/secaudit/fixture/VulnApp.java:32`
  - `com/secaudit/fixture/VulnApp.java:30`: `public static final String API_KEY = "[REDACTED]";`
  - `com/secaudit/fixture/VulnApp.java:31`: `public static final String AUTH_TOKEN = "[REDACTED]";`
  - `com/secaudit/fixture/VulnApp.java:32`: `private static final String DB_PASSWORD = "[REDACTED]";`
- **CWE:** CWE-798
- **Description:** Credential-shaped literal assigned to a sensitive key name; verify whether key is restricted or public configuration.
- **Remediation:** Move credentials out of source/APK into server-issued tokens, Android Keystore, or build-time injection excluded from artifacts; rotate any exposed value.
- **Verification:** Manually triage each match to confirm whether it is a real secret; rotate confirmed secrets.
```text
public static final String API_SECRET_TOKEN = "[REDACTED]";
```

**Remediation example (Java):** insecure vs. secure pattern. — Hardcoded credential-shaped literals are compromised the moment the APK ships; remove them from source, rotate exposed values, and fetch short-lived server-issued credentials at runtime.

Insecure pattern:
```java
// Any credential shipped in source or the APK is public after extraction.
static final String SERVICE_VALUE = "bundled-dev-value";
```

Secure pattern:
```java
// Short-lived, user-scoped credential issued by the authenticated backend.
String serviceValue = authenticatedSession.getServiceCredential();
```

### B2. Key material stored outside Android Keystore

- **ID:** CRYPTO-KEYSTORE
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:90`
- **Occurrences:** 3
- **Evidence:** 3 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.VulnApp] (CVSS 7.7, `CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:90`, `com/secaudit/fixture/VulnApp.java:98`, `com/secaudit/fixture/VulnApp.java:104`
  - `com/secaudit/fixture/VulnApp.java:98`: `cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(bArr));`
  - `com/secaudit/fixture/VulnApp.java:104`: `cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8,`
- **CWE:** CWE-922
- **Description:** Keys derived from string literals live in the APK and are extractable.
- **Remediation:** Create keys inside AndroidKeyStore (KeyGenParameterSpec) or derive them from a keystore-held master key; never build SecretKeySpec from a literal.
- **Verification:** Confirm SecretKeySpec is not constructed from hardcoded bytes and Cipher.init uses a KeyStore key.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"));
```

**Remediation example (Java):** insecure vs. secure pattern. — Keys generated inside AndroidKeyStore are non-exportable; a SecretKeySpec built from in-app bytes lives in the APK and in process memory.

Insecure pattern:
```java
// Key material derived from in-app bytes is extractable from the APK.
SecretKey key = new SecretKeySpec(keyMaterial, "AES");
```

Secure pattern:
```java
// Load the existing AndroidKeyStore key; the raw bytes never leave the keystore.
KeyStore keyStore = KeyStore.getInstance("AndroidKeyStore");
keyStore.load(null);
SecretKey key = (SecretKey) keyStore.getKey("session_key", null);
```

### B3. Hardcoded IV / salt in crypto setup

- **ID:** CRYPTO-STATICIV
- **Severity:** High
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:104`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: encryptStaticIv] (CVSS 7.4, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:104`
  - `com/secaudit/fixture/VulnApp.java:104`: `cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8,`
- **CWE:** CWE-1204
- **Description:** Static IV/salt defeats semantic security; must be random per record.
- **Remediation:** Never hardcode IVs or salts; generate them with SecureRandom and store only the per-record IV with the ciphertext.
- **Verification:** Inspect crypto setup for byte[] constants passed to IvParameterSpec/Arrays.copyOf.
```text
cipher.init(1, new SecretKeySpec("[REDACTED]".getBytes(), "AES"), new IvParameterSpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}));
```

**Remediation example (Java):** insecure vs. secure pattern. — An IV must be unpredictable and unique per encryption; only a random IV generated at encryption time qualifies.

Insecure pattern:
```java
// Fixed IV: identical records encrypt to identical ciphertext prefixes.
byte[] iv = new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
```

Secure pattern:
```java
// Fresh random IV per record, stored (publicly) next to the ciphertext.
byte[] iv = new byte[16];
new SecureRandom().nextBytes(iv);
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
```

### B4. Runtime command execution

- **ID:** IPC-EXEC
- **Severity:** High
- **MASVS:** MASVS-PLATFORM-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:142`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: runRootCheck] (CVSS 7.8, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`)
**More:** `com/secaudit/fixture/VulnApp.java:142`
- **CWE:** CWE-78
- **Description:** Native execution widens impact of any code-exec flaw.
- **Remediation:** Avoid Runtime.exec/ProcessBuilder where possible; if required, use fixed commands with allowlisted arguments and no user input.
- **Verification:** Review every Runtime/ProcessBuilder call for attacker-controlled command or argument construction.
```text
Runtime.getRuntime().exec(new String[]{"su", "-c", "id"});
```

**Remediation example (Java):** insecure vs. secure pattern. — Command execution through Runtime.exec/ProcessBuilder with concatenated input is shell injection; avoid processes where possible, and otherwise use a fixed argv array with allow-listed arguments and no shell.

Insecure pattern:
```java
// Caller-controlled text is interpreted by a shell.
Runtime.getRuntime().exec("sh -c " + userCommand);
```

Secure pattern:
```java
// No shell: a fixed binary with an argv array and validated arguments only.
Process process = new ProcessBuilder("/system/bin/ping", "-c", "1", validatedHost).start();
```

### B5. Hardcoded credential-shaped literal

- **ID:** SECRET-ASSIGN
- **Severity:** High
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `assets/config.json:3`
- **Evidence:** Hardcoded credential in resource file (High-entropy (3.91 bits/char) credential literal assigned to sensitive key 'client_secret'); surface: resource (CVSS 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
- **CWE:** CWE-798
- **Description:** Credential-shaped literal assigned to a sensitive key name; verify whether key is restricted or public configuration.
- **Remediation:** Move credentials out of source/APK into server-issued tokens, Android Keystore, or build-time injection excluded from artifacts; rotate any exposed value.
- **Verification:** Manually triage each match to confirm whether it is a real secret; rotate confirmed secrets.
```text
"client_secret": "[REDACTED]"
```

**Remediation example (Java):** insecure vs. secure pattern. — Hardcoded credential-shaped literals are compromised the moment the APK ships; remove them from source, rotate exposed values, and fetch short-lived server-issued credentials at runtime.

Insecure pattern:
```java
// Any credential shipped in source or the APK is public after extraction.
static final String SERVICE_VALUE = "bundled-dev-value";
```

Secure pattern:
```java
// Short-lived, user-scoped credential issued by the authenticated backend.
String serviceValue = authenticatedSession.getServiceCredential();
```

### B6. Hardcoded credential in Kotlin companion object

- **ID:** SECRET-ASSIGN
- **Also Reported As:** KT-COMPANION-SECRET
- **Severity:** High
- **MASVS:** MASVS-STORAGE-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:15`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.KotlinSample] (CVSS 7.5, `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:15`
- **CWE:** CWE-798
- **Description:** Hardcoded credential constant defined in Kotlin companion object.
- **Remediation:** Move sensitive credentials out of Kotlin companion objects into secure backend services or Android KeyStore.
- **Verification:** Inspect companion objects in Kotlin source files to ensure no API keys or secrets are embedded.
```text
public final class KotlinSample {
```

**Remediation example (Java):** insecure vs. secure pattern. — Hardcoded credential-shaped literals are compromised the moment the APK ships; remove them from source, rotate exposed values, and fetch short-lived server-issued credentials at runtime.

Insecure pattern:
```java
// Any credential shipped in source or the APK is public after extraction.
static final String SERVICE_VALUE = "bundled-dev-value";
```

Secure pattern:
```java
// Short-lived, user-scoped credential issued by the authenticated backend.
String serviceValue = authenticatedSession.getServiceCredential();
```

### B7. Hardcoded initialization vector in Kotlin (byteArrayOf)

- **ID:** CRYPTO-STATICIV
- **Also Reported As:** KT-STATIC-IV
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/KotlinSample.java:18`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.KotlinSample] (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/KotlinSample.java:18`
- **CWE:** CWE-1204
- **Description:** Hardcoded byte array used as initialization vector or cryptographic parameter in Kotlin.
- **Remediation:** Generate random IVs for encryption with SecureRandom; do not use hardcoded byteArrayOf.
- **Verification:** Confirm IvParameterSpec is initialized with dynamically generated random bytes.
```text
private final byte[] insecureIv = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
```

**Remediation example (Java):** insecure vs. secure pattern. — An IV must be unpredictable and unique per encryption; only a random IV generated at encryption time qualifies.

Insecure pattern:
```java
// Fixed IV: identical records encrypt to identical ciphertext prefixes.
byte[] iv = new byte[]{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
```

Secure pattern:
```java
// Fresh random IV per record, stored (publicly) next to the ciphertext.
byte[] iv = new byte[16];
new SecureRandom().nextBytes(iv);
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
```

### B8. Untrusted Intent extra consumed without validation

- **ID:** IPC-EXPLICIT-INTENT
- **Severity:** Medium
- **MASVS:** MASVS-PLATFORM-3
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:111`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static call site: handleIntent] (CVSS 5.5, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:111`, `com/secaudit/fixture/VulnApp.java:113`
  - `com/secaudit/fixture/VulnApp.java:113`: `activity.getIntent().getParcelableExtra("extra");`
- **CWE:** CWE-20
- **Description:** Intent extras from exported components are attacker-controlled.
- **Remediation:** Validate type, action, package, and every extra of incoming Intents; reject unexpected extras and verify caller permissions on exported components.
- **Verification:** Trace getStringExtra/getParcelableExtra/getSerializableExtra values to their use; confirm exported components check permissions and input.
```text
String stringExtra = intent.getStringExtra("callback");
```

**Remediation example (Java):** insecure vs. secure pattern. — Extras of exported components are attacker-controlled; validate the type, action, package, and every value (here the host allow-list) before acting on them.

Insecure pattern:
```java
String target = intent.getStringExtra("next_url");
webView.loadUrl(target);
```

Secure pattern:
```java
String target = intent.getStringExtra("next_url");
if (!trustedHosts.contains(Uri.parse(target).getHost())) {
    return;
}
webView.loadUrl(target);
```

### B9. Possibly sensitive data written to logcat

- **ID:** LOG-SENSITIVE
- **Severity:** Medium
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:129`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static call site: logSession] (CVSS 5.5, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:129`, `com/secaudit/fixture/VulnApp.java:130`
  - `com/secaudit/fixture/VulnApp.java:130`: `Log.e("Http", "Authorization: Bearer [REDACTED_JWT]");`
- **CWE:** CWE-532
- **Description:** Logcat is readable by any app with READ_LOGS on older platforms.
- **Remediation:** Remove sensitive values from Log.* calls or gate them behind a debug-only, redacted logger.
- **Verification:** Search Log.* calls for tokens/passwords/PII and confirm release builds disable verbose logging.
```text
Log.d("Session", "token=" + str);
```

**Remediation example (Java):** insecure vs. secure pattern. — logcat is readable by other apps on older platforms and captured in bug reports; log events and counts, never identifiers, tokens, or payloads.

Insecure pattern:
```java
// Identifiers and credential material land in the system log buffer.
Log.d(TAG, "Login succeeded for " + accountName + " pin=" + pinCode);
```

Secure pattern:
```java
if (BuildConfig.DEBUG) {
    Log.d(TAG, "Login attempt completed"); // event only: no identifiers, no values
}
```

### B10. Cleartext IP address endpoint in native library

- **ID:** NATIVE-CLEARTEXT
- **Also Reported As:** NATIVE-CLEARTEXT-IP
- **Severity:** Medium
- **MASVS:** MASVS-NETWORK-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: Hardcoded cleartext IP endpoint identified in native library strings. (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-319
- **Description:** Hardcoded cleartext IP endpoint identified in native library strings.
- **Remediation:** Use HTTPS endpoints with valid domain names instead of cleartext IP addresses.
- **Verification:** Search native strings for http:// and ws:// IP addresses and replace with HTTPS domains.
```text
http://192.168.1.50:8080/data
```

### B11. ECB cipher mode pattern in native library

- **ID:** NATIVE-CRYPTO-ECB
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: ECB mode pattern identified in native library strings; ECB mode lacks semantic security. (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-327
- **Description:** ECB mode pattern identified in native library strings; ECB mode lacks semantic security.
- **Remediation:** Use authenticated ciphers like AES-GCM; avoid ECB mode in native code.
- **Verification:** Verify native cipher configurations do not specify ECB mode.
```text
EVP_aes_128_ecb
```

### B12. Hardcoded initialization vector pattern in native library

- **ID:** NATIVE-CRYPTO-STATIC-IV
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: Hardcoded initialization vector pattern identified in native library strings. (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-1204
- **Description:** Hardcoded initialization vector pattern identified in native library strings.
- **Remediation:** Generate random IVs using a cryptographically secure random generator in native code.
- **Verification:** Inspect native crypto initialization to ensure static IVs are replaced with fresh random bytes.
```text
static_iv=[REDACTED]
```

### B13. Weak or legacy cryptographic primitive in native library

- **ID:** NATIVE-CRYPTO-WEAK
- **Severity:** Medium
- **MASVS:** MASVS-CRYPTO-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `lib/arm64-v8a/libnative-test.so`
- **Evidence:** 1 literal(s) in 1 library(ies); impact: Deprecated or weak cryptographic primitive identified in native library strings. (CVSS 5.9, `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N`)
**More:** `lib/arm64-v8a/libnative-test.so`
- **CWE:** CWE-327
- **Description:** Deprecated or weak cryptographic primitive identified in native library strings.
- **Remediation:** Replace legacy ciphers with AES-256 or ChaCha20 in native code.
- **Verification:** Confirm weak cipher primitives are removed from native source and binaries.
```text
DES_ecb_encrypt
```

### B14. Sensitive data broadcast without permission

- **ID:** PRIV-BROADCAST
- **Severity:** Medium
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:67`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: broadcastToken] (CVSS 5.5, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:67`
- **CWE:** CWE-927
- **Description:** Broadcasts carrying data are visible to any receiver-declaring app; plain no-payload notifications are reported as informational.
- **Remediation:** Use LocalBroadcastManager or protect sendBroadcast with a signature permission and validate extras; avoid broadcasting sensitive data.
- **Verification:** List sendBroadcast* call sites and confirm receiver permissions/scope.
```text
context.sendBroadcast(intent);
```

**Remediation example (Java):** insecure vs. secure pattern. — Broadcasts carrying data are visible to any listening app; restrict them to this package behind a signature permission, or use an in-process flow when only this app needs the event (no-payload notifications are informational).

Insecure pattern:
```java
// Session data is broadcast to every receiver-declaring app on the device.
Intent update = new Intent("com.example.SESSION");
update.putExtra("session_blob", sealedSession);
sendBroadcast(update);
```

Secure pattern:
```java
// Package-scoped and permission-guarded: only this app's own receivers.
Intent update = new Intent("com.example.SESSION").setPackage(getPackageName());
sendBroadcast(update, "com.example.permission.INTERNAL_ONLY");
```

### B15. JavaScript enabled in WebView

- **ID:** WEB-JS-ENABLED
- **Severity:** Low
- **MASVS:** MASVS-PLATFORM-2
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:76`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: configureWebView] (CVSS 3.1, `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N`)
**More:** `com/secaudit/fixture/VulnApp.java:76`
- **CWE:** CWE-749
- **Description:** Only an issue when combined with remote content or bridges.
- **Remediation:** Disable JavaScript unless required; when enabled, restrict file access, avoid bridges, and validate all navigations.
- **Verification:** Confirm setJavaScriptEnabled(true) is paired with safe file/URL access settings and no JS bridge.
- **Trust Boundary:** `unverified_origin` — bridge/file surface (bridge=nativeBridge, universal/file URL access enabled, SSL error proceed()) configured without static loadUrl() origin trace; do not assume remote JS exploitability without confirming loaded origin
```text
settings.setJavaScriptEnabled(true);
```

**Remediation example (Java):** insecure vs. secure pattern. — JavaScript is only a risk when combined with remote content or bridges; disable it by default, and when required restrict file access, avoid bridges, and validate every navigation.

Insecure pattern:
```java
// Scripting enabled for arbitrary remote content, with no compensating controls.
webSettings.setJavaScriptEnabled(true);
webView.loadUrl(remotePageUrl);
```

Secure pattern:
```java
// JavaScript stays off unless bundled first-party content truly requires it.
webSettings.setJavaScriptEnabled(false);
```

### B16. Symmetric cipher used without an IV

- **ID:** CRYPTO-NOIV
- **Severity:** Informational
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/VulnApp.java:95`
- **Occurrences:** 2
- **Evidence:** 2 occurrence(s) across 1 file(s) [static class: com.secaudit.fixture.VulnApp]
**More:** `com/secaudit/fixture/VulnApp.java:95`, `com/secaudit/fixture/VulnApp.java:103`
- **CWE:** CWE-329
- **Description:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Remediation:** Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.
- **Verification:** Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
```

**Remediation example (Java):** insecure vs. secure pattern. — Every CBC/CTR/GCM encryption needs a fresh, unpredictable IV generated at encryption time and stored (publicly) with the ciphertext; an IV that is never supplied cannot be reproduced at decryption time.

Insecure pattern:
```java
// No IV supplied at init time: the IV is implicit and cannot be reproduced to decrypt.
cipher.init(Cipher.ENCRYPT_MODE, key);
```

Secure pattern:
```java
// Fresh random IV per record, generated here and stored with the ciphertext.
byte[] iv = new byte[16];
new SecureRandom().nextBytes(iv);
cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(iv));
```

### B17. No FLAG_SECURE protection on activity

- **ID:** MANIFEST-FLAG-SECURE
- **Severity:** Informational
- **MASVS:** MASVS-PRIVACY-1
- **Confidence:** potential
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** no FLAG_SECURE in decompiled sources; sensitive activities without screen-capture protection: .SecretActivity
- **CWE:** CWE-200
- **Description:** No window FLAG_SECURE usage found in code.
- **Impact:** Screenshots and screen-recording of sensitive screens are possible.
- **Remediation:** Call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) on screens rendering credentials or financial data.
- **Verification:** Absence of FLAG_SECURE in decompiled sources.

**Remediation example (Java):** insecure vs. secure pattern. — Sensitive screens without FLAG_SECURE can be captured by screenshots, screen recording, and recents snapshots; set the flag on activities rendering credentials or financial data.

Insecure pattern:
```java
protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    setContentView(R.layout.payment);
}
```

Secure pattern:
```java
protected void onCreate(Bundle savedInstanceState) {
    super.onCreate(savedInstanceState);
    getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE);
    setContentView(R.layout.payment);
}
```

### B18. No certificate pinning declared

- **ID:** MANIFEST-NO-PINNING
- **Severity:** Informational
- **MASVS:** MASVS-NETWORK-2
- **Confidence:** potential
- **Kind:** `configuration_issue`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** ``
- **Evidence:** no pin-set in network_security_config and no CertificatePinner in code
- **CWE:** CWE-295
- **Description:** No pin-set / CertificatePinner evidence found in config or code.
- **Impact:** TLS interception with any CA cert would succeed where the client trusts it.
- **Remediation:** Pin public keys for high-value hosts (with a backup pin) using the standard OkHttp CertificatePinner or network_security_config pin-set.
- **Verification:** Absence of pin-set in res/xml/*.xml and CertificatePinner in decompiled code.

**Remediation example (XML):** insecure vs. secure pattern. — For high-value hosts, pin public keys (with a backup pin and a maintained expiration) via a network security config pin-set or an OkHttp CertificatePinner; replace the illustrated digests with the real SPKI hashes before shipping.

Insecure pattern:
```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">example.net</domain>
    </domain-config>
</network-security-config>
```

Secure pattern:
```xml
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">example.net</domain>
        <pin-set expiration="2030-01-01">
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
```

