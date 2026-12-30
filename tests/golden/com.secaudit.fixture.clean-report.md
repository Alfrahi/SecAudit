# Security Assessment Report — com.secaudit.fixture.clean

**Target:** com.secaudit.fixture.clean (1.0)
**APK:** `apks/sec-fixture-clean.apk`
**SHA-256:** `22eee1124d4d656cc1dda6505415cf05f5946855ae4319305524ff7e9a78b834`

**Run:** `run-goldenfixed0000`
**Toolkit:** 2026.12.1
**Assessed:** 2026-01-01T00:00:00+0000
**Method:** OWASP MASVS v2 / MASTG static + dynamic (client-side only)

_Risk score weights evidence (confirmed 1.0 / likely 0.75 / potential 0.35); 1 potential lead(s) are itemised in Appendix B and cannot fail the --fail-on severity gate unless --fail-on-confidence potential is selected (a new lead can still trip --fail-on-regression)._

## Executive summary

**Risk posture:** risk score 100/100 — no material findings (posture grade A).

_0 = critical risk, 100 = secure posture; the grade reflects unresolved findings._

**Priority actions:** none — no findings at an actionable severity were reported (informational entries, if any, are itemised in §4).

**MASVS domain readiness:**

| Domain | Defects | Worst severity | Controls observed |
|---|---|---|---|
| MASVS-PLATFORM | 1 | Informational | 0 |
| MASVS-NETWORK | 0 | — | 1 |
| MASVS-PRIVACY | 0 | — | 1 |
| MASVS-RESILIENCE | 0 | — | 1 |
| MASVS-STORAGE | 0 | — | 1 |

_Readiness is per observed domain only: a domain with no defect was not proven safe, and domains absent here were not exercised by this assessment (see §2 for the per-control detail)._

**Assessment coverage:** 2 of 6 assessment stages ran (inventory, static); not run: dynamic — the app was not exercised at runtime, so behaviour that only appears while it runs was not observed; mobsf — the second static engine's independent cross-check did not run; sca — bundled libraries were not checked against known vulnerability databases; zap — network traffic was not observed through the passive proxy. A stage that did not run leaves its surfaces untested — the absence of findings there is not evidence of safety.

## 1. Summary

| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Informational | 1 |
| Heuristic leads (Appendix B) | 1 |

**Risk score: 100/100** — no material findings — posture grade A

_0 = critical risk, 100 = secure posture; the grade reflects unresolved findings._
_Population: §1 counts primary defects only (1 above); the risk score additionally weighs heuristic leads (Appendix B) and third-party SDK findings at `scan.thirdparty_weight` = 0.5 — 0 scorable finding(s) consumed. Positive controls, suppressed, and arbitrated-downgraded findings never move the score. This 0–100 rating is SecAudit's aggregate summary score (distinct from per-finding CVSS 3.1/4.0 base scores)._

```text
Score: 100 (no material findings)
Base: 100 - total_penalty(0.0000) -> raw_score=100
```

### 1.1 Stage coverage

| Stage | Result | Age | Raw items | Covers |
|---|---|---|---|---|
| inventory | ran | today | 0 | signer certificate + manifest metadata |
| static | ran | today | 6 | code, manifest, resource and native .so rules |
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
| MASVS-STORAGE-1 | MASVS-STORAGE | `not_run` | 3/4 | 0 | `DYN-STORE-EXTERNAL`, `DYN-STORE-FILE-MODE`, `DYN-STORE-READBACK` (+20) |
| MASVS-STORAGE-2 | MASVS-STORAGE | `not_run` | 8/15 (+1 gaps) | 0 | `KT-COMPANION-SECRET`, `NATIVE-SECRET`, `SECRET-ASSIGN` (+13) |
| MASVS-CRYPTO-1 | MASVS-CRYPTO | `not_run` | 4/7 (+1 gaps) | 0 | `CHAIN-UNTRUSTED-KEY-MATERIAL`, `CRYPTO-ATTESTATION-CHALLENGE`, `CRYPTO-ECB` (+13) |
| MASVS-CRYPTO-2 | MASVS-CRYPTO | `not_run` | 7/13 (+1 gaps) | 0 | `CRYPTO-DEVICE-LOCK-CHECK`, `CRYPTO-GCM-IV-REUSE`, `CRYPTO-LEGACY` (+13) |
| MASVS-AUTH-1 | MASVS-AUTH | `not_run` | 1/3 (+1 gaps) | 0 | `AUTH-AUTOFILL-BLOCKED`, `AUTH-CREDENTIAL-AUTOFILL`, `DYN-AUTH-TOKEN` |
| MASVS-AUTH-2 | MASVS-AUTH | `not_run` | 3/4 | 0 | `AUTH-BIOMETRIC-CREDENTIAL-FALLBACK`, `AUTH-BIOMETRIC-NO-CRYPTO`, `CRYPTO-BIOMETRIC-INVALIDATION` (+3) |
| MASVS-AUTH-3 | MASVS-AUTH | `not_run` | 1/5 (+2 gaps) | 0 | — |
| MASVS-NETWORK-1 | MASVS-NETWORK | `not_run` | 1/4 (+1 gaps) | 0 | `DYN-NET-CLEARTEXT`, `DYN-NET-OBS`, `DYN-WEB-OBS` (+18) |
| MASVS-NETWORK-2 | MASVS-NETWORK | `not_run` | 0/1 | 0 | `DYN-SSL-CUSTOM-TM`, `DYN-SSL-OBS`, `DYN-SSL-PINNING-ACTIVE` (+15) |
| MASVS-PLATFORM-1 | MASVS-PLATFORM | `not_run` | 3/5 (+1 gaps) | 0 | `CHAIN-EXPORTED-PROVIDER-TRAVERSAL`, `DYN-CONTENT-RESOLVER`, `DYN-EXEC` (+10) |
| MASVS-PLATFORM-2 | MASVS-PLATFORM | `not_run` | 3/4 | 1 | `DYN-WEB-INTENT-REDIRECT`, `DYN-WEBVIEW`, `DYN-WEBVIEW-BRIDGE` (+18) |
| MASVS-PLATFORM-3 | MASVS-PLATFORM | `not_run` | 3/6 | 0 | `CHAIN-EXPORTED-INPUT-SINK`, `CHAIN-PENDINGINTENT-HIJACK`, `DYN-IPC-EXTRAS` (+22) |
| MASVS-CODE-1 | MASVS-CODE | `tested_no_finding` | 3/3 | 0 | `MANIFEST-SDK` |
| MASVS-CODE-2 | MASVS-CODE | `not_run` | 0/1 | 0 | `CODE-ENFORCED-UPDATE`, `DYN-CODE-ENFORCED-UPDATE` |
| MASVS-CODE-3 | MASVS-CODE | `not_run` | 2/5 (+2 gaps) | 0 | `SCA-CVE` |
| MASVS-CODE-4 | MASVS-CODE | `not_run` | 5/7 | 0 | `CODE-DESERIALIZE`, `CODE-ZIP-SLIP`, `DYN-NATIVE-LOAD` (+10) |
| MASVS-RESILIENCE-1 | MASVS-RESILIENCE | `not_run` | 1/4 (+1 gaps) | 0 | `DYN-DETECTOR`, `DYN-DETECTOR-VERDICT`, `DYN-RES-EMULATOR-DETECT` (+12) |
| MASVS-RESILIENCE-2 | MASVS-RESILIENCE | `partial` | 4/4 | 0 | `IPC-DYNAMIC-LOAD`, `NATIVE-JNI-EXPORT`, `RES-APP-INTEGRITY-CHECK` (+1) |
| MASVS-RESILIENCE-3 | MASVS-RESILIENCE | `not_run` | 1/4 (+1 gaps) | 0 | `CODE-STRICTMODE-LEAK`, `DYN-RES-STRICTMODE`, `NATIVE-HARDENING-NOT-STRIPPED` (+2) |
| MASVS-RESILIENCE-4 | MASVS-RESILIENCE | `not_run` | 1/5 | 0 | `DYN-RES-DEBUGGER-DETECT`, `RES-DEBUGGER-DETECTION` |
| MASVS-PRIVACY-1 | MASVS-PRIVACY | `not_run` | 0/2 | 0 | `DYN-LOG-SENSITIVE`, `DYN-PRIV-CLIPBOARD`, `DYN-PRIV-CLIPBOARD-WRITE` (+9) |
| MASVS-PRIVACY-2 | MASVS-PRIVACY | `not_run` | 1/5 (+2 gaps) | 0 | `DYN-PRIV-ANALYTICS`, `DYN-PRIV-DEVICE-ID`, `DYN-PRIV-LOCATION` (+9) |
| MASVS-PRIVACY-3 | MASVS-PRIVACY | `not_run` | 0/4 (+3 gaps) | 0 | — |
| MASVS-PRIVACY-4 | MASVS-PRIVACY | `not_automated` | 0/3 (+3 gaps) | 0 | — |

_Control coverage (24 controls, pessimistic roll-up): `not_run`: 21, `not_automated`: 1, `partial`: 1, `tested_no_finding`: 1._

### 1.3 Occurrences by rule

| Rule | Worst severity | Findings | Occurrences |
|---|---|---|---|
| `MANIFEST-EXPORTED-COMPONENTS` | Informational | 1 | 1 |


## 2. Coverage by MASVS control

| Control | Findings | Worst severity | Result | Examples |
|---|---|---|---|---|
| MASVS-NETWORK-2 | 0 | Informational | positive | — |
| MASVS-PLATFORM-2 | 1 | Informational | info | Exported component inventory |
| MASVS-PRIVACY-1 | 0 | Informational | positive | — |
| MASVS-RESILIENCE-1 | 0 | Informational | positive | — |
| MASVS-STORAGE-2 | 0 | Informational | positive | — |

_Population: primary defects (`confirmed`/`likely`), positive controls, and arbitration-downgraded first-party findings (rendered as `refuted`, not counted as defects; excluding Appendix B potential leads and third-party SDK findings; controls without active defects or positives appear as `accepted risk` when any of their findings is suppressed; refuted-only controls appear as `refuted`)._

_No failures for a control means no defect was *detected*, not that the
control was exhaustively verified; "positive" rows are controls observed in
the app (for example `CertificatePinner` or encrypted DataStore in use)._

## 3. Positive controls / public configuration

- Certificate pinning configured in network_security_config — api.example.com
- APK signed with modern signature schemes (v2/v3+) — APK is signed with modern signature schemes: v2 scheme (APK Signature Scheme v2), v3 scheme (APK Signature Scheme v3)
- Screen capture and recents snapshot protection enabled — 1 occurrence(s) across 1 file(s)
- Hardcoded Google API key — Hardcoded public_client_key in resource file (Google API key; public client key, verify restrictions in Google Cloud Console); surface: resource

## 4. Findings

### 1. Exported component inventory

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
- **Evidence:** activity:.MainActivity(launcher-exempt)
- **CWE:** CWE-926
- **Description:** Full inventory of exported components and whether they are permission-guarded or launcher-exempt.
- **Impact:** Inventory finding for triage of the dynamic component-probing stage.
- **Remediation:** Review each entry and confirm it is intentional.
- **Verification:** Decoded AndroidManifest.xml export analysis.
- **Reachability:** `launcher` — (1 internal, 1 launcher; 0 unresolved edge(s))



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

_Potential findings represent heuristic leads that carry reduced weight (0.35) in the risk score and cannot fail `--fail-on` unless `--fail-on-confidence potential` is selected; a new lead can still trip `--fail-on-regression`._

### B1. Symmetric cipher used without an IV

- **ID:** CRYPTO-NOIV
- **Severity:** Informational
- **MASVS:** MASVS-CRYPTO-1
- **Confidence:** potential
- **Kind:** `weakness`
- **Verification:** `static_observed`
- **Evidence Quality:** `single_engine_static` — single static engine (static)
- **Source:** static
- **Location:** `com/secaudit/fixture/clean/MainActivity.java:74`
- **Evidence:** 1 occurrence(s) across 1 file(s) [static call site: encryptWithKeystore]
**More:** `com/secaudit/fixture/clean/MainActivity.java:74`
- **CWE:** CWE-329
- **Description:** CBC/CTR/GCM/CFB/OFB transformation in use; confirm every Cipher.init supplies an IvParameterSpec/GCMParameterSpec.
- **Remediation:** Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.
- **Verification:** Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.
```text
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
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

