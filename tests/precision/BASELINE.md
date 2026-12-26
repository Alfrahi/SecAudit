## Fixture Precision & Recall Harness Report

- **Fixtures Evaluated:** 4
- **Labelled Assertions:** 412
- **Counts:** TP=119, FP=0, TN=293, FN=0
- **Metrics:** Precision=100.0%, Recall=100.0%, F1=100.0%
- **Metadata Mismatches:** 0 | **Unlabelled Rule Hits:** 0
- **Active Rule Coverage:** 165/165 (100.0%)
- **Positively Asserted Rules:** 50/165 (30.3%)
- **Negative-Only Rules:** 115
- **Recall Note:** `n/a` in per-rule metrics denotes negative-only coverage (no expected-fire assertion), not 100% recall.
- **Threshold Status:** PASS

### Per-Fixture Summary
| Fixture | TP | FP | TN | FN | Precision | Recall | Unlabelled |
|---|---|---|---|---|---|---|---|
| com.secaudit.fixture | 35 | 0 | 57 | 0 | 100.0% | 100.0% | 0 |
| com.secaudit.fixture.clean | 6 | 0 | 159 | 0 | 100.0% | 100.0% | 0 |
| com.secaudit.fixture.obfuscated | 33 | 0 | 28 | 0 | 100.0% | 100.0% | 0 |
| com.secaudit.fixture.v1only | 45 | 0 | 49 | 0 | 100.0% | 100.0% | 0 |

### Per-Rule FP/FN Breakdown
| Rule ID | TP | FP | TN | FN | Precision | Recall | Mismatches |
|---|---|---|---|---|---|---|---|
| AUTH-AUTOFILL-BLOCKED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| AUTH-BIOMETRIC-CREDENTIAL-FALLBACK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| AUTH-BIOMETRIC-NO-CRYPTO | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| AUTH-CREDENTIAL-AUTOFILL | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CHAIN-EXPORTED-INPUT-SINK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CHAIN-EXPORTED-PROVIDER-TRAVERSAL | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| CHAIN-PENDINGINTENT-HIJACK | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| CHAIN-UNTRUSTED-KEY-MATERIAL | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CODE-DESERIALIZE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CODE-ENFORCED-UPDATE | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CODE-STRICTMODE-LEAK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CODE-ZIP-SLIP | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-ATTESTATION-CHALLENGE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-BIOMETRIC-INVALIDATION | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-DEVICE-LOCK-CHECK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CRYPTO-ECB | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-GCM-IV-REUSE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-HARDCODED-KEY | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-INSECURE-PRNG | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-KEY-PROTECTION | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-KEYSTORE | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-KEYSTORE-NO-AUTH | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-LEGACY | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-LOW-ITERATIONS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-NOIV | 3 | 0 | 0 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-PRNG-STATIC-SEED | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-RSA-PKCS1 | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-SIGNATURE-WEAK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| CRYPTO-STATICIV | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| CRYPTO-TIMING-COMPARE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-WEAK-CIPHER | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-WEAK-EC-CURVE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| CRYPTO-WEAK-RSA-KEY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-CLIPBOARD-LEAK | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-DYNAMIC-LOAD | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| IPC-EXEC | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| IPC-EXPLICIT-INTENT | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| IPC-IMPLICIT-SERVICE-INTENT | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| IPC-INTENT-REDIRECT | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-PENDING-BUILDER | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-PENDING-MUTABLE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-PENDING-UNSAFE-IMPLICIT | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-PROVIDER-OPENFILE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-RECEIVER-UNEXPORTED | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| IPC-UNTYPED-PARCELABLE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| KT-CLEARTEXT | 1 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| KT-COMPANION-SECRET | 1 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| KT-STATIC-IV | 1 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| KT-WEBVIEW-CLIENT | 1 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| LOG-SENSITIVE | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| LOG-TOKEN-DUMP | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-ACCESSIBILITY-SERVICE | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| MANIFEST-ALLOWBACKUP | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-APP-VISIBILITY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-APPLINK-MISMATCH | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| MANIFEST-AUTOVERIFY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-BACKUP-RULES | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-CLEARTEXT | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-CUSTOM-PERM | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-DANGEROUS-PERMS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-DEBUGGABLE | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-DEEPLINK | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-EXPLICIT-EXPORT | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-EXPORTED-COMPONENTS | 4 | 0 | 0 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-EXPORTED-NO-PERM | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-EXPORTED-PROVIDER-PATH | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-FILEPROVIDER-PATHS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-FLAG-SECURE | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-FRAMEWORK | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-INSTALL-PACKAGES | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-LEGACY-STORAGE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| MANIFEST-NETSEC-CFG | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-NO-PINNING | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-PINNING | 1 | 0 | 3 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-PRIVILEGED-SERVICE | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| MANIFEST-SDK | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-SHARED-USER-ID | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| MANIFEST-SIGNING-MODERN | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-TASKAFFINITY | 1 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-USER-CA-LEGACY-SDK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| MANIFEST-V1-ONLY-SIGNING | 1 | 0 | 3 | 0 | 100.0% | 100.0% | 0 |
| MANIFEST-WEAK-PERM-GUARD | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| NATIVE-CERT-PINNING | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-CLEARTEXT | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-CLEARTEXT-IP | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-CRYPTO-ECB | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-CRYPTO-STATIC-IV | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-CRYPTO-WEAK | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-HARDENING-EXEC-STACK | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NO-BIND-NOW | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NO-CANARY | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NO-FORTIFY | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NO-PIE | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NO-RELRO | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-NOT-STRIPPED | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-HARDENING-RPATH | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-JNI-EXPORT | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NATIVE-KEYSTORE | 1 | 0 | 2 | 0 | 100.0% | 100.0% | 0 |
| NATIVE-SECRET | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NET-CERT-PINNING | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| NET-CLEARTEXT | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| NET-GMS-PROVIDER-UPDATED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| NET-HOSTNAME | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NET-PIN-STRENGTH | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| NET-SSLSOCKET-NO-HOSTNAME | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| NET-TLS-VERSION | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| NET-TRUST-ALL | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| NET-WEAK-CIPHER-SUITE | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| PLAT-DEEPLINK-UNVALIDATED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| PLAT-ENCRYPTED-SP | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PLAT-KEYBOARD-CACHE | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| PLAT-KEYBOARD-CACHE-DISABLED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| PLAT-MEDIA-PROJECTION | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| PLAT-NOTIFICATION-VISIBILITY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PLAT-OVERLAY-WINDOW | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PLAT-SCREEN-CAPTURE-DISABLED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| PLAT-SCREEN-PROTECTION | 1 | 0 | 3 | 0 | 100.0% | 100.0% | 0 |
| PLAT-TAPJACKING-DISABLED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| PLAT-TAPJACKING-PROTECTED | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-APP-VISIBILITY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-BROADCAST | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| PRIV-CLIPBOARD-SENSITIVE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-DEVICE-ID | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-LOCATION | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-SMS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| PRIV-USAGE-STATS | 0 | 0 | 3 | 0 | n/a | n/a | 0 |
| RES-APP-INTEGRITY-CHECK | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| RES-DEBUGGER-DETECTION | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| RES-DEVICE-ATTESTATION | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| RES-EMULATOR-DETECTION | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| SECRET-ASSIGN | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| SECRET-AWS-KEY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| SECRET-FIREBASE-URL | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| SECRET-GOOGLE-API | 1 | 0 | 0 | 0 | 100.0% | 100.0% | 0 |
| SECRET-JWT-TOKEN | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| SECRET-PRIVATEKEY | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| SECRET-SLACK-WEBHOOK | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| SECRET-STRIPE-KEY | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| STORE-ENCRYPTED-DATASTORE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-ENCRYPTED-DB | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-EXTERNAL | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| STORE-EXTERNAL-APPSCOPED | 0 | 0 | 4 | 0 | n/a | n/a | 0 |
| STORE-MODE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-PLAINTEXT | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| STORE-PLAINTEXT-DB | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-SQLI | 0 | 0 | 2 | 0 | n/a | n/a | 0 |
| STORE-TEMP-FILE | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-UNENCRYPTED-MMKV | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-UNENCRYPTED-REALM | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| STORE-UNENCRYPTED-ROOM | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-ASSET-LOADER | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-CONTENT-ACCESS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-EVALUATE-JS | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-FILE-ACCESS | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| WEB-HTTPAUTH-PROCEED | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-INTENT-REDIRECT | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-INTENT-SCHEME | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-JS-BRIDGE | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| WEB-JS-ENABLED | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| WEB-MIXED-CONTENT | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-RENDER-CRASH | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-SAFEBROWSING-DISABLED | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-SAVE-PASSWORD | 0 | 0 | 1 | 0 | n/a | n/a | 0 |
| WEB-SSL-ERROR | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
| WEB-UNIVERSAL-FILE-ACCESS | 3 | 0 | 1 | 0 | 100.0% | 100.0% | 0 |
