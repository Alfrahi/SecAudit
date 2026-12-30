"""Privacy, logging, platform hardening, authentication, code quality, and resilience rules."""
from __future__ import annotations

from typing import Any

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes.
# The explicit annotation pins the element shape: the entries mix string and
# non-string values (e.g. target-SDK gates), and without it the list's inferred
# element type would collapse for type checkers consuming this table.
PRIVACY_PLATFORM_RULES: list[dict[str, Any]] = [
    # ---------------- Logging / privacy ----------------
    dict(
        id="LOG-SENSITIVE",
        title="Possibly sensitive data written to logcat",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        glob="*.java",
        confidence="potential",
        regex=(
            r'(?i)Log\s*\.\s*[vdiwe]\s*\([^)]*"(?:[^"]*'
            r'(?:(?<![a-zA-Z])|(?<=[a-z])(?=(?-i:[A-Z])))'
            r'(?:(?:api[_-]?key|apikey|secret[_-]?key|token|password|passwd|secret|authorization|bearer)'
            r'|(?-i:(?:PIN|OTP|CVV|PAN|PWD)(?=\s*(?:[:=$]|"\s*\+)|[_-]))'
            r'|(?!(?-i:(?:PIN|OTP|CVV|PAN|PWD)\b))(?:pin|otp|cvv|pan|pwd))'
            r'(?!(?-i:[a-z]))(?!(?-i:[A-Z]+(?:[^A-Za-z]|$)))[^"]*)"'
        ),
        note="Logcat is readable by any app with READ_LOGS on older platforms.",
    ),
    dict(
        id="LOG-TOKEN-DUMP",
        title="Credential-bearing variable dumped to log",
        severity="low",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-532",
        glob="*.java",
        confidence="potential",
        # Only credential-bearing bare names fire: a whole response/json/body
        # object dump is often a debugging idiom with no credentials, so the
        # generic-object names stay quiet rather than drowning the signal.
        regex=r'Log\s*\.\s*[vdiwe]\s*\([^)]*,\s*(?:token|headers|responseBody)\s*\)',
        note="Dumping a token, header map, or response body into logcat leaks credentials and PII.",
    ),
    # ---------------- Logging of sensitive data ----------------
    dict(
        id="PRIV-BROADCAST",
        title="Sensitive data broadcast without permission",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-927",
        glob="*.java",
        confidence="potential",
        # static_scan_code() classifies each send: sticky/ordered/as-user
        # variants and sends whose intent carries extras or originates from
        # an untrusted read keep the baseline severity; a plain no-payload
        # send is demoted to an info-level surface signal.
        regex=r'send(?:Sticky)?(?:Ordered)?Broadcast(?:AsUser)?\s*\(',
        note="Broadcasts carrying data are visible to any receiver-declaring app; plain no-payload notifications are reported as informational.",
    ),
    # ---------------- Platform hygiene & positive controls ----------------
    dict(
        id="PLAT-TAPJACKING-PROTECTED",
        title="Touch filtering enabled (tapjacking protection)",
        severity="info",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="confirmed",
        regex=r'\bsetFilterTouchesWhenObscured\s*\(\s*true\s*\)|\bsetHideOverlayWindows\s*\(\s*true\s*\)',
        note="Positive control: view filters obscured touches or hides non-system overlay windows.",
    ),
    dict(
        id="PLAT-ENCRYPTED-SP",
        title="Deprecated EncryptedSharedPreferences / MasterKey used",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="confirmed",
        regex=r'EncryptedSharedPreferences|MasterKey',
        note="Deprecated API: androidx.security:security-crypto (EncryptedSharedPreferences/MasterKey) is deprecated by Google; migrate to Jetpack DataStore encrypted with Tink AEAD backed by AndroidKeyStore.",
    ),
    # ---------------- Authentication & privacy ----------------
    dict(
        id="AUTH-BIOMETRIC-NO-CRYPTO",
        title="BiometricPrompt used without a CryptoObject",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-307",
        glob="*.java",
        confidence="potential",
        # authenticate() that is not crypto-bound gates on biometric presence
        # only; a succeeding authentication does not release a key.
        # static_scan_code verifies the balanced call arguments for CryptoObject.
        regex=r'BiometricPrompt[\s\S]{0,800}?\.authenticate\s*\(',
        note="BiometricPrompt.authenticate without a CryptoObject only checks presence, not identity-bound key release.",
    ),
    dict(
        id="PRIV-APP-VISIBILITY",
        title="Installed-application enumeration",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        regex=r'\.(?:getInstalledPackages|getInstalledApplications)\s*\(',
        note="Enumerating installed apps fingerprints the device and other vendors' software; avoid unless required.",
    ),
    # ---------------- Deserialization ----------------
    dict(
        id="CODE-DESERIALIZE",
        title="Java native deserialization (ObjectInputStream.readObject)",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-502",
        glob="*.java",
        confidence="potential",
        # Construction or an actual readObject() call - a bare class-name
        # mention (import, comment, field type) must not fire.
        regex=r'new\s+(?:java\.io\.)?ObjectInputStream\s*\(|\.readObject\s*\(\s*\)',
        note="Deserializing attacker-influenced bytes enables gadget-chain RCE; use an allow-listing ObjectInputStream or avoid Java serialization entirely.",
    ),
    # ---------------- Privacy: device identifiers, SMS, location ----------------
    dict(
        id="PRIV-DEVICE-ID",
        title="Persistent device identifier read (IMEI / phone number / SIM)",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        regex=r'\.(?:getDeviceId|getImei|getMeid|getLine1Number|getSubscriberId|getSimSerialNumber)\s*\(',
        note="IMEI and phone number are persistent, non-resettable identifiers; Android 10+ restricts them and Play policy requires a declared justification.",
    ),
    dict(
        id="PRIV-SMS",
        title="SMS send or inbox access",
        severity="high",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        # send*Message exist only on SmsManager, so a bare call matches
        # whether the instance came from getDefault() or a field/parameter.
        regex=r'\.send(?:Text|MultipartText|Data)Message\s*\(|content://sms\b',
        note="Sending SMS can exfiltrate OTPs or trigger premium-rate charges; querying content://sms exposes the user's message history to the app.",
    ),
    dict(
        id="PRIV-LOCATION",
        title="Location tracking requested",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'\.(?:requestLocationUpdates|requestSingleUpdate|getLastKnownLocation)\s*\(',
        note="Location collection must be consented, minimised and justified; background location needs a separate runtime permission on Android 10+.",
    ),
    # ---------------- Overlay / social-engineering surface ----------------
    dict(
        id="PLAT-OVERLAY-WINDOW",
        title="System overlay window type used",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="likely",
        regex=r'\bTYPE_(?:APPLICATION_OVERLAY|SYSTEM_ALERT|SYSTEM_OVERLAY|PHONE|SYSTEM_ERROR)\b',
        note="Overlay windows can cover the app's own UI to phish credentials (tapjacking); they need SYSTEM_ALERT_WINDOW and are restricted for normal apps on Android 10+.",
    ),
    dict(
        id="CODE-ZIP-SLIP",
        title="Arbitrary file overwrite via Zip Slip traversal",
        severity="high",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        glob="*.java",
        confidence="potential",
        regex=r'(?:ZipEntry|ArchiveEntry)[\s\S]{0,300}?getName\s*\(\)[\s\S]{0,350}?new\s+File\s*\(|(?:ZipEntry|ArchiveEntry)[\s\S]{0,300}?new\s+File\s*\([^\n;]{0,200}?getName\s*\(\s*\)',
        note="Extracting archive entries using getName() without canonicalization allows malicious archives to overwrite arbitrary files (Zip Slip).",
    ),
    dict(
        id="PRIV-CLIPBOARD-SENSITIVE",
        title="Clipboard write without Android 13+ EXTRA_IS_SENSITIVE flag",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        min_target_sdk=33,
        # Anchors on ClipData.newPlainText / setPrimaryClip; static.scan_code()
        # skips calls paired with EXTRA_IS_SENSITIVE set to true.
        regex=r'ClipData\s*\.\s*newPlainText\s*\(|setPrimaryClip\s*\(',
        note="Clipboard contents are previewed in the OS clipboard editor and readable by foreground apps unless ClipDescription.EXTRA_IS_SENSITIVE is set to true.",
    ),
    dict(
        id="PLAT-NOTIFICATION-VISIBILITY",
        title="Notification exposes sensitive or lock-screen-visible content",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        # Matches explicit VISIBILITY_PUBLIC or Notification*.Builder chains whose
        # context contains sensitive terms without VISIBILITY_PRIVATE/VISIBILITY_SECRET.
        regex=(
            r'\.set(?:Lockscreen)?Visibility\s*\(\s*(?:Notification(?:Compat)?\s*\.\s*)?VISIBILITY_PUBLIC\s*\)'
            r'|Notification(?:Compat)?\s*\.\s*Builder\s*\('
        ),
        note="Setting VISIBILITY_PUBLIC or building sensitive notifications without VISIBILITY_PRIVATE/VISIBILITY_SECRET exposes OTPs, balances, or tokens on the lock screen.",
    ),
    # ---------------- UI / Tapjacking / Keyboard Hygiene ----------------
    dict(
        id="PLAT-SCREEN-PROTECTION",
        title="Screen capture and recents snapshot protection enabled",
        severity="info",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'(?:setFlags|addFlags)\s*\([^)]*(?:\bFLAG_SECURE\b|\b(?:8192|0x2000)\s*,\s*(?:8192|0x2000)\b)'
            r'|getWindow\s*\(\s*\)\s*(?:\.|->)?\s*(?:setFlags|addFlags)\s*\([^)]*\b(?:8192|0x2000)\b'
            r'|\.flags\b[^;\n]{0,40}\bFLAG_SECURE\b'
            r'|\bsetRecentsScreenshotEnabled\s*\(\s*false\s*\)'
            r'|\b(?:GL)?SurfaceView\b[^;\n]{0,60}\.setSecure\s*\(\s*true\s*\)'
            r'|\b(?:[A-Za-z_]*[Ss]urface\w*|[A-Za-z_]*[Gg]l(?:[Ss]urface)?[Vv]iew)\s*\.\s*setSecure\s*\(\s*true\s*\)'
            r'|SecureFlagPolicy\s*\.\s*SecureOn\b'
        ),
        note="Positive control: screen capture or recent-apps task snapshot capture is restricted on the UI surface.",
    ),
    dict(
        id="PLAT-SCREEN-CAPTURE-DISABLED",
        title="Screen capture or recents snapshot protection explicitly disabled",
        severity="low",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\.clearFlags\s*\([^)]*(?:\bFLAG_SECURE\b|\b(?:8192|0x2000)\b)'
            r'|\bsetRecentsScreenshotEnabled\s*\(\s*true\s*\)'
            r'|\b(?:GL)?SurfaceView\b[^;\n]{0,60}\.setSecure\s*\(\s*false\s*\)'
            r'|\b(?:[A-Za-z_]*[Ss]urface\w*|[A-Za-z_]*[Gg]l(?:[Ss]urface)?[Vv]iew)\s*\.\s*setSecure\s*\(\s*false\s*\)'
            r'|SecureFlagPolicy\s*\.\s*SecureOff\b'
        ),
        note="Explicitly clearing FLAG_SECURE, enabling recents screenshots, or disabling SurfaceView secure mode allows UI frames to be captured; intentionally rated low/likely because legitimate callers may toggle capture protection on non-sensitive screens.",
    ),
    dict(
        id="PLAT-TAPJACKING-DISABLED",
        title="Tapjacking / obscured-touch filtering explicitly disabled or bypassed",
        severity="low",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        glob="*.java",
        confidence="likely",
        regex=(
            r'\bsetFilterTouchesWhenObscured\s*\(\s*false\s*\)'
            r'|\bsetHideOverlayWindows\s*\(\s*false\s*\)'
            r'|\bonFilterTouchEventForSecurity\s*\([^)]*\)'
        ),
        note="Disabling filterTouchesWhenObscured/setHideOverlayWindows or returning true in onFilterTouchEventForSecurity allows overlay tapjacking.",
    ),
    dict(
        id="PLAT-KEYBOARD-CACHE",
        title="Sensitive UI input lacks keyboard cache suppression",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'\.setInputType\s*\([^)]+\)',
        note="Sensitive inputs (password, PIN, OTP, CVV, passphrase) without password variation or TYPE_TEXT_FLAG_NO_SUGGESTIONS risk IME dictionary caching and autocomplete leakage.",
    ),
    dict(
        id="PLAT-KEYBOARD-CACHE-DISABLED",
        title="Keyboard dictionary caching suppressed on sensitive input",
        severity="info",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\bTYPE_(?:TEXT|NUMBER)_VARIATION_(?:PASSWORD|VISIBLE_PASSWORD|WEB_PASSWORD)\b'
            r'|\bTYPE_TEXT_FLAG_NO_SUGGESTIONS\b'
            r'|KeyboardType\s*\.\s*Password\b'
        ),
        note="Positive control: password inputType variations or TYPE_TEXT_FLAG_NO_SUGGESTIONS suppress IME dictionary learning.",
    ),
    dict(
        id="AUTH-AUTOFILL-BLOCKED",
        title="Autofill explicitly disabled on credential input field",
        severity="low",
        masvs="MASVS-AUTH-1",
        cwe="CWE-287",
        glob="*.java",
        confidence="likely",
        regex=r'\.setImportantForAutofill\s*\([^)]*\bIMPORTANT_FOR_AUTOFILL_NO(?:_EXCLUDE_DESCENDANTS)?\b',
        note="Disabling autofill on persistent credential fields (username, email, password, passphrase) hinders credential-manager integration and encourages weak password reuse; transient OTP/PIN/CVV/CAPTCHA fields are excluded.",
    ),
    dict(
        id="AUTH-CREDENTIAL-AUTOFILL",
        title="Credential-provider autofill hints configured",
        severity="info",
        masvs="MASVS-AUTH-1",
        cwe="CWE-287",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\bAUTOFILL_HINT_(?:PASSWORD|NEW_PASSWORD|USERNAME|EMAIL_ADDRESS|CREDIT_CARD_NUMBER|CREDIT_CARD_SECURITY_CODE)\b'
            r'|\.setAutofillHints\s*\([^)]*(?:AUTOFILL_HINT_|"(?:password|newPassword|username|emailAddress)")'
            r'|\b(?:GetCredentialRequest|CreatePasswordRequest)\b'
        ),
        note="Positive control: credential autofill hints or CredentialManager APIs enable secure password manager integration.",
    ),
    dict(
        id="AUTH-BIOMETRIC-CREDENTIAL-FALLBACK",
        title="Biometric authentication allows non-biometric device credential fallback",
        severity="medium",
        masvs="MASVS-AUTH-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="confirmed",
        regex=(
            r'\.setDeviceCredentialAllowed\s*\(\s*true\s*\)'
            r'|\.setAllowedAuthenticators\s*\([^)]*\bDEVICE_CREDENTIAL\b'
            r'|\.canAuthenticate\s*\([^)]*\bDEVICE_CREDENTIAL\b'
            r'|\bAUTH_DEVICE_CREDENTIAL\b'
        ),
        note="Allowing DEVICE_CREDENTIAL fallback permits PIN, pattern, or password bypass of biometric-only requirements.",
    ),
    dict(
        id="PLAT-DEEPLINK-UNVALIDATED",
        title="Deep-link URI routed to dangerous sink without scheme or host validation",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-939",
        glob="*.java",
        confidence="likely",
        regex=r'getIntent\s*\(\s*\)\s*\.\s*getData(?:String)?\s*\(|\.\s*getData\s*\(\s*\)\s*\.\s*getQueryParameter\s*\(',
        note="Passing unvalidated deep-link URI data to WebViews, Intents, SQL, or file APIs lets external links inject untrusted targets.",
    ),
    dict(
        id="CODE-ENFORCED-UPDATE",
        title="Play In-App Update enforcement configured",
        severity="info",
        masvs="MASVS-CODE-2",
        cwe="CWE-1104",
        glob="*.java",
        confidence="confirmed",
        regex=r'AppUpdateManagerFactory\s*\.\s*create\s*\(|\bAppUpdateType\s*\.\s*IMMEDIATE\b|startUpdateFlow(?:ForResult)?\s*\(',
        note="Positive control: integrates Google Play In-App Updates API to enforce mandatory security updates.",
    ),
    dict(
        id="CODE-STRICTMODE-LEAK",
        title="StrictMode policy left active in non-debug build",
        severity="low",
        masvs="MASVS-RESILIENCE-3",
        cwe="CWE-215",
        glob="*.java",
        confidence="likely",
        regex=r'StrictMode\s*\.\s*(?:setThreadPolicy|setVmPolicy|enableDefaults)\s*\(',
        note="StrictMode policies using penaltyLog() or enableDefaults() outside BuildConfig.DEBUG guards log internal paths, cursors, and stack traces.",
    ),
    dict(
        id="RES-APP-INTEGRITY-CHECK",
        title="APK signature or storage integrity check implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-353",
        glob="*.java",
        confidence="confirmed",
        regex=r'\b(?:GET_SIGNING_CERTIFICATES|getApkContentsSigners|getSigningCertificateHistory|FileIntegrityManager)\b',
        note="Positive control: performs runtime APK signing certificate or file-system integrity verification.",
    ),
    dict(
        id="RES-DEVICE-ATTESTATION",
        title="Device hardware or Play Integrity attestation invoked",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-345",
        glob="*.java",
        confidence="confirmed",
        regex=r'\b(?:StandardIntegrityManager|IntegrityManagerFactory|IntegrityTokenRequest)\b|SafetyNet\s*\.\s*getClient\s*\(',
        note="Positive control: verifies device and app integrity with Google Play Integrity or SafetyNet attestation APIs.",
    ),
    dict(
        id="RES-DEBUGGER-DETECTION",
        title="Runtime debugger detection implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-4",
        cwe="CWE-489",
        glob="*.java",
        confidence="confirmed",
        regex=r'Debug\s*\.\s*(?:isDebuggerConnected|waitingForDebugger)\s*\(|ApplicationInfo\s*\.\s*FLAG_DEBUGGABLE|["\']TracerPid["\']',
        note="Positive control: inspects runtime debugger attachment state or TracerPid to resist interactive debugging.",
    ),
    dict(
        id="RES-EMULATOR-DETECTION",
        title="Runtime emulator / virtual-device detection implemented",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-693",
        glob="*.java",
        confidence="likely",
        regex=r'(?:Build\s*\.\s*(?:FINGERPRINT|MODEL|MANUFACTURER|HARDWARE|PRODUCT|BRAND|DEVICE)[^;\n]{0,80}(?i:goldfish|ranchu|generic|sdk_gphone|vbox|genymotion|emulator|qemu)|/dev/(?:qemu_pipe|socket/qemud)|init\.svc\.qemud|ro\.kernel\.qemu)',
        note="Positive control: inspects device build properties or QEMU artifacts to detect emulated execution environments.",
    ),
]
