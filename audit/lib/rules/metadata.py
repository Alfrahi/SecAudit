"""Rule remediation metadata, permission hints, positive rule ids, and path classification."""
from __future__ import annotations

import re

# "Good" rules are informational controls; they are reported as strengths, not defects.
POSITIVE = {
    "STORE-ENCRYPTED-DATASTORE", "PLAT-TAPJACKING-PROTECTED", "NET-CERT-PINNING", "SECRET-GOOGLE-API",
    "NATIVE-CERT-PINNING", "STORE-ENCRYPTED-DB", "WEB-ASSET-LOADER", "WEB-RENDER-CRASH",
    "PLAT-SCREEN-PROTECTION", "PLAT-KEYBOARD-CACHE-DISABLED", "AUTH-CREDENTIAL-AUTOFILL",
    "CRYPTO-DEVICE-LOCK-CHECK", "NET-GMS-PROVIDER-UPDATED", "CODE-ENFORCED-UPDATE",
    "RES-APP-INTEGRITY-CHECK", "RES-DEVICE-ATTESTATION", "RES-DEBUGGER-DETECTION",
    "RES-EMULATOR-DETECTION",
}

# Remediation/verification guidance for report rendering.  `note` already
# carries a short technical description; these fields give the reader an action
# and a way to confirm the fix.  Keep them short and implementation-oriented.
RULE_META = {
    "CRYPTO-ECB": {
        "remediation": "Use an authenticated cipher mode such as AES/GCM/NoPadding with a fresh random IV/nonce per message.",
        "verify": "Confirm Cipher.getInstance no longer requests */ECB/* and that each encryption call passes a fresh IvParameterSpec/GCMParameterSpec.",
    },
    "CRYPTO-NOIV": {
        "remediation": "Generate a cryptographically random IV for every encryption operation and prepend/store it with the ciphertext.",
        "verify": "Check that CBC/CTR/GCM/CFB/OFB encryption calls initialize with a new IvParameterSpec or GCMParameterSpec.",
    },
    "CRYPTO-LEGACY": {
        "remediation": "Replace MD5/SHA-1 and DES/RC4-family primitives with SHA-256+ or AES/GCM as appropriate for the use case.",
        "verify": "Search decompiled sources for MessageDigest.getInstance(\"MD5\"/\"SHA-1\") and DES-family Cipher instances.",
    },
    "CRYPTO-STATICIV": {
        "remediation": "Never hardcode IVs or salts; generate them with SecureRandom and store only the per-record IV with the ciphertext.",
        "verify": "Inspect crypto setup for byte[] constants passed to IvParameterSpec/Arrays.copyOf.",
    },
    "CRYPTO-KEYSTORE": {
        "remediation": "Create keys inside AndroidKeyStore (KeyGenParameterSpec) or derive them from a keystore-held master key; never build SecretKeySpec from a literal.",
        "verify": "Confirm SecretKeySpec is not constructed from hardcoded bytes and Cipher.init uses a KeyStore key.",
    },
    "NET-CLEARTEXT": {
        "remediation": "Replace http:// endpoints with https:// and remove cleartext exceptions from network_security_config.",
        "verify": "Search sources for http:// literals and confirm network_security_config permits cleartext only where unavoidable.",
    },
    "NET-TRUST-ALL": {
        "remediation": "Delete empty/custom trust managers that return from checkServerTrusted; rely on the platform PKIX validation.",
        "verify": "Inspect every X509TrustManager implementation: checkServerTrusted must validate the chain and throw on failure.",
    },
    "NET-HOSTNAME": {
        "remediation": "Remove HostnameVerifier implementations that return true; use the default OkHttp/HttpURLConnection hostname verification.",
        "verify": "Confirm no verify(String, SSLSession) implementation unconditionally returns true.",
    },
    "NET-TLS-VERSION": {
        "remediation": "Restrict sockets to TLS 1.2+ (SSLSocket.setEnabledProtocols / ConnectionSpec) and drop setEnabledProtocols/SSLContext entries naming SSL, SSLv3, TLSv1 or TLSv1.1.",
        "verify": "Search sources for setEnabledProtocols and SSLContext.getInstance and list every protocol string they enable; confirm SSL/SSLv3/TLSv1/TLSv1.1 are gone.",
    },
    "NET-WEAK-CIPHER-SUITE": {
        "remediation": "Restrict enabled suites to modern AEAD suites (TLS 1.2+ ECDHE with AES-GCM/ChaCha20-Poly1305); remove NULL, EXPORT, RC4, DES/3DES and anonymous suites from every allowlist.",
        "verify": "List every setEnabledCipherSuites/ConnectionSpec cipher-suite literal and confirm no suite name contains NULL, EXPORT, RC4, DES/3DES, or anon.",
    },
    "STORE-PLAINTEXT": {
        "remediation": "Encrypt sensitive values using Jetpack DataStore with Google Tink AEAD backed by AndroidKeyStore before persisting keys or files.",
        "verify": "Confirm token/password/secret keys are written only through Tink/AndroidKeyStore-encrypted DataStore or equivalent.",
    },
    "DYN-STORE-READBACK": {
        "remediation": "Encrypt sensitive SQLite/Room tables with SQLCipher or avoid storing unencrypted tokens and PII locally.",
        "verify": "Inspect observed query call sites and confirm database columns or values do not expose sensitive secrets at rest.",
    },
    "DYN-STORE-SQLI": {
        "remediation": "Use parameterised SQL queries with '?' placeholders and selectionArgs or typed Room DAOs.",
        "verify": "Re-run rawQuery/execSQL execution paths and verify all user-influenced parameters use bind arguments.",
    },
    "DYN-IPC-PROVIDER-WRITE": {
        "remediation": "Validate target ContentProvider authorities and ContentValues keys, enforcing signature/permission checks on exported providers.",
        "verify": "Inspect ContentResolver mutation call sites and confirm no untrusted URIs or unencrypted secrets are written.",
    },
    "DYN-STORE-FILE-MODE": {
        "remediation": "Open internal application files strictly with Context.MODE_PRIVATE and never pass MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE.",
        "verify": "Verify openFileOutput flags use MODE_PRIVATE (0) and inspect sensitive file storage encryption.",
    },
    "DYN-PLAT-NOTIFICATION": {
        "remediation": "Use Notification.VISIBILITY_PRIVATE or VISIBILITY_SECRET for sensitive notifications and exclude tokens or PII from notification extras.",
        "verify": "Confirm NotificationManager.notify() calls redact lock-screen previews and omit sensitive extras keys.",
    },
    "DYN-PRIV-CLIPBOARD-WRITE": {
        "remediation": "Avoid writing credentials, tokens, or PII to ClipboardManager; when user copy is intentional, set ClipDescription.EXTRA_IS_SENSITIVE.",
        "verify": "Inspect setPrimaryClip() callers and confirm sensitive clips set EXTRA_IS_SENSITIVE or are eliminated.",
    },
    "DYN-PLAT-SCREEN-CAPTURE": {
        "remediation": "Apply WindowManager.LayoutParams.FLAG_SECURE on sensitive activities and guard MediaProjection/VirtualDisplay creation cleanly.",
        "verify": "Confirm sensitive screens retain FLAG_SECURE and audit screen-capture prompts during runtime testing.",
    },
    "DYN-NATIVE-LOAD": {
        "remediation": "Load native shared libraries only via System.loadLibrary from APK-packaged native dirs, never System.load from writable storage.",
        "verify": "Audit System.load/loadLibrary arguments at runtime to ensure only bundled read-only libraries load.",
    },
    "DYN-PRIV-ANALYTICS": {
        "remediation": "Document active analytics/ad SDKs in privacy disclosures, gate initialisation on user consent, and limit identifier collection.",
        "verify": "Verify detected SDK initialisers run only after consent and emit no sensitive identifiers.",
    },
    "DYN-CRYPTO-DEVICE-LOCK": {
        "remediation": "Pair KeyguardManager device-lock checks with hardware-backed Keystore keys requiring user authentication.",
        "verify": "Exercise sensitive flows with and without a device PIN/pattern/password configured and confirm fail-closed gating.",
    },
    "DYN-RES-DEBUGGER-DETECT": {
        "remediation": "Pair runtime debugger detection with server-side integrity verification for tamper-sensitive operations.",
        "verify": "Attach a debugger and observe the anti-debugging response path at runtime.",
    },
    "DYN-RES-EMULATOR-DETECT": {
        "remediation": "Complement runtime emulator property/artifact checks with Play Integrity verdicts when anti-automation is required.",
        "verify": "Exercise the flow on an emulated device and confirm tamper telemetry or fail-closed policy.",
    },
    "DYN-RES-STRICTMODE": {
        "remediation": "Disable StrictMode policies and penaltyLog() in release builds via BuildConfig.DEBUG gating.",
        "verify": "Launch release builds and confirm StrictMode runtime hooks record no policy activation.",
    },
    "DYN-CODE-ENFORCED-UPDATE": {
        "remediation": "Ensure immediate In-App Update flows verify update completion before continuing critical sessions.",
        "verify": "Simulate an available mandatory update and verify immediate prompt/blocking enforcement.",
    },
    "DYN-CRYPTO-LOW-ITERATIONS": {
        "remediation": "Increase PBKDF2 iteration count in PBEKeySpec to at least 100,000 iterations with a random per-credential salt.",
        "verify": "Observe SecretKeyFactory.generateSecret(PBEKeySpec) at runtime and confirm getIterationCount() >= 100000.",
    },
    "DYN-CRYPTO-PRNG-STATIC-SEED": {
        "remediation": "Instantiate SecureRandom with the default no-argument constructor new SecureRandom() and remove SecureRandom.setSeed calls.",
        "verify": "Confirm runtime SecureRandom hooks observe no setSeed or explicit seed-constructor invocations.",
    },
    "PACKER-PROTECTED": {
        "remediation": "Assess commercial packer/protector usage, retain un-packed CI symbols for security verification, and confirm controls hold at runtime.",
        "verify": "Run dynamic instrumentation on unpacked runtime paths and confirm APKiD triage matches expected release protection.",
    },
    "PACKER-OBFUSCATOR": {
        "remediation": "Archive ProGuard/R8 mapping files securely internally and confirm obfuscation does not drop security checks.",
        "verify": "Verify decompiled output reflects intended identifier minification and preserves functional protections.",
    },
    "PACKER-ANTI-ANALYSIS": {
        "remediation": "Ensure client-side anti-debug/anti-VM checks are paired with server-side integrity attestation rather than relied upon alone.",
        "verify": "Exercise debugger and emulator detection runtime hooks and verify security-critical actions fail closed.",
    },
    "TRACKER-SDK": {
        "remediation": "Maintain a third-party SDK inventory matching app privacy declarations and gate tracking SDK activation on consent.",
        "verify": "Cross-check APKiD tracker signatures against approved dependencies and verify telemetry gating before consent.",
    },
    "STORE-EXTERNAL": {
        "remediation": "Keep app data in app-private storage or getExternalFilesDir with scoped storage; never write sensitive data to world-readable external storage.",
        "verify": "Check FileOutputStream/getExternalStorageDirectory usage for sensitive paths and permissions.",
    },
    "STORE-EXTERNAL-APPSCOPED": {
        "remediation": "No action required for scoped-storage usage; keep sensitive payloads out of any shared location and confirm the chosen directory is the app-scoped one.",
        "verify": "Confirm external writes resolve under getExternalFilesDir/getExternalStoragePublicDirectory (app-scoped or per-type directories) rather than the storage root.",
    },
    "STORE-MODE": {
        "remediation": "Remove MODE_WORLD_READABLE/MODE_WORLD_WRITEABLE; use MODE_PRIVATE (default).",
        "verify": "Search sources for MODE_WORLD_* constants.",
    },
    "LOG-SENSITIVE": {
        "remediation": "Remove sensitive values from Log.* calls or gate them behind a debug-only, redacted logger.",
        "verify": "Search Log.* calls for tokens/passwords/PII and confirm release builds disable verbose logging.",
    },
    "LOG-TOKEN-DUMP": {
        "remediation": "Log only non-sensitive status/IDs, never tokens, header maps, or whole response bodies.",
        "verify": "Inspect Log.* calls that pass a bare token/headers/responseBody variable.",
    },
    "WEB-JS-BRIDGE": {
        "remediation": "Remove addJavascriptInterface or expose only a minimal, validated @JavascriptInterface API to trusted origins.",
        "verify": "Enumerate addJavascriptInterface targets and confirm each exposed method validates input and is not reachable from arbitrary remote content.",
    },
    "WEB-JS-ENABLED": {
        "remediation": "Disable JavaScript unless required; when enabled, restrict file access, avoid bridges, and validate all navigations.",
        "verify": "Confirm setJavaScriptEnabled(true) is paired with safe file/URL access settings and no JS bridge.",
    },
    "WEB-FILE-ACCESS": {
        "remediation": "Set setAllowFileAccess(false), setAllowFileAccessFromFileURLs(false), and setAllowUniversalAccessFromFileURLs(false).",
        "verify": "Confirm all three WebView file-access settings are false in every WebView configuration path.",
    },
    "WEB-SSL-ERROR": {
        "remediation": "Never call SslErrorHandler.proceed(); cancel the load and surface an error to the user.",
        "verify": "Inspect onReceivedSslError overrides for handler.proceed() calls.",
    },
    "IPC-EXEC": {
        "remediation": "Avoid Runtime.exec/ProcessBuilder where possible; if required, use fixed commands with allowlisted arguments and no user input.",
        "verify": "Review every Runtime/ProcessBuilder call for attacker-controlled command or argument construction.",
    },
    "IPC-EXPLICIT-INTENT": {
        "remediation": "Validate type, action, package, and every extra of incoming Intents; reject unexpected extras and verify caller permissions on exported components.",
        "verify": "Trace getStringExtra/getParcelableExtra/getSerializableExtra values to their use; confirm exported components check permissions and input.",
    },
    "IPC-DYNAMIC-LOAD": {
        "remediation": "Remove DexClassLoader/PathClassLoader/InMemoryDexClassLoader usage unless there is a reviewed reason; ship code in the APK.",
        "verify": "List all dynamic class loading call sites and confirm the source path/class bytes are trusted and integrity-checked.",
    },
    "IPC-PENDING-MUTABLE": {
        "remediation": "Use FLAG_IMMUTABLE for PendingIntents unless mutation is explicitly required, and never fill in attacker-controlled extras.",
        "verify": "Search PendingIntent.get* calls for FLAG_MUTABLE or requestCode/flags 0.",
    },
    "SECRET-ASSIGN": {
        "remediation": "Move credentials out of source/APK into server-issued tokens, Android Keystore, or build-time injection excluded from artifacts; rotate any exposed value.",
        "verify": "Manually triage each match to confirm whether it is a real secret; rotate confirmed secrets.",
    },
    "SECRET-PRIVATEKEY": {
        "remediation": "Remove the private key from the app immediately; the key is compromised. Reissue credentials and ship only public certificates.",
        "verify": "Search the APK/decompiled sources for BEGIN ... PRIVATE KEY blocks.",
    },
    "PRIV-BROADCAST": {
        "remediation": "Use LocalBroadcastManager or protect sendBroadcast with a signature permission and validate extras; avoid broadcasting sensitive data.",
        "verify": "List sendBroadcast* call sites and confirm receiver permissions/scope.",
    },
    "PLAT-ENCRYPTED-SP": {
        "remediation": "Migrate away from deprecated androidx.security:security-crypto; encrypt Jetpack DataStore with Google Tink (Aead/StreamingAead via AndroidKeysetManager) backed by AndroidKeyStore.",
        "verify": "Confirm MasterKey/EncryptedSharedPreferences usage is inventoried for migration to Tink/Keystore-backed DataStore and that no unencrypted keys remain.",
    },
    "STORE-ENCRYPTED-DATASTORE": {
        "remediation": "Positive control: keep protecting Jetpack DataStore payloads with Tink AEAD / StreamingAead keys managed via AndroidKeyStore.",
        "verify": "Confirm sensitive preferences and Proto DataStore serializers continue to delegate encryption to Tink AEAD or AndroidKeyStore.",
    },
    "IPC-INTENT-REDIRECT": {
        "remediation": "Validate the target component of incoming Intent extras against an allowlist before passing to startActivity/startService, or use explicit Intents.",
        "verify": "Search for startActivity/startService calls that consume Intent extras without component sanitization.",
    },
    "IPC-CLIPBOARD-LEAK": {
        "remediation": "Do not copy sensitive credentials or tokens to the clipboard; if necessary, set ClipDescription.EXTRA_IS_SENSITIVE on Android 13+.",
        "verify": "Check setPrimaryClip invocations and confirm no sensitive data is passed.",
    },
    "CRYPTO-HARDCODED-KEY": {
        "remediation": "Generate and store symmetric keys inside AndroidKeyStore with KeyGenParameterSpec; never embed key bytes in code.",
        "verify": "Confirm SecretKeySpec is not initialized from byte arrays or string literals.",
    },
    "CRYPTO-INSECURE-PRNG": {
        "remediation": "Use java.security.SecureRandom instead of java.util.Random for all security-sensitive random values.",
        "verify": "Verify no java.util.Random instances generate keys, salts, IVs, or tokens.",
    },
    "CRYPTO-LOW-ITERATIONS": {
        "remediation": "Increase PBKDF2 iteration count to at least 100,000 iterations to withstand offline brute-force attacks.",
        "verify": "Check iteration parameter in PBEKeySpec constructors.",
    },
    "STORE-SQLI": {
        "remediation": "Use parameterized queries with '?' placeholders and selectionArgs, or adopt Room persistence library.",
        "verify": "Inspect rawQuery and execSQL calls to ensure no dynamic string concatenation.",
    },
    "STORE-TEMP-FILE": {
        "remediation": "Pass context.getCacheDir() as the third argument to File.createTempFile to store temp files in app-private storage.",
        "verify": "Confirm all createTempFile calls pass a private cache directory argument.",
    },
    "WEB-INTENT-SCHEME": {
        "remediation": "Sanitize parsed Intents: add CATEGORY_BROWSABLE, setComponent(null), and setSelector(null) before launching.",
        "verify": "Verify parseUri handlers in WebViewClient.shouldOverrideUrlLoading sanitize the resulting Intent.",
    },
    "WEB-MIXED-CONTENT": {
        "remediation": "Configure WebSettings.setMixedContentMode(MIXED_CONTENT_NEVER_ALLOW) to block HTTP resources on HTTPS pages.",
        "verify": "Search sources for setMixedContentMode calls and confirm value is MIXED_CONTENT_NEVER_ALLOW.",
    },
    "WEB-SAFEBROWSING-DISABLED": {
        "remediation": "Enable Safe Browsing via WebSettings.setSafeBrowsingEnabled(true) or omit the call to keep the platform default.",
        "verify": "Search sources for setSafeBrowsingEnabled(false).",
    },
    "SECRET-GOOGLE-API": {
        "remediation": "Restrict the Google API key in Google Cloud Console by Android package name and SHA-1 signing certificate fingerprint.",
        "verify": "Check Google Cloud Console credentials page to ensure application and API restrictions are active.",
    },
    "SECRET-AWS-KEY": {
        "remediation": "Revoke the hardcoded AWS key in AWS IAM console immediately; use AWS Cognito Identity Pools for mobile clients.",
        "verify": "Search sources to confirm no AKIA* strings exist and verify key revocation in AWS IAM.",
    },
    "SECRET-FIREBASE-URL": {
        "remediation": "Review Firebase Realtime Database security rules to ensure they require authentication and proper authorization.",
        "verify": "Confirm Firebase rules enforce .read and .write access checks.",
    },
    "SECRET-SLACK-WEBHOOK": {
        "remediation": "Revoke the Slack webhook URL in Slack App management and relay messages through an authenticated app server.",
        "verify": "Confirm the webhook URL has been revoked and replaced with a server-side proxy.",
    },
    "SECRET-JWT-TOKEN": {
        "remediation": "Remove hardcoded JWT tokens from code; request dynamic tokens from your OAuth/OIDC authorization server.",
        "verify": "Search sources for eyJ* tokens and verify tokens are obtained via runtime network authentication.",
    },
    "SECRET-STRIPE-KEY": {
        "remediation": "Revoke the live secret key immediately in Stripe Dashboard; use only publishable keys (pk_live_...) in mobile apps.",
        "verify": "Confirm no sk_live_* tokens exist in decompiled code.",
    },
    "PLAT-TAPJACKING-PROTECTED": {
        "remediation": "Positive control: maintain touch filtering with setFilterTouchesWhenObscured(true) on sensitive views.",
        "verify": "Confirm setFilterTouchesWhenObscured(true) is called on security-critical views.",
    },
    "AUTH-BIOMETRIC-NO-CRYPTO": {
        "remediation": "Pass a BiometricPrompt.CryptoObject to authenticate() so a successful prompt unlocks a Keystore key, and treat presence-only prompts as UI gates, not authentication.",
        "verify": "Check each BiometricPrompt.authenticate call site for a CryptoObject bound to an AndroidKeyStore key.",
    },
    "PRIV-APP-VISIBILITY": {
        "remediation": "Remove installed-app enumeration; if a feature needs it, declare a scoped <queries> element instead of QUERY_ALL_PACKAGES.",
        "verify": "List getInstalledPackages/getInstalledApplications call sites and confirm the data is not used for fingerprinting.",
    },
    "CRYPTO-RSA-PKCS1": {
        "remediation": "Switch the Cipher transformation to RSA/ECB/OAEPWithSHA-256AndMGF1Padding and rotate keys that were used with PKCS#1 v1.5.",
        "verify": "Search Cipher.getInstance calls for RSA transformations using PKCS1Padding or NoPadding.",
    },
    "WEB-HTTPAUTH-PROCEED": {
        "remediation": "Do not answer onReceivedHttpAuthRequest with proceed(); cancel the handler and complete authentication outside the WebView.",
        "verify": "Inspect every onReceivedHttpAuthRequest implementation for handler.proceed() calls.",
    },
    "WEB-UNIVERSAL-FILE-ACCESS": {
        "remediation": "Keep setAllowUniversalAccessFromFileURLs(false) (the default) and serve page assets over https.",
        "verify": "Search WebSettings setup code for setAllowUniversalAccessFromFileURLs(true).",
    },
    "IPC-RECEIVER-UNEXPORTED": {
        "remediation": "Pass Context.RECEIVER_NOT_EXPORTED (or RECEIVER_EXPORTED only when the receiver must receive external broadcasts) to every registerReceiver call.",
        "verify": "List registerReceiver call sites and confirm the flags argument is explicit on targetSdk 34+.",
    },
    "IPC-PENDING-UNSAFE-IMPLICIT": {
        "remediation": "Remove FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT and use PendingIntent.FLAG_IMMUTABLE or assign an explicit target component/package on the base Intent.",
        "verify": "Search for FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT and confirm every mutable PendingIntent uses an explicit target Intent.",
    },
    "IPC-UNTYPED-PARCELABLE": {
        "remediation": "Use type-safe Android 13+ overloads (intent.getParcelableExtra(key, MyParcelable.class) or IntentCompat.getParcelableExtra) guarded by Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU for older SDKs.",
        "verify": "Search getParcelableExtra/getSerializableExtra calls on targetSdk 33+ and confirm Class<T> arguments or SDK_INT compatibility branches are used.",
    },
    "NATIVE-CLEARTEXT": {
        "remediation": "Move the endpoint to https:// and rebuild the native library; enforce TLS at the platform network stack.",
        "verify": "Run `strings` on lib/<abi>/*.so and confirm no http:// endpoints remain.",
    },
    "NATIVE-SECRET": {
        "remediation": "Remove the secret from native code, rotate the leaked value, and obtain credentials at runtime from your backend.",
        "verify": "Run `strings` on lib/<abi>/*.so and triage each secret-shaped literal.",
    },
    "CODE-DESERIALIZE": {
        "remediation": "Do not deserialize untrusted bytes; if serialization is unavoidable, use an ObjectInputStream subclass with an allow-listed resolveClass, or switch to a data format like JSON with schema validation.",
        "verify": "Trace every ObjectInputStream source (Intent extras, files, network) and confirm the bytes are authenticated/trusted before readObject().",
    },
    "PRIV-DEVICE-ID": {
        "remediation": "Use resettable identifiers (Advertising ID with user consent, or server-issued app-scoped IDs) instead of IMEI/phone number; on Android 10+ the platform already restricts these getters.",
        "verify": "List every TelephonyManager identifier getter call site and confirm a Play-policy justification exists for each.",
    },
    "PRIV-SMS": {
        "remediation": "Use the SMS Retriever API for OTP autofill and never read or send SMS for app flows; if SMS is genuinely required, scope content://sms queries to the app's own messages and declare the permission's purpose.",
        "verify": "Search sources for SmsManager send calls and content://sms queries and confirm each has a documented, user-visible purpose.",
    },
    "PRIV-LOCATION": {
        "remediation": "Request the coarsest location needed, only while the feature is in use, and never collect background location without a separate ACCESS_BACKGROUND_LOCATION grant and user consent.",
        "verify": "Review every requestLocationUpdates/requestSingleUpdate call site for provider, accuracy and duration justification.",
    },
    "CRYPTO-WEAK-CIPHER": {
        "remediation": "Replace DES/RC4/RC2/Blowfish with AES/GCM/NoPadding (or ChaCha20-Poly1305); a bare algorithm string defaults to ECB + PKCS5, so always pass the full transformation.",
        "verify": "Search Cipher.getInstance calls for bare weak algorithm names and confirm only AES/GCM (or equivalent) transformations remain.",
    },
    "CRYPTO-KEYSTORE-NO-AUTH": {
        "remediation": "Call setUserAuthenticationRequired(true) (and setInvalidatedByBiometricEnrollment where appropriate) on KeyGenParameterSpec.Builder for keys that must be unlocked by the user, and setUserAuthenticationParameters with a biometric-bound timeout on Android 11+.",
        "verify": "Inspect every KeyGenParameterSpec.Builder chain and confirm keys guarding sensitive operations bind to user authentication.",
    },
    "PLAT-OVERLAY-WINDOW": {
        "remediation": "Do not draw overlays over your own UI; if an overlay feature is required, request SYSTEM_ALERT_WINDOW explicitly, keep it non-interactive where possible, and detect obscured touches with setFilterTouchesWhenObscured(true).",
        "verify": "Search sources for TYPE_APPLICATION_OVERLAY/TYPE_SYSTEM_ALERT usage and confirm the manifest permission and user consent flow.",
    },
    "NET-CERT-PINNING": {
        "remediation": "Positive control: keep CertificatePinner configured for high-value hosts and maintain a backup pin.",
        "verify": "Confirm CertificatePinner pins exist for production hosts and include a backup key.",
    },
    "IPC-PROVIDER-OPENFILE": {
        "remediation": "Validate and canonicalize all URIs and file paths in openFile(); ensure the canonical path starts with the intended base directory.",
        "verify": "Inspect openFile implementations to confirm getCanonicalPath().startsWith(...) path traversal guards are in place.",
    },
    "CODE-ZIP-SLIP": {
        "remediation": "Validate destination file paths before extraction; verify file.getCanonicalPath().startsWith(destinationDir.getCanonicalPath()).",
        "verify": "Search archive extraction logic for ZipEntry.getName() and confirm canonical path boundary checks are enforced.",
    },
    "CRYPTO-TIMING-COMPARE": {
        "remediation": "Use MessageDigest.isEqual() for comparing cryptographic signatures, hashes, and tokens in constant time.",
        "verify": "Confirm signature and digest comparisons use MessageDigest.isEqual() instead of == or .equals().",
    },
    "WEB-INTENT-REDIRECT": {
        "remediation": "Validate destination URLs and Intent targets against an allowlist before launching from shouldOverrideUrlLoading.",
        "verify": "Inspect shouldOverrideUrlLoading overrides and ensure external Intents and URL loads are strictly validated.",
    },
    "IPC-PENDING-BUILDER": {
        "remediation": "Always include FLAG_IMMUTABLE in PendingIntent creation flags unless explicit mutability is required.",
        "verify": "Confirm PendingIntent creation includes PendingIntent.FLAG_IMMUTABLE.",
    },
    "KT-STATIC-IV": {
        "remediation": "Generate random IVs for encryption with SecureRandom; do not use hardcoded byteArrayOf.",
        "verify": "Confirm IvParameterSpec is initialized with dynamically generated random bytes.",
    },
    "KT-WEBVIEW-CLIENT": {
        "remediation": "Reject invalid SSL certificates in onReceivedSslError by calling handler.cancel().",
        "verify": "Inspect Kotlin WebViewClient implementations to ensure handler.proceed() is not called on SSL errors.",
    },
    "KT-CLEARTEXT": {
        "remediation": "Use HTTPS for all network endpoints invoked within Kotlin coroutines and suspending functions.",
        "verify": "Search Kotlin coroutine and network call sites for cleartext http:// or ws:// URLs.",
    },
    "KT-COMPANION-SECRET": {
        "remediation": "Move sensitive credentials out of Kotlin companion objects into secure backend services or Android KeyStore.",
        "verify": "Inspect companion objects in Kotlin source files to ensure no API keys or secrets are embedded.",
    },
    "STORE-ENCRYPTED-DB": {
        "remediation": "Positive control: keep database encryption active and protect encryption keys in Android KeyStore.",
        "verify": "Confirm database tables remain encrypted with SQLCipher.",
    },
    "STORE-PLAINTEXT-DB": {
        "remediation": "Use SQLCipher or encrypt sensitive column data before writing to SQLite databases.",
        "verify": "Confirm sensitive credentials and tokens are stored in encrypted databases.",
    },
    "WEB-SAVE-PASSWORD": {
        "remediation": "Call WebSettings.setSavePassword(false) to prevent WebView from caching passwords.",
        "verify": "Confirm setSavePassword(false) is set on all WebSettings instances.",
    },
    "WEB-ASSET-LOADER": {
        "remediation": "Positive control: use WebViewAssetLoader for local asset access without granting broad file permissions.",
        "verify": "Confirm WebViewAssetLoader is configured for local asset loading.",
    },
    "WEB-RENDER-CRASH": {
        "remediation": "Implement onRenderProcessGone to gracefully handle WebView renderer termination.",
        "verify": "Confirm onRenderProcessGone returns true and handles renderer recovery.",
    },
    "WEB-CONTENT-ACCESS": {
        "remediation": "Call webSettings.setAllowContentAccess(false) on WebViews that load remote or dynamic content unless content:// URI fetching is strictly required.",
        "verify": "Inspect WebSettings initialization in classes loading untrusted URLs/HTML to confirm setAllowContentAccess(false) is enforced.",
    },
    "WEB-EVALUATE-JS": {
        "remediation": "Never concatenate untrusted input into WebView.evaluateJavascript(); pass fixed function calls with arguments escaped via JSONObject.quote() or WebViewCompat.postWebMessage.",
        "verify": "Review evaluateJavascript call sites and verify dynamic inputs are JSON-encoded/allowlisted rather than interpolated directly.",
    },
    "CRYPTO-ATTESTATION-CHALLENGE": {
        "remediation": "Generate unique, cryptographically random attestation challenges on a secure server for key attestation.",
        "verify": "Confirm setAttestationChallenge receives a server-generated random nonce.",
    },
    "CRYPTO-KEY-PROTECTION": {
        "remediation": "Call setUserAuthenticationRequired(true) on KeyProtection.Builder for imported keys protecting sensitive assets.",
        "verify": "Confirm KeyProtection.Builder chains configure user authentication requirements.",
    },
    "CRYPTO-BIOMETRIC-INVALIDATION": {
        "remediation": "Do not disable biometric enrollment invalidation; allow new biometric enrollments to invalidate existing keys.",
        "verify": "Ensure setInvalidatedByBiometricEnrollment(true) is used or left at default.",
    },
    "CRYPTO-WEAK-RSA-KEY": {
        "remediation": "Generate RSA keys of at least 2048 bits (or 3072+ bits) via KeyPairGenerator.initialize(2048) or KeyGenParameterSpec.Builder.setKeySize(2048).",
        "verify": "Search KeyPairGenerator.initialize, RSAKeyGenParameterSpec, and KEY_ALGORITHM_RSA setKeySize calls and confirm sizes are >= 2048.",
    },
    "CRYPTO-WEAK-EC-CURVE": {
        "remediation": "Use NIST P-256 (secp256r1) or stronger elliptic curves in ECGenParameterSpec instead of sub-224-bit curves.",
        "verify": "Inspect every ECGenParameterSpec curve name and confirm none specify secp192r1, prime192v1, or weaker curves.",
    },
    "CRYPTO-PRNG-STATIC-SEED": {
        "remediation": "Instantiate SecureRandom with the default no-argument constructor new SecureRandom() and do not call setSeed with fixed or predictable values.",
        "verify": "Search for SecureRandom.setSeed and new SecureRandom(...) calls with arguments and remove explicit seeding.",
    },
    "CRYPTO-GCM-IV-REUSE": {
        "remediation": "Generate a fresh 12-byte random nonce with SecureRandom().nextBytes(iv) for every AES-GCM encryption and never store GCMParameterSpec as a static/reused field.",
        "verify": "Confirm every GCMParameterSpec receives a newly generated per-message IV byte array.",
    },
    "PRIV-CLIPBOARD-SENSITIVE": {
        "remediation": "Set ClipDescription.EXTRA_IS_SENSITIVE to true via PersistableBundle on the ClipData description before calling setPrimaryClip, or avoid copying sensitive values to clipboard.",
        "verify": "Inspect every ClipData.newPlainText / setPrimaryClip call site for PersistableBundle.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true).",
    },
    "STORE-UNENCRYPTED-REALM": {
        "remediation": "Configure RealmConfiguration.Builder with .encryptionKey(key) backed by an AndroidKeyStore-protected 64-byte key.",
        "verify": "Confirm every RealmConfiguration.Builder chain invokes .encryptionKey(...) before .build().",
    },
    "STORE-UNENCRYPTED-ROOM": {
        "remediation": "Supply a SQLCipher SupportFactory via Room.databaseBuilder(...).openHelperFactory(factory) before calling .build().",
        "verify": "Inspect every Room.databaseBuilder chain to confirm .openHelperFactory(...) configures database encryption.",
    },
    "STORE-UNENCRYPTED-MMKV": {
        "remediation": "Pass a non-null runtime encryption cryptKey (protected via AndroidKeyStore) to MMKV.defaultMMKV(mode, cryptKey) or MMKV.mmkvWithID(id, mode, cryptKey).",
        "verify": "Check every MMKV.defaultMMKV/mmkvWithID call site to verify a non-null cryptKey is passed.",
    },
    "PLAT-NOTIFICATION-VISIBILITY": {
        "remediation": "Set NotificationCompat.VISIBILITY_PRIVATE or VISIBILITY_SECRET via setVisibility(...) on notifications containing OTPs, balances, or auth prompts, and avoid VISIBILITY_PUBLIC.",
        "verify": "Search NotificationCompat.Builder and Notification.Builder call sites and confirm sensitive notifications restrict lock-screen visibility.",
    },
    "NATIVE-CRYPTO-ECB": {
        "remediation": "Use authenticated ciphers like AES-GCM; avoid ECB mode in native code.",
        "verify": "Verify native cipher configurations do not specify ECB mode.",
    },
    "NATIVE-CRYPTO-WEAK": {
        "remediation": "Replace legacy ciphers with AES-256 or ChaCha20 in native code.",
        "verify": "Confirm weak cipher primitives are removed from native source and binaries.",
    },
    "NATIVE-CRYPTO-STATIC-IV": {
        "remediation": "Generate random IVs using a cryptographically secure random generator in native code.",
        "verify": "Inspect native crypto initialization to ensure static IVs are replaced with fresh random bytes.",
    },
    "NATIVE-CLEARTEXT-IP": {
        "remediation": "Use HTTPS endpoints with valid domain names instead of cleartext IP addresses.",
        "verify": "Search native strings for http:// and ws:// IP addresses and replace with HTTPS domains.",
    },
    "NATIVE-CERT-PINNING": {
        "remediation": "Positive control: maintain public key pins and ensure backup keys are configured.",
        "verify": "Confirm native certificate pinning remains valid and pins are rotated appropriately.",
    },
    "NATIVE-KEYSTORE": {
        "remediation": "Informational: use Android KeyStore or Keymaster/Keymint TEE for cryptographic key protection.",
        "verify": "Confirm cryptographic operations delegate to hardware-backed keystore implementations.",
    },
    "NATIVE-HARDENING-NO-PIE": {
        "remediation": "Compile native executables with -fPIE -pie and shared libraries with -fPIC without text relocations.",
        "verify": "Inspect ELF headers and dynamic tags to confirm ET_DYN, DF_1_PIE on executables, and no DT_TEXTREL.",
    },
    "NATIVE-HARDENING-EXEC-STACK": {
        "remediation": "Link native binaries with -Wl,-z,noexecstack and avoid executable stack annotations in assembly sources.",
        "verify": "Inspect PT_GNU_STACK program headers and confirm the PF_X executable flag is absent.",
    },
    "NATIVE-HARDENING-NO-RELRO": {
        "remediation": "Enable read-only relocations at link time using -Wl,-z,relro.",
        "verify": "Inspect ELF program headers to confirm PT_GNU_RELRO is present.",
    },
    "NATIVE-HARDENING-NO-BIND-NOW": {
        "remediation": "Enable immediate symbol binding for Full RELRO using -Wl,-z,relro,-z,now.",
        "verify": "Check ELF dynamic tags for DT_BIND_NOW, DF_BIND_NOW, or DF_1_NOW alongside PT_GNU_RELRO.",
    },
    "NATIVE-HARDENING-NO-CANARY": {
        "remediation": "Compile C/C++ sources with -fstack-protector-strong (the modern Android NDK default) so stack buffers are guarded.",
        "verify": "Check imported dynamic symbols for __stack_chk_fail (or __stack_chk_fail_local) on functions with stack buffers.",
    },
    "NATIVE-HARDENING-NO-FORTIFY": {
        "remediation": "Build with optimization (-O2) and -D_FORTIFY_SOURCE=2 (or NDK fortify defaults) so bounds-checked *_chk wrappers are emitted.",
        "verify": "Inspect native symbol imports to verify fortified *_chk variants are used where buffer bounds are known (best-effort check: functions whose destination size is unknown at compile time keep unfortified calls).",
    },
    "NATIVE-HARDENING-RPATH": {
        "remediation": "Remove linker -rpath / -Wl,-rpath options so native libraries rely on Android linker namespaces rather than embedded paths.",
        "verify": "Confirm neither DT_RPATH nor DT_RUNPATH appears in the ELF dynamic section.",
    },
    "NATIVE-HARDENING-NOT-STRIPPED": {
        "remediation": "Strip debugging and static symbol tables from release native libraries (llvm-strip / strip --strip-all).",
        "verify": "Inspect ELF sections to confirm .symtab and .debug_* sections are absent while retaining only .dynsym.",
    },
    "NATIVE-JNI-EXPORT": {
        "remediation": "Audit each exported Java_* and JNI_OnLoad entrypoint for input bounds checks, integer overflows, and anti-tampering assumptions.",
        "verify": "Review exported .dynsym Java_* functions against documented JNI interfaces and ensure unneeded internal symbols use hidden visibility.",
    },
    "XPLAT-RN-HERMES": {
        "remediation": "Verify sensitive secrets are never embedded in JS/Hermes bundles and pair static string scanning with runtime dynamic instrumentation.",
        "verify": "Confirm no hardcoded secrets or insecure cleartext API URLs appear in the Hermes string table or dynamic network captures.",
        "impact": "Java/Kotlin AST rules cannot inspect Hermes bytecode logic; embedded constants may still expose endpoints, feature flags, or tokens.",
        "note": "React Native Hermes bytecode bundle inspection coverage marker (bounded header and string table scan).",
    },
    "XPLAT-RN-CLEARTEXT": {
        "remediation": "Migrate API and asset endpoints to HTTPS with valid TLS validation.",
        "verify": "Inspect the React Native bundle network configuration and capture traffic during dynamic execution to verify HTTPS enforcement.",
        "impact": "Network traffic over cleartext HTTP can be intercepted or tampered with by an on-path attacker.",
        "note": "Extracted from bundled React Native JavaScript source or Hermes bytecode string table.",
    },
    "XPLAT-RN-SECRET": {
        "remediation": "Remove private credentials from client bundles, issue short-lived user-scoped tokens from a backend, and revoke exposed secrets.",
        "verify": "Search the rebuilt React Native bundle to confirm the secret literal has been removed.",
        "impact": "Secrets embedded in client JS bundles or Hermes string tables are accessible to anyone inspecting the APK.",
        "note": "Credential-shaped literal or secret token format extracted from a React Native bundle.",
    },
    "XPLAT-RN-ASYNCSTORAGE": {
        "remediation": "Store sensitive tokens in Android Keystore-backed encrypted storage (such as react-native-keychain) rather than plain AsyncStorage.",
        "verify": "Inspect on-device RKStorage SQLite/SharedPreferences after sign-in to confirm sensitive values are absent or encrypted.",
        "impact": "Sensitive session tokens, credentials, or PII stored in plain AsyncStorage can be extracted from device backups or rooted devices.",
        "note": "Triggered on AsyncStorage key usage matching sensitive credential/token names.",
    },
    "XPLAT-FLUTTER-METADATA": {
        "remediation": "Treat Dart snapshot string constants as public to attackers and verify dynamic TLS behavior with BoringSSL-aware instrumentation during authorised testing.",
        "verify": "Check libapp.so/flutter_assets extracted literals and verify API transport security under dynamic traffic observation.",
        "impact": "Dart application logic compiled into libapp.so is opaque to Java AST rules, and dynamic HTTPS interception requires Flutter BoringSSL hooks.",
        "note": "Flutter AOT Dart snapshot and BoringSSL runtime metadata coverage marker.",
    },
    "XPLAT-FLUTTER-CLEARTEXT": {
        "remediation": "Upgrade all production Flutter endpoints to HTTPS.",
        "verify": "Confirm live Flutter network connections use TLS and reject cleartext fallback.",
        "impact": "Traffic sent over plain HTTP exposes requests and responses to interception and tampering.",
        "note": "Extracted from Flutter Dart snapshot (libapp.so), kernel blob, or flutter_assets bundle.",
    },
    "XPLAT-FLUTTER-SECRET": {
        "remediation": "Move private credentials server-side, rotate any exposed token, and use ephemeral per-session credentials on the client.",
        "verify": "Verify the token string is no longer present in libapp.so or assets.",
        "impact": "Keys embedded in libapp.so or bundled Flutter assets can be recovered with simple string extraction.",
        "note": "Credential-shaped token format matched inside extracted strings from Flutter snapshot or flutter_assets.",
    },
    "XPLAT-UNITY-IL2CPP": {
        "remediation": "Avoid embedding secrets in C# string literals stored in global-metadata.dat and enforce transport security at runtime.",
        "verify": "Review extracted metadata strings for exposed endpoints or credentials and test network traffic dynamically.",
        "impact": "C# game/application logic is compiled to native IL2CPP code and is not covered by Java/Kotlin AST checks.",
        "note": "Unity IL2CPP global-metadata.dat header and bounded string scan coverage marker.",
    },
    "XPLAT-UNITY-CLEARTEXT": {
        "remediation": "Switch UnityWebRequest/network calls to HTTPS endpoints.",
        "verify": "Capture live Unity runtime traffic and confirm HTTPS usage.",
        "impact": "Cleartext Unity HTTP requests are vulnerable to passive observation and active manipulation.",
        "note": "Extracted from Unity IL2CPP global-metadata.dat or libil2cpp.so printable strings.",
    },
    "XPLAT-UNITY-SECRET": {
        "remediation": "Remove embedded secrets from client builds and rotate exposed keys.",
        "verify": "Re-scan built global-metadata.dat and libil2cpp.so after remediation.",
        "impact": "Secrets embedded in global-metadata.dat or libil2cpp.so are trivial to dump statically from the APK.",
        "note": "Credential-shaped token format matched in Unity IL2CPP metadata or native strings.",
    },
    "XPLAT-XAMARIN-ASSEMBLIES": {
        "remediation": "Protect sensitive server communication with TLS, avoid client secrets in managed assemblies, and pair static scans with dynamic runtime checks.",
        "verify": "Inspect decompiled user assemblies and verify dynamic API traffic.",
        "impact": "C#/.NET IL assemblies contain application logic outside Java/Kotlin rules and may embed endpoints or credentials in ASCII or UTF-16LE #US heaps.",
        "note": "Xamarin/.NET MAUI assemblies.blob (XABA/XALZ) or assemblies/*.dll bounded inspection marker.",
    },
    "XPLAT-XAMARIN-CLEARTEXT": {
        "remediation": "Use HTTPS endpoints in HttpClient/WebClient calls.",
        "verify": "Inspect managed assembly HTTP configuration and live traffic.",
        "impact": "Cleartext HTTP communication exposes data in transit.",
        "note": "Extracted from Xamarin/.NET user assembly ASCII or UTF-16LE (#US) strings.",
    },
    "XPLAT-XAMARIN-SECRET": {
        "remediation": "Remove client-side secrets from managed assemblies and rotate exposed tokens.",
        "verify": "Confirm the credential literal is removed from packaged assemblies.",
        "impact": "Managed .NET assemblies can be decompiled directly to C# source.",
        "note": "Credential-shaped token format detected in Xamarin/.NET user assembly ASCII or UTF-16LE (#US) strings.",
    },
    "XPLAT-XAMARIN-TLS-BYPASS": {
        "remediation": "Remove the trust-all callback and validate certificates with the platform defaults (chain and hostname validation); investigate any conditional bypass left in release builds.",
        "verify": "Confirm the callback delegate no longer returns a constant value and dynamic traffic capture shows invalid certificates being rejected.",
        "impact": "TLS server certificates are accepted without validation, so machine-in-the-middle attackers can intercept or tamper with traffic the app believes is secured.",
        "note": "Managed IL recovery: certificate-validation callback installed with a provably constant-true delegate body (instruction-level provenance).",
    },
    "XPLAT-XAMARIN-CLEARTEXT-CALL": {
        "remediation": "Migrate the endpoint to HTTPS and enforce TLS in the managed network layer.",
        "verify": "Capture the app's managed network traffic and confirm the previously-cleartext endpoint is contacted over TLS.",
        "impact": "Managed code demonstrably transmits to a cleartext endpoint, exposing the request and its payload to interception and tampering.",
        "note": "Managed IL recovery: cleartext http/ws string literal paired with a known network-send call in one method body (instruction-level provenance).",
    },
    "XPLAT-CORDOVA-CONFIG": {
        "remediation": "Restrict <access origin> and <allow-navigation> to explicit https:// origins, scope <allow-intent> tightly, disable AndroidInsecureFileModeEnabled and AllowUntrustedCerts, and remove cleartext plugins/preferences.",
        "verify": "Inspect res/xml/config.xml for <access>, <allow-navigation>, <allow-intent>, <content>, and security <preference> directives.",
        "impact": "Overly permissive origins or navigations let untrusted or MITM-tampered pages execute inside the Cordova WebView with access to native plugins.",
        "note": "Cordova res/xml/config.xml widget security directive audit.",
    },
    "XPLAT-CORDOVA-CLEARTEXT": {
        "remediation": "Migrate all remote API and resource URLs in assets/www/ to HTTPS.",
        "verify": "Search assets/www/ for http:// URLs and confirm dynamic traffic uses TLS.",
        "impact": "Cleartext HTTP requests from the Cordova WebView can be intercepted or modified on untrusted networks.",
        "note": "Extracted from Cordova web assets under assets/www/.",
    },
    "XPLAT-CORDOVA-SECRET": {
        "remediation": "Remove private credentials from Cordova assets, issue short-lived server-backed tokens, and rotate any exposed values.",
        "verify": "Search assets/www/ and res/xml/config.xml to confirm the secret literal is removed.",
        "impact": "Secrets embedded in Cordova web assets or config.xml are directly readable after unpacking the APK.",
        "note": "Credential-shaped literal or secret token format extracted from Cordova assets or config.xml.",
    },
    "XPLAT-CORDOVA-STORAGE": {
        "remediation": "Store sensitive tokens in Android Keystore-backed encrypted storage plugins rather than localStorage or sessionStorage.",
        "verify": "Inspect WebView Local Storage and app storage directories on-device after sign-in to confirm sensitive values are absent or encrypted.",
        "impact": "Tokens, credentials, or session state written to plain WebView storage are persisted unencrypted on disk.",
        "note": "Triggered when Cordova JS assets access sensitive keys via localStorage, sessionStorage, or NativeStorage.",
    },
    "XPLAT-CAPACITOR-CONFIG": {
        "remediation": "Set server.androidScheme to 'https', remove dev server.url and server.cleartext=true, restrict server.allowNavigation to trusted HTTPS hosts, and disable allowMixedContent and webContentsDebuggingEnabled.",
        "verify": "Inspect assets/capacitor.config.json server and android sections before release.",
        "impact": "Cleartext schemes, remote server.url overrides, or wildcard allowNavigation expose the Capacitor WebView and its native plugin bridge to untrusted origins.",
        "note": "Capacitor assets/capacitor.config.json configuration audit.",
    },
    "XPLAT-CAPACITOR-CLEARTEXT": {
        "remediation": "Upgrade all remote API and asset endpoints in assets/public/ to HTTPS.",
        "verify": "Search assets/public/ for http:// URLs and capture dynamic traffic to confirm TLS.",
        "impact": "Cleartext HTTP requests issued from the Capacitor WebView or native HTTP layer are vulnerable to interception and tampering.",
        "note": "Extracted from Capacitor web assets under assets/public/.",
    },
    "XPLAT-CAPACITOR-SECRET": {
        "remediation": "Remove embedded credentials from Capacitor assets, fetch ephemeral tokens from an authenticated backend, and revoke exposed secrets.",
        "verify": "Search assets/public/ and assets/capacitor.config.json to confirm the secret is gone.",
        "impact": "Secrets embedded in Capacitor web bundles or configuration files can be recovered by anyone inspecting the APK.",
        "note": "Credential-shaped literal or secret token format extracted from Capacitor web assets or config JSON.",
    },
    "XPLAT-CAPACITOR-STORAGE": {
        "remediation": "Encrypt sensitive credentials and tokens with Android Keystore-backed secure storage instead of plain Preferences or localStorage.",
        "verify": "Inspect CapacitorStorage SharedPreferences XML and WebView Local Storage after authentication to confirm sensitive values are encrypted or absent.",
        "impact": "Capacitor Preferences (SharedPreferences) and WebView localStorage store items unencrypted and extractable via backups or rooted devices.",
        "note": "Triggered when Capacitor JS assets access sensitive keys via Preferences/Storage or Web Storage.",
    },
    "PLAT-SCREEN-PROTECTION": {
        "remediation": "Maintain FLAG_SECURE, setRecentsScreenshotEnabled(false), and SecureFlagPolicy.SecureOn across all authentication, payment, and secret screens.",
        "verify": "Confirm sensitive activities and dialogs retain FLAG_SECURE / setRecentsScreenshotEnabled(false) and test task switcher thumbnails.",
    },
    "PLAT-SCREEN-CAPTURE-DISABLED": {
        "remediation": "Remove clearFlags(FLAG_SECURE), setRecentsScreenshotEnabled(true), and setSecure(false) from views or activities displaying sensitive data.",
        "verify": "Search sources for clearFlags(FLAG_SECURE) and setRecentsScreenshotEnabled(true) and confirm screens fail closed against capture.",
    },
    "PLAT-TAPJACKING-DISABLED": {
        "remediation": "Remove setFilterTouchesWhenObscured(false) / android:filterTouchesWhenObscured=\"false\", enable obscured-touch filtering, and avoid returning true unconditionally in onFilterTouchEventForSecurity().",
        "verify": "Inspect sensitive views/layouts and confirm filterTouchesWhenObscured=\"true\" or FLAG_WINDOW_IS_OBSCURED rejection.",
    },
    "PLAT-KEYBOARD-CACHE": {
        "remediation": "Configure password inputType variations (TYPE_TEXT_VARIATION_PASSWORD / numberPassword) or TYPE_TEXT_FLAG_NO_SUGGESTIONS (android:inputType=\"textNoSuggestions\") on sensitive inputs.",
        "verify": "Inspect layout XML and EditText.setInputType() calls for OTP, PIN, password, CVV, and secret fields to confirm dictionary caching is suppressed.",
    },
    "PLAT-KEYBOARD-CACHE-DISABLED": {
        "remediation": "Maintain password inputType variations or TYPE_TEXT_FLAG_NO_SUGGESTIONS across all credential and transient-secret fields.",
        "verify": "Confirm sensitive input elements carry Password or textNoSuggestions attributes.",
    },
    "AUTH-AUTOFILL-BLOCKED": {
        "remediation": "Remove IMPORTANT_FOR_AUTOFILL_NO from reusable username/password fields and declare android:autofillHints=\"username\" / \"password\" for credential managers.",
        "verify": "Inspect login EditText views and verify password managers can autofill username and password fields.",
    },
    "AUTH-CREDENTIAL-AUTOFILL": {
        "remediation": "Maintain explicit autofillHints (username/password) or CredentialManager integration on authentication forms while keeping transient OTP/CVV fields excluded.",
        "verify": "Test authentication forms with an Android AutofillService / CredentialManager provider.",
    },
    "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK": {
        "remediation": "Remove setDeviceCredentialAllowed(true) and DEVICE_CREDENTIAL from setAllowedAuthenticators() on sensitive operations requiring BIOMETRIC_STRONG with a CryptoObject.",
        "verify": "Inspect BiometricPrompt.PromptInfo and KeyGenParameterSpec configuration to ensure only BIOMETRIC_STRONG is permitted for critical flows.",
    },
    "CRYPTO-DEVICE-LOCK-CHECK": {
        "remediation": "Pair KeyguardManager.isDeviceSecure() checks with AndroidKeyStore keys configured via setUserAuthenticationRequired(true).",
        "verify": "Confirm lock-screen checks enforce fail-closed behavior and bind sensitive cryptographic keys to authentication.",
    },
    "CRYPTO-SIGNATURE-WEAK": {
        "remediation": "Use SHA256withECDSA or SHA256withRSA/PSS and enforce fail-closed checks on the boolean return value of Signature.verify().",
        "verify": "Search sources for Signature.getInstance and .verify() calls and verify strong algorithms and conditional enforcement.",
    },
    "NET-SSLSOCKET-NO-HOSTNAME": {
        "remediation": "Invoke SSLParameters.setEndpointIdentificationAlgorithm(\"HTTPS\") on connected SSLSockets or validate peer hostnames via HttpsURLConnection.getDefaultHostnameVerifier().verify(host, session).",
        "verify": "Connect to a certificate with an unmatched CN/SAN and verify the SSLSocket handshake fails.",
    },
    "NET-GMS-PROVIDER-UPDATED": {
        "remediation": "Handle ProviderInstaller failures cleanly (fail closed on unrecoverable errors) and maintain minimum TLS requirements in Network Security Config.",
        "verify": "Confirm ProviderInstaller.installIfNeeded/installIfNeededAsync is invoked during early app initialization or before network calls.",
    },
    "IPC-IMPLICIT-SERVICE-INTENT": {
        "remediation": "Construct explicit Service Intents naming the target component class or call .setPackage(getPackageName()) before startService()/bindService().",
        "verify": "Inspect every startService/bindService call site to confirm an explicit component or package restriction is bound.",
    },
    "PLAT-DEEPLINK-UNVALIDATED": {
        "remediation": "Validate deep-link URI scheme, host, and path against an explicit allowlist before routing to WebView.loadUrl(), startActivity(), file, or database APIs.",
        "verify": "Pass crafted scheme/host/query payloads to the deep-link handler and confirm untrusted inputs are rejected.",
    },
    "CODE-ENFORCED-UPDATE": {
        "remediation": "Maintain AppUpdateType.IMMEDIATE flows alongside server-side minimum-version enforcement so critical security patches cannot be bypassed.",
        "verify": "Test Play In-App Update handling when a critical/immediate update is flagged.",
    },
    "CODE-STRICTMODE-LEAK": {
        "remediation": "Wrap StrictMode policy setup and penaltyLog() inside if (BuildConfig.DEBUG) guards so release APKs never log diagnostics or crash paths.",
        "verify": "Confirm StrictMode setup does not run in release builds.",
    },
    "RES-APP-INTEGRITY-CHECK": {
        "remediation": "Cross-check verified signing certificate digests and enforce fail-closed server attestation where tampering creates fraud risk.",
        "verify": "Re-sign the APK with a test key and verify the integrity check detects the mismatch.",
    },
    "RES-DEVICE-ATTESTATION": {
        "remediation": "Verify Play Integrity API verdicts server-side with single-use nonces before granting high-value operations.",
        "verify": "Inspect server-side token verification and nonce binding for Play Integrity requests.",
    },
    "RES-DEBUGGER-DETECTION": {
        "remediation": "Combine Java/native debugger checks with server-side integrity controls if the threat model requires anti-tampering.",
        "verify": "Attach a Java/native debugger (JDWP/ptrace) in test builds and verify expected response.",
    },
    "RES-EMULATOR-DETECTION": {
        "remediation": "Supplement static property/file emulator checks with Play Integrity device verdict validation when anti-automation matters.",
        "verify": "Launch on an emulator vs physical device and observe tamper-detection telemetry.",
    },
}

# Permission requirements for sensitive API calls.
# Format: rule_id -> (tuple_of_required_permissions, gate_type)
# gate_type "hard": platform throws SecurityException if no required permission is declared.
# gate_type "soft": permission improves access or capability but does not gate execution.
PERMISSION_REQUIREMENTS: dict[str, tuple[tuple[str, ...], str]] = {
    "PRIV-SMS": (
        ("android.permission.SEND_SMS",),
        "hard",
    ),
    "PRIV-LOCATION": (
        ("android.permission.ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"),
        "hard",
    ),
    "PRIV-DEVICE-ID": (
        ("android.permission.READ_PHONE_STATE",),
        "hard",
    ),
    "PLAT-OVERLAY-WINDOW": (
        ("android.permission.SYSTEM_ALERT_WINDOW",),
        "hard",
    ),
}

# Hard skip list for third-party packages found in app code.
# All entries end with '/' to enforce segment-boundary matching.
SKIP_PACKAGES = (
    "com/google/", "com/android/", "androidx/", "kotlin/", "okhttp3/",
    "com/squareup/okhttp/", "retrofit2/", "com/google/gson/", "io/realm/",
    "com/facebook/react/", "com/airbnb/", "dagger/", "butterknife/",
    "com/bumptech/glide/", "org/greenrobot/", "com/crashlytics/",
    "com/google/firebase/crashlytics/", "rx/", "io/reactivex/",
    "com/yahoo/", "org/apache/", "com/squareup/picasso/",
)

# Android platform and language runtime package path prefixes.
# These represent underlying framework code excluded from app analysis.
PLATFORM_PREFIXES: tuple[str, ...] = (
    "androidx/",
    "kotlin/",
    "kotlinx/",
    "com/android/",
    "android/",
    "java/",
    "javax/",
)

# Ordered, documented well-known third-party library package path prefixes.
# All entries end with '/' to enforce segment-boundary matching.
THIRDPARTY_PREFIXES: tuple[str, ...] = (
    # Networking & HTTP clients
    "okhttp3/",
    "com/squareup/okhttp/",
    "retrofit2/",
    "com/squareup/picasso/",
    "org/conscrypt/",
    # Google & Firebase SDKs
    "com/google/firebase/crashlytics/",
    "com/google/firebase/",
    "com/google/android/gms/",
    "com/google/gson/",
    "com/google/",
    # Analytics, Diagnostics & Tracking
    "com/crashlytics/",
    "com/flurry/",
    "com/mixpanel/",
    "com/adjust/sdk/",
    "com/appsflyer/",
    "io/sentry/",
    # Frameworks, UI & Utilities
    "com/bumptech/glide/",
    "com/airbnb/",
    "com/facebook/react/",
    "com/facebook/",
    "dagger/",
    "butterknife/",
    "io/realm/",
    "org/greenrobot/",
    "rx/",
    "io/reactivex/",
    "com/yahoo/",
    "org/apache/",
)


def _matches_prefix_boundary(path: str, prefixes: tuple[str, ...] | list[str]) -> str | None:
    """Check if package path starts with any prefix at segment boundary."""
    norm_path = path.lstrip("/")
    for prefix in prefixes:
        p = prefix.lstrip("/")
        if not p.endswith("/"):
            p = f"{p}/"
        if norm_path.startswith(p):
            return p
    return None


def is_thirdparty(path: str, extra: list[str] | tuple[str, ...] | None = None,
                   app_package: str | None = None) -> bool:
    """Return True if path classifies as third-party SDK or platform code."""
    origin, _ = classify_path(path, app_package=app_package or "", extra=extra)
    return origin in ("sdk", "platform")


def classify_path(path: str, app_package: str = "",
                  extra: list[str] | tuple[str, ...] | None = None) -> tuple[str, str]:
    """Classify a source path into ('app' | 'sdk' | 'platform', package_identifier).

    1. Checks if path starts with the app's own package prefix -> ('app', '')
    2. Checks if path matches platform runtime prefixes -> ('platform', platform_name)
    3. Checks if path matches third-party / SDK prefixes -> ('sdk', sdk_package)
    4. Fallback -> ('app', '')
    """
    norm_path = path.lstrip("/")
    norm_path = re.sub(r"^(?:(?:jadx/)?sources/|smali(?:_classes\d+)?/)", "", norm_path)

    if app_package:
        app_prefix = app_package.replace(".", "/").strip("/") + "/"
        if norm_path.startswith(app_prefix):
            return "app", ""

    plat_match = _matches_prefix_boundary(norm_path, PLATFORM_PREFIXES)
    if plat_match:
        return "platform", plat_match.strip("/").replace("/", ".")

    all_tp: list[str] = list(THIRDPARTY_PREFIXES)
    for p in SKIP_PACKAGES:
        if p not in all_tp:
            all_tp.append(p)
    if extra:
        for p in extra:
            if p not in all_tp:
                all_tp.append(p)

    tp_match = _matches_prefix_boundary(norm_path, all_tp)
    if tp_match:
        dir_path = norm_path.rsplit("/", 1)[0] if "/" in norm_path else ""
        dir_parts = dir_path.split("/") if dir_path else []
        tp_parts = tp_match.strip("/").split("/")
        if len(tp_parts) >= 3:
            sdk_pkg = ".".join(tp_parts)
        elif len(dir_parts) >= 3 and dir_parts[0] in ("com", "org", "io", "net"):
            sdk_pkg = ".".join(dir_parts[:3])
        elif len(dir_parts) >= 2 and dir_parts[0] in ("com", "org", "io", "net"):
            sdk_pkg = ".".join(dir_parts[:2])
        elif dir_parts:
            sdk_pkg = dir_parts[0]
        else:
            sdk_pkg = tp_match.strip("/").replace("/", ".")
        return "sdk", sdk_pkg

    return "app", ""
