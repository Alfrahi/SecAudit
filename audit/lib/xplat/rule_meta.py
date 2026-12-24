"""Metadata catalog for cross-platform static analysis rules."""
from __future__ import annotations

CROSSPLATFORM_RULE_META: dict[str, dict[str, str]] = {
    "XPLAT-RN-HERMES": {
        "title": "React Native Hermes bytecode bundle",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "React Native application code is compiled to Hermes bytecode (.hbc). "
            "SecAudit inspected the bytecode header and printable string table under "
            "a bounded size budget, while instruction opcodes remain un-decompiled."
        ),
        "impact": (
            "Java/Kotlin AST rules cannot inspect Hermes bytecode logic; embedded "
            "constants may still expose endpoints, feature flags, or tokens."
        ),
        "remediation": (
            "Verify sensitive secrets are never embedded in JS/Hermes bundles and "
            "pair static string scanning with runtime dynamic instrumentation."
        ),
        "verify": (
            "Confirm no hardcoded secrets or insecure cleartext API URLs appear "
            "in the Hermes string table or dynamic network captures."
        ),
    },
    "XPLAT-RN-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in React Native bundle",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from the bundled React Native "
            "JavaScript source or Hermes string table."
        ),
        "impact": (
            "Network traffic over cleartext HTTP can be intercepted or tampered with "
            "by an on-path attacker."
        ),
        "remediation": "Migrate API and asset endpoints to HTTPS with valid TLS validation.",
        "verify": (
            "Inspect the React Native bundle network configuration and capture "
            "traffic during dynamic execution to verify HTTPS enforcement."
        ),
    },
    "XPLAT-RN-SECRET": {
        "title": "Credential or API token in React Native bundle",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "the React Native bundle."
        ),
        "impact": (
            "Secrets embedded in client JS bundles or Hermes string tables are "
            "accessible to anyone inspecting the APK."
        ),
        "remediation": (
            "Remove private credentials from client bundles, issue short-lived "
            "user-scoped tokens from a backend, and revoke exposed secrets."
        ),
        "verify": (
            "Search the rebuilt React Native bundle to confirm the secret literal "
            "has been removed."
        ),
    },
    "XPLAT-RN-ASYNCSTORAGE": {
        "title": "React Native AsyncStorage key usage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "React Native AsyncStorage read/write calls were found in the JS "
            "bundle. Standard AsyncStorage persists unencrypted SQLite/RocksDB rows."
        ),
        "impact": (
            "Sensitive session tokens, credentials, or PII stored in plain "
            "AsyncStorage can be extracted from device backups or rooted devices."
        ),
        "remediation": (
            "Store sensitive tokens in Android Keystore-backed encrypted storage "
            "(such as react-native-keychain) rather than plain AsyncStorage."
        ),
        "verify": (
            "Inspect on-device RKStorage SQLite/SharedPreferences after sign-in "
            "to confirm sensitive values are absent or encrypted."
        ),
    },
    "XPLAT-FLUTTER-METADATA": {
        "title": "Flutter Dart snapshot & BoringSSL engine metadata",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Flutter AOT Dart snapshot (libapp.so) and/or engine runtime "
            "(libflutter.so) strings were inspected under a bounded size budget. "
            "BoringSSL ships statically inside libflutter.so and ignores Android "
            "user-installed CA certificates by default."
        ),
        "impact": (
            "Dart application logic compiled into libapp.so is opaque to Java AST "
            "rules, and dynamic HTTPS interception requires Flutter BoringSSL hooks."
        ),
        "remediation": (
            "Treat Dart snapshot string constants as public to attackers and verify "
            "dynamic TLS behavior with BoringSSL-aware instrumentation during authorised testing."
        ),
        "verify": (
            "Check libapp.so/flutter_assets extracted literals and verify API "
            "transport security under dynamic traffic observation."
        ),
    },
    "XPLAT-FLUTTER-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Flutter snapshot or assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL string was found inside the Flutter Dart "
            "snapshot (libapp.so), kernel blob, or flutter_assets bundle."
        ),
        "impact": (
            "Traffic sent over plain HTTP exposes requests and responses to "
            "interception and tampering."
        ),
        "remediation": "Upgrade all production Flutter endpoints to HTTPS.",
        "verify": (
            "Confirm live Flutter network connections use TLS and reject cleartext "
            "fallback."
        ),
    },
    "XPLAT-FLUTTER-SECRET": {
        "title": "Credential or API token in Flutter snapshot or assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was matched inside extracted strings "
            "from the Flutter snapshot or flutter_assets."
        ),
        "impact": (
            "Keys embedded in libapp.so or bundled Flutter assets can be recovered "
            "with simple string extraction."
        ),
        "remediation": (
            "Move private credentials server-side, rotate any exposed token, and "
            "use ephemeral per-session credentials on the client."
        ),
        "verify": "Verify the token string is no longer present in libapp.so or assets.",
    },
    "XPLAT-UNITY-IL2CPP": {
        "title": "Unity IL2CPP compiled metadata detected",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Unity IL2CPP metadata (global-metadata.dat) and/or native engine code "
            "(libil2cpp.so) was parsed for header version and bounded printable strings."
        ),
        "impact": (
            "C# game/application logic is compiled to native IL2CPP code and is "
            "not covered by Java/Kotlin AST checks."
        ),
        "remediation": (
            "Avoid embedding secrets in C# string literals stored in "
            "global-metadata.dat and enforce transport security at runtime."
        ),
        "verify": (
            "Review extracted metadata strings for exposed endpoints or credentials "
            "and test network traffic dynamically."
        ),
    },
    "XPLAT-UNITY-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Unity IL2CPP metadata",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from Unity IL2CPP metadata "
            "or native library strings."
        ),
        "impact": (
            "Cleartext Unity HTTP requests are vulnerable to passive observation "
            "and active manipulation."
        ),
        "remediation": "Switch UnityWebRequest/network calls to HTTPS endpoints.",
        "verify": "Capture live Unity runtime traffic and confirm HTTPS usage.",
    },
    "XPLAT-UNITY-SECRET": {
        "title": "Credential or API token in Unity IL2CPP assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was identified inside Unity "
            "IL2CPP metadata or native strings."
        ),
        "impact": (
            "Secrets embedded in global-metadata.dat or libil2cpp.so are trivial "
            "to dump statically from the APK."
        ),
        "remediation": "Remove embedded secrets from client builds and rotate exposed keys.",
        "verify": "Re-scan built global-metadata.dat and libil2cpp.so after remediation.",
    },
    "XPLAT-XAMARIN-ASSEMBLIES": {
        "title": "Xamarin / .NET assembly bundle detected",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "Xamarin/.NET MAUI assembly files (assemblies/*.dll or "
            "assemblies.blob XABA/XALZ stores) were unpacked and inspected under "
            "a bounded size budget."
        ),
        "impact": (
            "C#/.NET IL assemblies contain application logic outside Java/Kotlin "
            "rules and may embed endpoints or credentials in ASCII or UTF-16LE #US heaps."
        ),
        "remediation": (
            "Protect sensitive server communication with TLS, avoid client secrets "
            "in managed assemblies, and pair static scans with dynamic runtime checks."
        ),
        "verify": "Inspect decompiled user assemblies and verify dynamic API traffic.",
    },
    "XPLAT-XAMARIN-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Xamarin/.NET assemblies",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from Xamarin/.NET user "
            "assembly ASCII or UTF-16LE (#US) strings."
        ),
        "impact": "Cleartext HTTP communication exposes data in transit.",
        "remediation": "Use HTTPS endpoints in HttpClient/WebClient calls.",
        "verify": "Inspect managed assembly HTTP configuration and live traffic.",
    },
    "XPLAT-XAMARIN-SECRET": {
        "title": "Credential or API token in Xamarin/.NET assemblies",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped token format was detected inside Xamarin/.NET "
            "user assembly ASCII or UTF-16LE (#US) strings."
        ),
        "impact": "Managed .NET assemblies can be decompiled directly to C# source.",
        "remediation": "Remove client-side secrets from managed assemblies and rotate exposed tokens.",
        "verify": "Confirm the credential literal is removed from packaged assemblies.",
    },
    "XPLAT-XAMARIN-TLS-BYPASS": {
        "title": "Managed TLS certificate validation override in .NET assembly",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "CWE-295",
        "description": (
            "IL method recovery found a managed method installing a certificate "
            "validation callback (ServicePointManager.ServerCertificateValidationCallback "
            "or HttpClientHandler.ServerCertificateCustomValidationCallback) whose "
            "delegate body is provably constant-true (ldc.i4.1; ret) — the IL shape "
            "of a trust-all certificate validator."
        ),
        "impact": (
            "TLS server certificates are accepted without validation, so "
            "machine-in-the-middle attackers can intercept or tamper with "
            "traffic the app believes is secured."
        ),
        "remediation": (
            "Remove the trust-all callback and validate certificates with the "
            "platform defaults (chain and hostname validation); investigate any "
            "conditional bypass left in release builds."
        ),
        "verify": (
            "Confirm the callback delegate no longer returns a constant value "
            "and dynamic traffic capture shows invalid certificates being rejected."
        ),
    },
    "XPLAT-XAMARIN-CLEARTEXT-CALL": {
        "title": "Cleartext URL used in managed network call",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "IL method recovery paired a cleartext http:// or ws:// string "
            "literal with a call to a known network-send member (HttpClient, "
            "HttpWebRequest, WebClient, FtpWebRequest) inside one managed "
            "method body."
        ),
        "impact": (
            "Managed code demonstrably transmits to a cleartext endpoint, "
            "exposing the request and its payload to interception and tampering."
        ),
        "remediation": "Migrate the endpoint to HTTPS and enforce TLS in the managed network layer.",
        "verify": (
            "Capture the app's managed network traffic and confirm the "
            "previously-cleartext endpoint is contacted over TLS."
        ),
    },
    "XPLAT-CORDOVA-CONFIG": {
        "title": "Insecure Cordova WebView or origin configuration",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "Cordova res/xml/config.xml permits wildcard origins or navigations, "
            "cleartext remote origins, permissive allow-intent rules, or insecure "
            "WebView/cleartext preferences."
        ),
        "impact": (
            "Overly permissive origins or navigations let untrusted or MITM-tampered "
            "pages execute inside the Cordova WebView with access to native plugins."
        ),
        "remediation": (
            "Restrict <access origin> and <allow-navigation> to explicit https:// origins, "
            "scope <allow-intent> tightly, disable AndroidInsecureFileModeEnabled and "
            "AllowUntrustedCerts, and remove cleartext plugins/preferences."
        ),
        "verify": (
            "Inspect res/xml/config.xml for <access>, <allow-navigation>, "
            "<allow-intent>, <content>, and security <preference> directives."
        ),
    },
    "XPLAT-CORDOVA-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Cordova web assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from bundled Cordova HTML or "
            "JavaScript assets under assets/www/."
        ),
        "impact": (
            "Cleartext HTTP requests from the Cordova WebView can be intercepted "
            "or modified on untrusted networks."
        ),
        "remediation": "Migrate all remote API and resource URLs in assets/www/ to HTTPS.",
        "verify": "Search assets/www/ for http:// URLs and confirm dynamic traffic uses TLS.",
    },
    "XPLAT-CORDOVA-SECRET": {
        "title": "Credential or API token in Cordova web assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "Cordova assets under assets/www/ or res/xml/config.xml."
        ),
        "impact": (
            "Secrets embedded in Cordova web assets or config.xml are directly "
            "readable after unpacking the APK."
        ),
        "remediation": (
            "Remove private credentials from Cordova assets, issue short-lived "
            "server-backed tokens, and rotate any exposed values."
        ),
        "verify": "Search assets/www/ and res/xml/config.xml to confirm the secret literal is removed.",
    },
    "XPLAT-CORDOVA-STORAGE": {
        "title": "Sensitive key stored in unencrypted Cordova WebView storage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Cordova web assets reference a sensitive key in unencrypted Web Storage "
            "(localStorage/sessionStorage) or plain NativeStorage/AsyncStorage."
        ),
        "impact": (
            "Tokens, credentials, or session state written to plain WebView storage "
            "are persisted unencrypted on disk."
        ),
        "remediation": (
            "Store sensitive tokens in Android Keystore-backed encrypted storage "
            "plugins rather than localStorage or sessionStorage."
        ),
        "verify": (
            "Inspect WebView Local Storage and app storage directories on-device "
            "after sign-in to confirm sensitive values are absent or encrypted."
        ),
    },
    "XPLAT-CAPACITOR-CONFIG": {
        "title": "Insecure Capacitor server or WebView configuration",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "Capacitor assets/capacitor.config.json enables cleartext traffic, "
            "androidScheme='http', remote server.url loading, permissive allowNavigation, "
            "mixed content, or WebView debugging."
        ),
        "impact": (
            "Cleartext schemes, remote server.url overrides, or wildcard allowNavigation "
            "expose the Capacitor WebView and its native plugin bridge to untrusted origins."
        ),
        "remediation": (
            "Set server.androidScheme to 'https', remove dev server.url and "
            "server.cleartext=true, restrict server.allowNavigation to trusted HTTPS hosts, "
            "and disable allowMixedContent and webContentsDebuggingEnabled."
        ),
        "verify": "Inspect assets/capacitor.config.json server and android sections before release.",
    },
    "XPLAT-CAPACITOR-CLEARTEXT": {
        "title": "Cleartext HTTP endpoint in Capacitor web assets",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "A cleartext http:// URL was extracted from bundled Capacitor HTML or "
            "JavaScript assets under assets/public/."
        ),
        "impact": (
            "Cleartext HTTP requests issued from the Capacitor WebView or native HTTP "
            "layer are vulnerable to interception and tampering."
        ),
        "remediation": "Upgrade all remote API and asset endpoints in assets/public/ to HTTPS.",
        "verify": "Search assets/public/ for http:// URLs and capture dynamic traffic to confirm TLS.",
    },
    "XPLAT-CAPACITOR-SECRET": {
        "title": "Credential or API token in Capacitor web assets",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "A credential-shaped literal or secret token format was extracted from "
            "Capacitor assets under assets/public/ or assets/capacitor.config.json."
        ),
        "impact": (
            "Secrets embedded in Capacitor web bundles or configuration files can "
            "be recovered by anyone inspecting the APK."
        ),
        "remediation": (
            "Remove embedded credentials from Capacitor assets, fetch ephemeral tokens "
            "from an authenticated backend, and revoke exposed secrets."
        ),
        "verify": "Search assets/public/ and assets/capacitor.config.json to confirm the secret is gone.",
    },
    "XPLAT-CAPACITOR-STORAGE": {
        "title": "Sensitive key stored in unencrypted Capacitor storage",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Capacitor web assets reference a sensitive key in unencrypted Web Storage "
            "(localStorage/sessionStorage) or Capacitor Preferences/Storage."
        ),
        "impact": (
            "Capacitor Preferences (SharedPreferences) and WebView localStorage store "
            "items unencrypted and extractable via backups or rooted devices."
        ),
        "remediation": (
            "Encrypt sensitive credentials and tokens with Android Keystore-backed "
            "secure storage instead of plain Preferences or localStorage."
        ),
        "verify": (
            "Inspect CapacitorStorage SharedPreferences XML and WebView Local Storage "
            "after authentication to confirm sensitive values are encrypted or absent."
        ),
    },
}
