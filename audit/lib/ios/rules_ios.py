"""iOS static & dynamic rule catalogue aligned with OWASP MASVS v2."""
from __future__ import annotations

IOS_POSITIVE_IDS: frozenset[str] = frozenset({
    "IOS-MACHO-ENCRYPTED",
    "DYN-IOS-AUTH-BIOMETRIC-BOUND",
    "DYN-IOS-SSL-PINNING-ACTIVE",
})

IOS_REDACT_RULES: frozenset[str] = frozenset({
    "IOS-MACHO-SECRET",
})

IOS_RULE_META: dict[str, dict[str, str]] = {
    "IOS-PLIST-ATS-ARBITRARY-LOADS": {
        "title": "App Transport Security allows arbitrary cleartext loads",
        "severity": "high",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "Info.plist sets NSAppTransportSecurity.NSAllowsArbitraryLoads or insecure "
            "NSExceptionDomains exceptions (NSExceptionAllowsInsecureHTTPLoads), weakening "
            "iOS App Transport Security protections."
        ),
        "impact": (
            "Network requests can fall back to cleartext HTTP or weakened TLS settings, "
            "exposing traffic to on-path interception and tampering."
        ),
        "remediation": (
            "Remove NSAllowsArbitraryLoads (set to false) and eliminate insecure HTTP "
            "exception domains in Info.plist."
        ),
        "verify": (
            "Inspect Info.plist NSAppTransportSecurity settings and confirm HTTPS TLS 1.2+ "
            "enforcement with nscurl --ats-diagnostics."
        ),
    },
    "IOS-PLIST-URL-SCHEMES": {
        "title": "Custom URL schemes registered in Info.plist",
        "severity": "info",
        "masvs": "MASVS-PLATFORM-1",
        "cwe": "CWE-926",
        "description": (
            "Info.plist declares CFBundleURLTypes custom URL schemes. Custom URL schemes "
            "lack domain ownership verification on iOS and can be claimed by other apps."
        ),
        "impact": (
            "Sensitive callbacks, OAuth codes, or unvalidated parameters sent over custom "
            "URL schemes may be intercepted or spoofed by malicious apps."
        ),
        "remediation": (
            "Prefer Universal Links (associated-domains with verified AASA) for sensitive "
            "flows and validate every URL parameter inside application:openURL:."
        ),
        "verify": (
            "Review CFBundleURLSchemes in Info.plist and trace openURL handlers for input "
            "validation and secret handling."
        ),
    },
    "IOS-PLIST-QUERY-SCHEMES": {
        "title": "LSApplicationQueriesSchemes app enumeration list",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-200",
        "description": (
            "Info.plist lists URL schemes in LSApplicationQueriesSchemes used with "
            "UIApplication.canOpenURL: to probe installed third-party apps."
        ),
        "impact": (
            "Large or tracking-oriented scheme lists can profile installed user apps beyond "
            "what is required for core functionality."
        ),
        "remediation": (
            "Restrict LSApplicationQueriesSchemes to schemes strictly required by documented "
            "integrations."
        ),
        "verify": "Audit LSApplicationQueriesSchemes in Info.plist against feature requirements.",
    },
    "IOS-PLIST-FILE-SHARING": {
        "title": "iTunes / Files document sharing enabled in Info.plist",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Info.plist enables UIFileSharingEnabled or LSSupportsOpeningDocumentsInPlace, "
            "exposing the app Documents directory through Finder/iTunes and the Files app."
        ),
        "impact": (
            "Sensitive files, caches, databases, or tokens written into Documents/ become "
            "readable to users and external host backups."
        ),
        "remediation": (
            "Disable UIFileSharingEnabled unless user file export is intentional, and keep "
            "internal app state in Library/Application Support with Data Protection."
        ),
        "verify": (
            "Confirm UIFileSharingEnabled is false or verify no sensitive files are stored "
            "under Documents/."
        ),
    },
    "IOS-ENT-DEBUGGABLE": {
        "title": "Debuggable entitlement (get-task-allow=true)",
        "severity": "high",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "CWE-489",
        "description": (
            "Provisioning or code-signature entitlements set get-task-allow=true, "
            "permitting debugger attachment and task_for_pid inspection."
        ),
        "impact": (
            "Attackers or analysis tools with device access can attach lldb/Frida directly "
            "to inspect memory and bypass controls."
        ),
        "remediation": (
            "Sign distribution builds with get-task-allow=false using a production/App Store "
            "or enterprise distribution provisioning profile."
        ),
        "verify": "Inspect codesign entitlements on the release IPA and verify get-task-allow is false or absent.",
    },
    "IOS-ENT-KEYCHAIN-GROUPS": {
        "title": "Shared Keychain access groups declared",
        "severity": "info",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "",
        "description": (
            "Entitlements declare keychain-access-groups allowing Keychain items tagged with "
            "those groups to be shared across apps under the same Team ID."
        ),
        "impact": (
            "Overbroad or wildcard Keychain sharing widens the blast radius if a companion "
            "app under the same developer team is compromised."
        ),
        "remediation": (
            "Limit keychain-access-groups to the minimum required identifier and enforce "
            "restrictive kSecAttrAccessible classes on secrets."
        ),
        "verify": "Review keychain-access-groups in entitlements against companion bundle IDs.",
    },
    "IOS-ENT-ASSOCIATED-DOMAINS": {
        "title": "Associated Domains entitlement declared",
        "severity": "info",
        "masvs": "MASVS-PLATFORM-1",
        "cwe": "",
        "description": (
            "Entitlements declare com.apple.developer.associated-domains (applinks/webcredentials) "
            "binding universal links or Shared Web Credentials."
        ),
        "impact": (
            "Universal Link routing and Shared Web Credentials depend on the integrity of "
            "each domain's /.well-known/apple-app-site-association file."
        ),
        "remediation": (
            "Audit every associated domain for HTTPS ownership, strict AASA path rules, "
            "and input validation of incoming NSUserActivity URLs."
        ),
        "verify": "Verify each declared domain serves a valid apple-app-site-association file.",
    },
    "IOS-MACHO-NO-PIE": {
        "title": "Mach-O binary lacks Position Independent Executable (MH_PIE)",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-119",
        "description": "The Mach-O header flags omit MH_PIE (0x200000), disabling full ASLR.",
        "impact": (
            "Memory corruption exploitation is significantly easier without Address Space "
            "Layout Randomization."
        ),
        "remediation": "Compile and link with PIE enabled (-fPIE / LD_NO_PIE=NO).",
        "verify": "Verify otool -hv shows PIE in the Mach-O header flags.",
    },
    "IOS-MACHO-NO-CANARY": {
        "title": "Mach-O binary references no stack smash canary symbols",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-120",
        "description": (
            "Neither ___stack_chk_guard nor ___stack_chk_fail was found in the Mach-O "
            "symbol table."
        ),
        "impact": "Stack buffer overflows in C/C++/ObjC routines lack stack-cookie detection.",
        "remediation": "Build native targets with -fstack-protector-strong or -fstack-protector-all.",
        "verify": "Confirm nm/otool shows ___stack_chk_fail in the Mach-O symbol table.",
    },
    "IOS-MACHO-NO-ARC": {
        "title": "Mach-O Objective-C binary appears compiled without ARC",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-401",
        "description": (
            "The Mach-O symbol table does not reference ARC runtime helpers (_objc_release / "
            "_objc_retain)."
        ),
        "impact": (
            "Manual retain/release memory management increases risk of use-after-free and "
            "memory leak defects."
        ),
        "remediation": "Enable Automatic Reference Counting (CLANG_ENABLE_OBJC_ARC = YES).",
        "verify": "Verify _objc_release/_objc_retain symbols appear in compiled Objective-C binaries.",
    },
    "IOS-MACHO-UNENCRYPTED": {
        "title": "Mach-O binary lacks FairPlay encryption (cryptid=0)",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64 reports cryptid=0 (or no encryption "
            "command), meaning the binary sections on disk are unencrypted."
        ),
        "impact": (
            "Expected for ad-hoc, enterprise, simulator, or decrypted test IPAs; App Store "
            "distributions apply FairPlay encryption automatically."
        ),
        "remediation": "For App Store release verification, confirm Apple FairPlay wraps the distributed binary.",
        "verify": "Inspect otool -l LC_ENCRYPTION_INFO_64 cryptid value.",
    },
    "IOS-MACHO-ENCRYPTED": {
        "title": "Mach-O binary carries FairPlay encryption (cryptid!=0)",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "",
        "description": (
            "LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64 sets cryptid != 0, indicating Apple "
            "FairPlay encrypted Mach-O code pages."
        ),
        "impact": (
            "Encrypted Mach-O text/code sections hinder deep static disassembly until "
            "decrypted from an authorised device."
        ),
        "remediation": "Pair encrypted IPA checks with authorised decrypted binary or dynamic runtime analysis.",
        "verify": "Inspect LC_ENCRYPTION_INFO_64 cryptid field.",
    },
    "IOS-MACHO-BANNED-STRING-IMPORT": {
        "title": "Mach-O binary imports unsafe C string function",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-120",
        "description": "Mach-O symbol table references unbounded C string APIs (strcpy/strcat/sprintf/gets).",
        "impact": "Unbounded copies can trigger stack or heap buffer overflows.",
        "remediation": "Replace with bounded Safe C functions (strlcpy, snprintf) or Swift/Foundation APIs.",
        "verify": "Audit cross-references to the imported symbols with rizin/Ghidra.",
    },
    "IOS-MACHO-COMMAND-EXEC-IMPORT": {
        "title": "Mach-O binary imports shell/command execution symbol",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-78",
        "description": "Mach-O symbol table references system() or popen().",
        "impact": "Improperly sanitised arguments passed to shell APIs enable command injection.",
        "remediation": "Avoid shell invocation in iOS app binaries.",
        "verify": "Inspect call sites referencing _system or _popen.",
    },
    "IOS-MACHO-WEAK-CRYPTO-IMPORT": {
        "title": "Mach-O binary imports legacy CommonCrypto hash (MD5/SHA1)",
        "severity": "medium",
        "masvs": "MASVS-CRYPTO-2",
        "cwe": "CWE-327",
        "description": "Mach-O symbol table imports _CC_MD5 or _CC_SHA1.",
        "impact": "MD5 and SHA-1 are collision-weak when used for security integrity or signing.",
        "remediation": "Migrate security-sensitive hashing to CryptoKit SHA256/SHA512 or CC_SHA256.",
        "verify": "Review callers of _CC_MD5/_CC_SHA1 to confirm security usage is replaced.",
    },
    "IOS-MACHO-DYNAMIC-LOADER-IMPORT": {
        "title": "Mach-O binary imports dynamic code loader (_dlopen/_dlsym)",
        "severity": "low",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-426",
        "description": "Mach-O symbol table imports dynamic loader APIs (_dlopen or _dlsym).",
        "impact": "Dynamic resolution of unvalidated paths can bypass static allowlists or load untrusted frameworks.",
        "remediation": "Restrict dlopen targets to signed system or bundled frameworks verified by full bundle path.",
        "verify": "Inspect call sites of _dlopen/_dlsym for path validation.",
    },
    # iOS Frida runtime rules
    "DYN-IOS-KEYCHAIN": {
        "title": "iOS Keychain API operation observed at runtime",
        "severity": "medium",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Runtime hook intercepted SecItemAdd/SecItemCopyMatching/SecItemUpdate, "
            "logging Keychain accessibility flags without reading secret bytes. "
            "Accessibility/ACL claims require a successful mutation (errSecSuccess): "
            "failed operations are recorded as attempts, and queries describe what "
            "was asked for rather than how an item is stored."
        ),
        "impact": (
            "Permissive accessibility attributes such as kSecAttrAccessibleAlways allow "
            "Keychain items to be read while the device is locked or included in backups."
        ),
        "remediation": (
            "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly or "
            "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly for sensitive tokens."
        ),
        "verify": "Inspect successful SecItemAdd/SecItemUpdate attributes during runtime login and token storage.",
    },
    "DYN-IOS-NET-CLEARTEXT": {
        "title": "iOS runtime cleartext HTTP request or WebView navigation",
        "severity": "high",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "Runtime hook observed an unencrypted http:// request submitted by the iOS "
            "app (resumed task, synchronous/asynchronous send, or completed exchange) or "
            "a cleartext WebView navigation. A merely constructed URL is reported as "
            "informational intent instead."
        ),
        "impact": "Cleartext HTTP traffic exposes data and tokens to passive interception.",
        "remediation": "Switch endpoints to HTTPS and remove ATS HTTP exceptions.",
        "verify": "Re-run dynamic iOS network monitoring and confirm HTTPS for every request.",
    },
    "DYN-IOS-NET-OBS": {
        "title": "iOS runtime network request observed",
        "severity": "info",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "",
        "description": (
            "Runtime NSURLSession/NSURLConnection/Network.framework request telemetry "
            "observed, tagged with its lifecycle phase: constructed (intent, not sent), "
            "attempt (task resumed or send started), or outcome (completion/error)."
        ),
        "impact": "Documents runtime endpoint inventory without flagging HTTPS as a defect.",
        "remediation": "No action if HTTPS endpoints are intentional.",
        "verify": "Review observed hosts for unexpected endpoints.",
    },
    "DYN-IOS-SSL-UNPIN": {
        "title": "iOS TLS validation bypassed by unpin mode",
        "severity": "high",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "",
        "description": "Frida --unpin hook bypassed SecTrustEvaluate / URLSession challenge checks.",
        "impact": "Records intentional instrumentation override so dynamic reports stay honest.",
        "remediation": "Re-run without --unpin for baseline certificate verification checks.",
        "verify": "Confirm SecTrustEvaluate enforces certificate chain and pin validation without --unpin.",
    },
    "DYN-IOS-SSL-OBS": {
        "title": "iOS TLS trust check observed at runtime",
        "severity": "info",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "",
        "description": "SecTrustEvaluate or URLSession challenge outcome recorded at runtime.",
        "impact": "Provides runtime evidence of TLS validation behaviour.",
        "remediation": "Ensure invalid certificates cause SecTrustEvaluate/challenges to fail.",
        "verify": "Test with an untrusted test CA while --unpin is disabled.",
    },
    "DYN-IOS-SSL-PINNING-ACTIVE": {
        "title": "iOS TLS server-trust challenge rejected by app at runtime",
        "severity": "info",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "",
        "description": (
            "A custom URLSession/NSURLConnection authentication-challenge handler cancelled "
            "or rejected a server-trust challenge at runtime. This is positive evidence of "
            "active certificate rejection in custom challenge handling (standard validation "
            "or pinning); it does not by itself prove a pinned certificate or that the "
            "presented chain was untrusted."
        ),
        "impact": "Positive runtime evidence that server-trust challenges are not silently accepted.",
        "remediation": "None required.",
        "verify": (
            "Pair with a controlled untrusted/pinned-certificate scenario to attribute the "
            "rejection to pinning rather than default validation."
        ),
    },
    "DYN-IOS-AUTH-BIOMETRIC": {
        "title": "iOS LocalAuthentication biometric prompt invoked",
        "severity": "medium",
        "masvs": "MASVS-AUTH-2",
        "cwe": "CWE-287",
        "description": (
            "LAContext.evaluatePolicy:localizedReason:reply: was invoked without Keychain "
            "AccessControl binding evidence. The invoked policy and the asynchronous reply "
            "outcome (success, failure, user/system cancel, passcode fallback) are modeled "
            "separately; an invocation alone never reports successful authentication."
        ),
        "impact": (
            "Boolean LAContext success callbacks without Secure Enclave/Keychain ACL checks "
            "can be bypassed on instrumented/jailbroken devices."
        ),
        "remediation": (
            "Guard sensitive keys with SecAccessControl (biometryCurrentSet) stored in the "
            "Keychain/Secure Enclave."
        ),
        "verify": "Verify biometric unlock fetches a Keychain item bound with SecAccessControl.",
    },
    "DYN-IOS-AUTH-BIOMETRIC-BOUND": {
        "title": "iOS Keychain biometric ACL configured",
        "severity": "info",
        "masvs": "MASVS-AUTH-2",
        "cwe": "",
        "description": "Keychain item observed with SecAccessControl biometric access flags.",
        "impact": "Positive control: authentication releases a Keychain-protected item.",
        "remediation": "None required.",
        "verify": "Confirm biometric policy cannot be bypassed with fallback passcode if unintended.",
    },
    "DYN-IOS-WEBVIEW": {
        "title": "iOS WebView navigation or script bridge observed at runtime",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "WKWebView/UIWebView request or WKUserContentController script handler observed. "
            "A non-allowlisted cleartext navigation additionally raises the direct "
            "DYN-IOS-NET-CLEARTEXT defect; loopback cleartext stays an observation."
        ),
        "impact": "Untrusted origins or deprecated UIWebView surfaces increase script injection risk.",
        "remediation": "Retire UIWebView, enforce HTTPS origins, and validate WKScriptMessage origin/data.",
        "verify": "Inspect WKWebView navigation delegates and registered script handlers.",
    },
    "DYN-IOS-PRIV-CLIPBOARD": {
        "title": "iOS UIPasteboard read or write observed at runtime",
        "severity": "medium",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-200",
        "description": "UIPasteboard generalPasteboard accessed at runtime (length/flags logged only).",
        "impact": "System clipboard contents are readable across foreground apps and logged safely.",
        "remediation": "Avoid placing sensitive tokens on generalPasteboard or use local-only/expiring options.",
        "verify": "Check setItems:options: uses UIPasteboardOptionLocalOnly / expirationDate when needed.",
    },
    "DYN-IOS-LOG-SENSITIVE": {
        "title": "Potentially sensitive payload logged via NSLog",
        "severity": "medium",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-532",
        "description": "NSLog format/message matched a sensitive keyword pattern (secret value not logged).",
        "impact": "Sensitive values written via NSLog appear in unified iOS system logs.",
        "remediation": "Remove sensitive logs or replace NSLog with privacy-annotated os_log.",
        "verify": "Review device console output with Console.app for sensitive data.",
    },
    "DYN-IOS-SSL-TRUST-DISABLED": {
        "title": "iOS Network.framework TLS peer authentication disabled at runtime",
        "severity": "high",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "CWE-295",
        "description": (
            "sec_protocol_options_set_peer_authentication_required(false) disabled TLS "
            "peer certificate validation on a Network.framework connection."
        ),
        "impact": (
            "Any certificate, including attacker-controlled or self-signed certificates, "
            "is accepted without validation, enabling trivial MITM interception."
        ),
        "remediation": (
            "Remove sec_protocol_options_set_peer_authentication_required(false) and "
            "enforce standard trust evaluation or pinning in sec_protocol_options_set_verify_block."
        ),
        "verify": "Re-run dynamic analysis with an untrusted proxy certificate and verify connection failure.",
    },
    "DYN-IOS-SSL-WEAK-TLS": {
        "title": "iOS Network.framework configured with deprecated minimum TLS version",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "CWE-327",
        "description": (
            "sec_protocol_options_set_min_tls_protocol_version configured TLS 1.0, TLS 1.1, "
            "or SSLv3 at runtime."
        ),
        "impact": (
            "Permitting deprecated TLS protocol versions exposes sessions to protocol "
            "downgrade and legacy cipher attacks."
        ),
        "remediation": (
            "Set minimum TLS protocol version to tls_protocol_version_TLSv12 or "
            "tls_protocol_version_TLSv13."
        ),
        "verify": "Observe sec_protocol_options_set_min_tls_protocol_version calls at runtime.",
    },
    # Expanded iOS static plist, entitlement, privacy manifest, and Mach-O rules
    "IOS-PLIST-ATS-WEAK-TLS": {
        "title": "App Transport Security weakens TLS version or forward secrecy",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-326",
        "description": (
            "Info.plist NSAppTransportSecurity sets NSExceptionMinimumTLSVersion to TLSv1.0/TLSv1.1, "
            "disables NSExceptionRequiresForwardSecrecy, or permits NSAllowsArbitraryLoadsForMedia."
        ),
        "impact": (
            "Weakened ATS TLS constraints allow downgrade to deprecated TLS versions or "
            "non-forward-secret cipher suites."
        ),
        "remediation": (
            "Require TLSv1.2+ with forward secrecy across all NSExceptionDomains and "
            "remove NSAllowsArbitraryLoadsForMedia."
        ),
        "verify": "Inspect NSAppTransportSecurity in Info.plist and test with nscurl --ats-diagnostics.",
    },
    "IOS-PLIST-DOCUMENT-TYPES": {
        "title": "Document types / external file handlers declared in Info.plist",
        "severity": "low",
        "masvs": "MASVS-PLATFORM-1",
        "cwe": "CWE-20",
        "description": (
            "Info.plist registers CFBundleDocumentTypes or UTExportedTypeDeclarations allowing "
            "external apps or Files/DocumentPicker flows to pass files into the application."
        ),
        "impact": (
            "Malformed or untrusted external documents opened via application:openURL: or "
            "UIDocumentPickerViewController can trigger parser bugs or path traversal."
        ),
        "remediation": (
            "Validate file types, enforce strict file size bounds, and sanitize filenames "
            "when importing external security-scoped URLs."
        ),
        "verify": "Review CFBundleDocumentTypes handlers and security-scoped URL handling code.",
    },
    "IOS-PLIST-BACKGROUND-SNAPSHOT": {
        "title": "iOS background UI snapshotting not disabled in Info.plist",
        "severity": "low",
        "masvs": "MASVS-PLATFORM-3",
        "cwe": "CWE-200",
        "description": (
            "Info.plist does not set UIApplicationExitsOnSuspend=true; iOS captures a visual "
            "snapshot of the active screen when backgrounded unless hidden programmatically."
        ),
        "impact": (
            "Sensitive balances, PII, or credentials displayed on screen may persist in "
            "Library/Caches/Snapshots/ if not obscured during applicationWillResignActive:."
        ),
        "remediation": (
            "Obscure sensitive UI windows/views in applicationWillResignActive: or "
            "sceneWillResignActive: and restore them in applicationDidBecomeActive:."
        ),
        "verify": "Background the app from a sensitive screen and inspect the app switcher and snapshot cache.",
    },
    "IOS-PLIST-APP-EXTENSION": {
        "title": "Embedded iOS app extension (.appex) surface declared",
        "severity": "info",
        "masvs": "MASVS-PLATFORM-1",
        "cwe": "",
        "description": (
            "The IPA embeds one or more PlugIns/*.appex app extensions declaring an "
            "NSExtensionPointIdentifier (e.g. Keyboard, FileProvider, Share, Widget, Intents)."
        ),
        "impact": (
            "Each extension runs with its own Info.plist, entitlements, and IPC surface and "
            "may access shared App Groups or Keychain items."
        ),
        "remediation": (
            "Audit each .appex Info.plist and entitlements to enforce least privilege across "
            "shared containers and ATS policies."
        ),
        "verify": "Inspect PlugIns/*.appex/Info.plist and extension entitlements.",
    },
    "IOS-PLIST-KEYBOARD-OPEN-ACCESS": {
        "title": "Custom keyboard extension requests full Open Access",
        "severity": "high",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-200",
        "description": (
            "A PlugIns/*.appex custom keyboard extension (com.apple.keyboard-service) sets "
            "NSExtensionAttributes.RequestsOpenAccess=true."
        ),
        "impact": (
            "RequestsOpenAccess grants the keyboard extension network access, shared container "
            "access, and third-party API capability alongside full keystroke input."
        ),
        "remediation": (
            "Set RequestsOpenAccess to false unless network features are strictly required, "
            "and never transmit or persist sensitive typed input."
        ),
        "verify": "Check NSExtensionAttributes.RequestsOpenAccess in PlugIns/*.appex/Info.plist.",
    },
    "IOS-PLIST-PRIVACY-PERMISSIONS": {
        "title": "Sensitive device privacy usage descriptions declared in Info.plist",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-250",
        "description": (
            "Info.plist declares NS*UsageDescription keys authorizing access to sensitive "
            "hardware/user data (location, contacts, camera, tracking, local network)."
        ),
        "impact": (
            "Always-on location, tracking (ATT), or broad contact/photo permissions increase "
            "privacy exposure if collected beyond core product needs."
        ),
        "remediation": (
            "Request the least-privileged usage scope (WhenInUse instead of Always) and "
            "remove unused NS*UsageDescription entries."
        ),
        "verify": "Audit Info.plist NS*UsageDescription entries against documented features.",
    },
    "IOS-PRIVACY-MANIFEST-TRACKING": {
        "title": "PrivacyInfo.xcprivacy declares tracking or linked data collection",
        "severity": "low",
        "masvs": "MASVS-PRIVACY-3",
        "cwe": "CWE-359",
        "description": (
            "PrivacyInfo.xcprivacy declares NSPrivacyTracking=true, tracking domains in "
            "NSPrivacyTrackingDomains, or NSPrivacyCollectedDataTypes marked as tracking/linked."
        ),
        "impact": (
            "Cross-app tracking or cleartext tracking domains expand user profiling exposure "
            "and require App Tracking Transparency (ATT) consent."
        ),
        "remediation": (
            "Minimize linked/tracking data collection, enforce HTTPS on all tracking domains, "
            "and gate tracking on ATTrackingManager authorization."
        ),
        "verify": "Inspect PrivacyInfo.xcprivacy NSPrivacyTracking and NSPrivacyTrackingDomains entries.",
    },
    "IOS-PRIVACY-MANIFEST-API": {
        "title": "PrivacyInfo.xcprivacy Required Reasons API declaration",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-200",
        "description": (
            "PrivacyInfo.xcprivacy declares NSPrivacyAccessedAPITypes (Required Reasons APIs "
            "such as UserDefaults, FileTimestamp, ActiveKeyboards, SystemBootTime, or DiskSpace)."
        ),
        "impact": (
            "Required Reasons APIs can be abused for cross-app fingerprinting if declared "
            "without valid Apple-approved reason codes."
        ),
        "remediation": (
            "Ensure every NSPrivacyAccessedAPITypes entry carries accurate, minimal "
            "NSPrivacyAccessedAPITypeReasons matching actual code usage."
        ),
        "verify": "Review PrivacyInfo.xcprivacy NSPrivacyAccessedAPITypes and reason codes.",
    },
    "IOS-PRIVACY-MANIFEST-MISSING": {
        "title": "Main app bundle omits PrivacyInfo.xcprivacy manifest",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-3",
        "cwe": "",
        "description": (
            "No PrivacyInfo.xcprivacy file was found at the root of the main .app bundle."
        ),
        "impact": (
            "Apps and embedded third-party SDKs using Required Reasons APIs or tracking require "
            "a valid PrivacyInfo.xcprivacy declaration for App Store compliance and transparency."
        ),
        "remediation": "Add a PrivacyInfo.xcprivacy manifest documenting collected data and Required Reasons APIs.",
        "verify": "Verify PrivacyInfo.xcprivacy is bundled inside Payload/<App>.app/.",
    },
    "IOS-XPLAT-CAPACITOR-PLUGINS": {
        "title": "Capacitor/Cordova native JS bridge plugins bundled in IPA",
        "severity": "info",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "",
        "description": (
            "Capacitor or Cordova native plugins were identified via capacitor.config.json "
            "packageClassList/plugins, embedded Capacitor*.framework bundles, or cordova_plugins.js."
        ),
        "impact": (
            "Each native plugin exposes privileged iOS functionality to the WebView JS context; "
            "untrusted origin loads can reach exposed native bridge methods."
        ),
        "remediation": (
            "Audit every bundled Capacitor/Cordova plugin and restrict WebView navigation "
            "to trusted first-party origins."
        ),
        "verify": "Review capacitor.config.json packageClassList/plugins and embedded plugin frameworks.",
    },
    "IOS-ENT-APP-GROUPS": {
        "title": "App Groups shared container entitlement declared",
        "severity": "info",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Entitlements declare com.apple.security.application-groups allowing shared file "
            "and NSUserDefaults storage across the main app and its extensions/companion apps."
        ),
        "impact": (
            "Secrets written unencrypted into App Group containers or shared UserDefaults "
            "(initWithSuiteName:) are readable by every member app/extension in the group."
        ),
        "remediation": (
            "Store sensitive credentials in the Keychain rather than shared App Group plists "
            "and restrict group IDs to explicitly trusted companion targets."
        ),
        "verify": "Audit com.apple.security.application-groups usage across app and extension binaries.",
    },
    "IOS-ENT-ICLOUD": {
        "title": "iCloud container / key-value storage entitlement declared",
        "severity": "low",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-312",
        "description": (
            "Entitlements declare iCloud services, CloudKit containers, or NSUbiquitousKeyValueStore "
            "identifiers."
        ),
        "impact": (
            "Data placed in iCloud containers or ubiquitous key-value stores syncs off-device "
            "to Apple cloud storage and other user devices."
        ),
        "remediation": (
            "Keep sensitive credentials/tokens excluded from iCloud sync and use local-only "
            "Keychain accessibility classes (ThisDeviceOnly)."
        ),
        "verify": "Inspect code writing to NSUbiquitousKeyValueStore or CloudKit containers.",
    },
    "IOS-ENT-DEV-APS": {
        "title": "Development push notification entitlement (aps-environment=development)",
        "severity": "low",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "CWE-489",
        "description": (
            "Provisioning or code-signature entitlements configure aps-environment=development."
        ),
        "impact": (
            "Indicates a non-production/development signing profile rather than an App Store "
            "or production distribution build."
        ),
        "remediation": "Re-sign release distributions with production provisioning profiles (aps-environment=production).",
        "verify": "Verify aps-environment entitlement is production in release builds.",
    },
    "IOS-ENT-PRIVILEGED-SANDBOX": {
        "title": "Privileged sandbox or code-signing bypass entitlement present",
        "severity": "high",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "CWE-250",
        "description": (
            "Entitlements enable sandbox weakening or dynamic unsigned code/library execution "
            "(e.g. no-sandbox, task_for_pid-allow, disable-library-validation, allow-dyld-environment-variables)."
        ),
        "impact": (
            "Weakened sandbox or library-validation entitlements permit dylib injection, "
            "unsigned JIT/code execution, or elevated process inspection."
        ),
        "remediation": "Remove privileged debug/sandbox-bypass entitlements from production binaries.",
        "verify": "Inspect codesign entitlements and provisioning profiles for disallowed keys.",
    },
    "IOS-ENT-PROFILE-MISMATCH": {
        "title": "Code-signature entitlements diverge from provisioning profile",
        "severity": "medium",
        "masvs": "MASVS-RESILIENCE-1",
        "cwe": "CWE-347",
        "description": (
            "Entitlements embedded in the Mach-O LC_CODE_SIGNATURE blob differ from the "
            "Entitlements granted by embedded.mobileprovision: a key exists in one source "
            "only, or a shared key carries a different value."
        ),
        "impact": (
            "A binary re-signed outside its provisioning profile may exercise capabilities the "
            "profile never granted (or have lost granted ones); entitlement gating can no longer "
            "be trusted from either source alone."
        ),
        "remediation": (
            "Rebuild and re-sign the app so code-signature entitlements match the provisioning "
            "profile exactly, and ship profiles generated for the final signing identity."
        ),
        "verify": (
            "Compare codesign -d --entitlements :- output with the embedded.mobileprovision "
            "Entitlements dictionary for every bundled binary."
        ),
    },
    "IOS-MACHO-CLEARTEXT": {
        "title": "Cleartext HTTP/WS endpoint in Mach-O __cstring literals",
        "severity": "medium",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": (
            "Mach-O __TEXT,__cstring (or extracted binary string literals) contains a non-loopback "
            "cleartext http:// or ws:// URL."
        ),
        "impact": "Cleartext endpoints risk passive eavesdropping and active MITM tampering.",
        "remediation": "Migrate cleartext endpoints to HTTPS/WSS and enforce ATS.",
        "verify": "Inspect the referenced URL call sites in the Mach-O binary and monitor runtime network calls.",
    },
    "IOS-MACHO-SECRET": {
        "title": "Credential or secret-shaped literal in Mach-O strings",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "cwe": "CWE-798",
        "description": (
            "Mach-O __TEXT,__cstring strings matched a known credential token pattern or "
            "high-entropy secret assignment (value redacted)."
        ),
        "impact": "Secrets embedded in Mach-O binaries are trivially extracted with strings/otool.",
        "remediation": (
            "Remove embedded credentials from the binary, rotate exposed keys, and issue "
            "short-lived tokens server-side."
        ),
        "verify": "Re-scan the rebuilt Mach-O binary to confirm the credential literal is removed.",
    },
    "IOS-MACHO-SQL-INJECTION": {
        "title": "Unparameterized SQL format string in Mach-O literals",
        "severity": "medium",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-89",
        "description": (
            "Mach-O __TEXT,__cstring contains SQL statements paired with printf/ObjC format "
            "specifiers (%@, %s, %d) rather than bound '?' parameters."
        ),
        "impact": (
            "Interpolating untrusted input into SQLite queries enables local SQL injection "
            "and database tampering."
        ),
        "remediation": "Use sqlite3_prepare_v2 with sqlite3_bind_* parameter placeholders ('?').",
        "verify": "Inspect SQLite query construction sites and confirm bound parameter APIs are used.",
    },
    "IOS-MACHO-CRYPTO-ECB": {
        "title": "ECB cipher mode indicator in Mach-O strings or symbols",
        "severity": "high",
        "masvs": "MASVS-CRYPTO-1",
        "cwe": "CWE-327",
        "description": (
            "Mach-O binary references kCCOptionECBMode or ECB cipher transformations "
            "(AES/ECB, DES/ECB) in strings or symbols."
        ),
        "impact": "ECB mode leaks plaintext block patterns and is insecure for structured data.",
        "remediation": "Use CryptoKit AES.GCM / ChaChaPoly or CommonCrypto CBC/CTR with HMAC and fresh IVs.",
        "verify": "Audit CCCrypt/CCCryptorCreate call sites for kCCOptionECBMode.",
    },
    "IOS-MACHO-CRYPTO-CCRYPT": {
        "title": "CommonCrypto symmetric cipher API (CCCrypt) imported",
        "severity": "info",
        "masvs": "MASVS-CRYPTO-1",
        "cwe": "",
        "description": (
            "Mach-O imports CommonCrypto functions (_CCCrypt / _CCCryptorCreate / "
            "_CCCryptorCreateWithMode)."
        ),
        "impact": (
            "Low-level CommonCrypto calls require careful verification of algorithm (AES vs DES/RC4), "
            "mode (avoiding kCCOptionECBMode), and random IV generation."
        ),
        "remediation": "Prefer Apple CryptoKit authenticated ciphers (AES.GCM, ChaChaPoly) where supported.",
        "verify": "Review CCCrypt call sites to confirm AES-256 with random IVs and authenticated encryption.",
    },
    "IOS-MACHO-UIWEBVIEW": {
        "title": "Deprecated UIWebView referenced in Mach-O metadata or symbols",
        "severity": "medium",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "description": (
            "Mach-O symbol table or Objective-C metadata references the deprecated UIWebView class."
        ),
        "impact": (
            "UIWebView lacks WKWebView out-of-process isolation, content security controls, "
            "and modern JavaScript bridge protections."
        ),
        "remediation": "Migrate all UIWebView instances (including embedded SDKs) to WKWebView.",
        "verify": "Verify UIWebView is absent from Mach-O symbols and __objc_classname metadata.",
    },
    "IOS-MACHO-ALLOW-ANY-HTTPS": {
        "title": "Deprecated NSURLRequest allowsAnyHTTPSCertificate selector in Mach-O",
        "severity": "high",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "CWE-295",
        "description": (
            "Mach-O Objective-C metadata references allowsAnyHTTPSCertificateForHost: or "
            "setAllowsAnyHTTPSCertificate:forHost:."
        ),
        "impact": "Disables TLS certificate validation globally or per host, enabling silent MITM.",
        "remediation": "Remove all private allowsAnyHTTPSCertificate selectors and enforce strict TLS trust.",
        "verify": "Inspect Objective-C selectors and test with an untrusted proxy certificate.",
    },
    "IOS-MACHO-TLS-VALIDATION": {
        "title": "Custom TLS trust / URLSession challenge handling in Mach-O",
        "severity": "info",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "",
        "description": (
            "Mach-O imports SecTrust* APIs or implements NSURLSession authentication challenge "
            "selectors (URLSession:didReceiveChallenge:completionHandler:)."
        ),
        "impact": (
            "Custom trust handlers can either enforce certificate pinning or inadvertently accept "
            "untrusted certificates if SecTrustEvaluate errors are ignored."
        ),
        "remediation": "Verify trust handlers reject invalid chains and pair static review with dynamic TLS tests.",
        "verify": "Run dynamic analysis with an untrusted test CA and confirm requests fail closed.",
    },
    "IOS-MACHO-PASTEBOARD": {
        "title": "UIPasteboard clipboard access in Mach-O metadata",
        "severity": "low",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "CWE-200",
        "description": (
            "Mach-O references UIPasteboard / generalPasteboard selectors in Objective-C metadata or symbols."
        ),
        "impact": (
            "Data written to generalPasteboard without local-only/expiration options is readable "
            "by other apps and Universal Clipboard."
        ),
        "remediation": "Avoid placing sensitive tokens on generalPasteboard or use setItems:options: with localOnly and expirationDate.",
        "verify": "Review UIPasteboard callers statically and monitor runtime pasteboard hooks.",
    },
    "IOS-MACHO-NSUSERDEFAULTS": {
        "title": "NSUserDefaults storage API referenced in Mach-O metadata",
        "severity": "info",
        "masvs": "MASVS-STORAGE-1",
        "cwe": "CWE-922",
        "description": (
            "Mach-O references NSUserDefaults (standardUserDefaults / initWithSuiteName:) in "
            "Objective-C metadata or symbols."
        ),
        "impact": (
            "NSUserDefaults stores values in an unencrypted plist file and is unsuitable for "
            "credentials, session tokens, or PII."
        ),
        "remediation": "Store sensitive secrets in the iOS Keychain instead of NSUserDefaults.",
        "verify": "Inspect app Library/Preferences/*.plist after authentication to confirm no secrets are stored.",
    },
    "IOS-MACHO-DOCUMENT-PICKER": {
        "title": "UIDocumentPickerViewController file import surface in Mach-O",
        "severity": "info",
        "masvs": "MASVS-PLATFORM-1",
        "cwe": "CWE-20",
        "description": (
            "Mach-O references UIDocumentPickerViewController or documentPicker:didPickDocumentsAtURLs: "
            "selectors."
        ),
        "impact": "Imported user documents from external providers must be sanitized before parsing or copying.",
        "remediation": "Validate file extensions, MIME/UTI types, and canonical destination paths on import.",
        "verify": "Review documentPicker delegate callbacks for path-traversal and size bounds checks.",
    },
    "IOS-MACHO-CUSTOM-KEYBOARD": {
        "title": "Custom keyboard / extension point policy API referenced in Mach-O",
        "severity": "info",
        "masvs": "MASVS-PRIVACY-1",
        "cwe": "",
        "description": (
            "Mach-O references UIInputViewController or application:shouldAllowExtensionPointIdentifier: "
            "in Objective-C metadata."
        ),
        "impact": (
            "Custom keyboards handle user keystrokes, while apps handling sensitive credentials should "
            "consider restricting third-party keyboard extensions on sensitive screens."
        ),
        "remediation": "Disallow third-party keyboard extensions on sensitive auth screens and avoid logging keystrokes.",
        "verify": "Test sensitive input fields with third-party keyboards and review shouldAllowExtensionPointIdentifier:.",
    },
    "IOS-MACHO-ANTIDEBUG": {
        "title": "Anti-debugging APIs or indicators referenced in Mach-O",
        "severity": "info",
        "masvs": "MASVS-RESILIENCE-4",
        "cwe": "",
        "description": (
            "Mach-O imports _ptrace / _sysctl / _sysctlbyname / _task_get_exception_ports or "
            "references PT_DENY_ATTACH / P_TRACED / KERN_PROC anti-debug symbols."
        ),
        "impact": (
            "Indicates presence of runtime debugger detection (PT_DENY_ATTACH or sysctl P_TRACED) "
            "or system inspection; verify whether sysctl is used for P_TRACED checks."
        ),
        "remediation": "Ensure anti-debug checks are paired with server-side controls and do not rely solely on client checks.",
        "verify": "Inspect _ptrace/_sysctl cross-references or verify debugger detection behavior dynamically.",
    },
}
