"""iOS static & dynamic rule catalogue aligned with OWASP MASVS v2."""
from __future__ import annotations

IOS_POSITIVE_IDS: frozenset[str] = frozenset({
    "IOS-MACHO-ENCRYPTED",
    "DYN-IOS-AUTH-BIOMETRIC-BOUND",
    "DYN-IOS-SSL-PINNING-ACTIVE",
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
            "logging Keychain accessibility flags without reading secret bytes."
        ),
        "impact": (
            "Permissive accessibility attributes such as kSecAttrAccessibleAlways allow "
            "Keychain items to be read while the device is locked or included in backups."
        ),
        "remediation": (
            "Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly or "
            "kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly for sensitive tokens."
        ),
        "verify": "Inspect SecItemAdd query attributes during runtime login and token storage.",
    },
    "DYN-IOS-NET-CLEARTEXT": {
        "title": "iOS runtime cleartext HTTP request via NSURLSession/NSURLConnection",
        "severity": "high",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "CWE-319",
        "description": "Runtime hook observed an unencrypted http:// request submitted by the iOS app.",
        "impact": "Cleartext HTTP traffic exposes data and tokens to passive interception.",
        "remediation": "Switch endpoints to HTTPS and remove ATS HTTP exceptions.",
        "verify": "Re-run dynamic iOS network monitoring and confirm HTTPS for every request.",
    },
    "DYN-IOS-NET-OBS": {
        "title": "iOS runtime network request observed",
        "severity": "info",
        "masvs": "MASVS-NETWORK-1",
        "cwe": "",
        "description": "Runtime NSURLSession/NSURLConnection request telemetry observed.",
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
        "title": "iOS TLS certificate challenge or pinning enforced",
        "severity": "info",
        "masvs": "MASVS-NETWORK-2",
        "cwe": "",
        "description": "URLSession/SecTrust challenge rejected untrusted certificates at runtime.",
        "impact": "Positive runtime evidence of active TLS validation.",
        "remediation": "None required.",
        "verify": "Confirm untrusted certificates continue to fail validation.",
    },
    "DYN-IOS-AUTH-BIOMETRIC": {
        "title": "iOS LocalAuthentication biometric prompt invoked",
        "severity": "medium",
        "masvs": "MASVS-AUTH-2",
        "cwe": "CWE-287",
        "description": (
            "LAContext.evaluatePolicy:localizedReason:reply: was invoked without Keychain "
            "AccessControl binding evidence."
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
        "description": "WKWebView/UIWebView request or WKUserContentController script handler observed.",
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
}
