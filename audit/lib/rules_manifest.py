"""Manifest / configuration detection rules (MASVS aligned).

Each rule is a small dataclass consumed by static.py.  Rules read values that
have already been extracted from AndroidManifest.xml and resource XML files, so
this module stays pure and unit-testable.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

MASVS = {
    "debug": "MASVS-RESILIENCE-1",
    "backup": "MASVS-STORAGE-1",
    "cleartext": "MASVS-NETWORK-1",
    "exported": "MASVS-PLATFORM-2",
    "deeplink": "MASVS-PLATFORM-3",
    "customperm": "MASVS-PLATFORM-1",
    "uriperm": "MASVS-PLATFORM-1",
    "webview": "MASVS-PLATFORM-2",
    "crypto": "MASVS-CRYPTO-1",
    "secret": "MASVS-STORAGE-2",
    "logs": "MASVS-PRIVACY-1",
    "sdk": "MASVS-CODE-1",
    "ssl": "MASVS-NETWORK-2",
    "ipc": "MASVS-PLATFORM-1",
}


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    masvs: str
    cwe: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    verify: str = ""
    evidence_template: str = "{evidence}"


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: str
    masvs: str
    confidence: str
    evidence: str
    location: str = ""
    snippet: str = ""
    cwe: str = ""
    description: str = ""
    impact: str = ""
    remediation: str = ""
    verify: str = ""
    source: str = "static"
    reachability: str = ""
    reachability_annotation: str = ""
    origin: str = "app"
    sdk_package: str = ""
    locations_truncated: bool = False
    positive: bool = False
    extra: dict = field(default_factory=dict)

    def as_dict(self):
        d = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "masvs": self.masvs,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "location": self.location,
            "snippet": self.snippet,
            "cwe": self.cwe,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "verify": self.verify,
            "source": self.source,
            "origin": self.origin,
            "extra": self.extra,
        }
        if self.positive or self.extra.get("positive"):
            d["positive"] = True
        d["locations_truncated"] = bool(self.locations_truncated or self.extra.get("locations_truncated"))
        if self.reachability:
            d["reachability"] = self.reachability
        if self.reachability_annotation:
            d["reachability_annotation"] = self.reachability_annotation
        if self.sdk_package:
            d["sdk_package"] = self.sdk_package
        return d


# --------------------------------------------------------------------------
# Manifest checks.  Each entry:
#   id, title, severity, masvs, cwe, description, impact, remediation, verify
# and a `matches(predicate_payload) -> list[Finding]` style decision is taken
# by static.py, which extracts the payload from the manifest.
# --------------------------------------------------------------------------

# The explicit annotation pins the value shape: entries mix string and tuple
# values (e.g. ``slots``), and without it the mapping's inferred value type
# would collapse for type checkers consuming this table.
MANIFEST_RULES: dict[str, dict[str, Any]] = {
    "MANIFEST-DEBUGGABLE": dict(
        id="MANIFEST-DEBUGGABLE",
        title="Application declares android:debuggable=true",
        severity="high",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-489",
        description="A debuggable APK can be attached to by any app holding DEBUG_APPLICATION and exposes run-as, JDWP and relaxed hardening.",
        impact="Trivial instrumentation with debuggers/Frida, relaxed self-integrity, and easier tampering.",
        remediation="Ensure release builds set android:debuggable=false (default) and ship minified/obfuscated release variants.",
        verify="`apktool d` decoded AndroidManifest.xml -> android:debuggable=\"true\".",
        slots=("debuggable",),
    ),
    "MANIFEST-ALLOWBACKUP": dict(
        id="MANIFEST-ALLOWBACKUP",
        title="android:allowBackup=true (data extractable via backup transport)",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-530",
        description="Backup-enabled apps can have their private data exported by a malicious backup transport on the device.",
        impact="Extraction of tokens/sessions from app storage without root.",
        remediation="Set android:allowBackup=false, or restrict it with androidx.androidx backup rules; exclude sensitive files explicitly.",
        verify="Decoded AndroidManifest.xml carries android:allowBackup=\"true\".",
        slots=("allowBackup",),
    ),
    "MANIFEST-CLEARTEXT": dict(
        id="MANIFEST-CLEARTEXT",
        title="android:usesCleartextTraffic=true",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        description="The app accepts plaintext HTTP for all destinations, exposing traffic to on-path interception.",
        impact="Session cookies, tokens and PII readable on hostile networks; credential capture.",
        remediation="Set usesCleartextTraffic=false and use a network_security_config with per-domain exceptions.",
        verify="Decoded AndroidManifest.xml carries android:usesCleartextTraffic=\"true\".",
        slots=("usesCleartext",),
    ),
    "MANIFEST-EXPORTED-NO-PERM": dict(
        id="MANIFEST-EXPORTED-NO-PERM",
        title="Exported component without permission guard",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        description="Activities, services, receivers or providers marked exported are reachable by any third-party app (standard launcher activities declaring MAIN and LAUNCHER are exempt).",
        impact="Unauthorized component launch, intent spoofing, data leakage or privilege escalation on-device.",
        remediation="Set android:exported=false where possible; otherwise guard with android:permission and validate all inputs.",
        verify="Decoded AndroidManifest.xml: exported=\"true\" and no android:permission on the component (excluding launcher activities declaring MAIN and LAUNCHER).",
        slots=("unguarded_exported",),
    ),
    "MANIFEST-WEAK-PERM-GUARD": dict(
        id="MANIFEST-WEAK-PERM-GUARD",
        title="Exported component guarded only by a normal protectionLevel platform permission",
        severity="medium",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        description="An exported component sets android:permission to a platform permission whose protectionLevel is normal (for example android.permission.INTERNET). Normal permissions are granted automatically at install time, so the guard does not restrict which apps can bind, start, or send intents to the component.",
        impact="The permission guard looks like access control but grants every requesting app passage, leaving the component effectively reachable by any third-party app.",
        remediation="Guard the component with a protectionLevel=\"signature\" custom permission (or drop the guard and set android:exported=\"false\"), and validate all callers.",
        verify="Decoded AndroidManifest.xml: exported=\"true\" with android:permission naming a platform normal permission (guard is not signer-equivalent).",
        slots=("weak_perm_guard",),
    ),
    "MANIFEST-EXPORTED-COMPONENTS": dict(
        id="MANIFEST-EXPORTED-COMPONENTS",
        title="Exported component inventory",
        severity="info",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        description="Full inventory of exported components and whether they are permission-guarded or launcher-exempt.",
        impact="Inventory finding for triage of the dynamic component-probing stage.",
        remediation="Review each entry and confirm it is intentional.",
        verify="Decoded AndroidManifest.xml export analysis.",
        slots=("exported_list",),
    ),
    "MANIFEST-DEEPLINK": dict(
        id="MANIFEST-DEEPLINK",
        title="Deep link / App Link handler on exported component",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-939",
        description="URL schemes handled by exported components are attacker-reachable from a browser or another app.",
        impact="Parameter tampering, open redirect, forced WebView loads, prompt-injection into loaded content.",
        remediation="Validate origin of the caller (Android App Links with autoVerify), whitelist hosts and sanitize every parameter.",
        verify="Decoded AndroidManifest.xml <intent-filter> with <data android:scheme>.",
        slots=("deeplinks",),
    ),
    "MANIFEST-TASKAFFINITY": dict(
        id="MANIFEST-TASKAFFINITY",
        title="Task hijacking exposure (taskAffinity/launchMode/reparenting)",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1021",
        description="A custom taskAffinity combined with launchMode=singleTask/singleInstance or allowTaskReparenting lets a foreign task adopt the activity and overlay it (StrandHogg-style hijack); activities that merely inherit the package default affinity are not reported.",
        impact="Fake login overlays stealing credentials by hijacking the task stack.",
        remediation="Remove the custom taskAffinity (or set android:taskAffinity=\"\"), drop allowTaskReparenting and singleTask/singleInstance launch modes on sensitive activities, and set FLAG_SECURE on credential screens.",
        verify="Decoded AndroidManifest.xml: custom taskAffinity combined with reparenting or a single-task launch mode.",
        slots=("taskhijack",),
    ),
    "MANIFEST-CUSTOM-PERM": dict(
        id="MANIFEST-CUSTOM-PERM",
        title="Custom permission with weak protection level",
        severity="medium",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-732",
        description="A custom permission declared with normal protectionLevel (or below) is granted automatically to any requesting app.",
        impact="Signature- or app-private controls degrade into public controls.",
        remediation="Use protectionLevel=\"signature\" (or signatureOrSystem) for anything protecting sensitive components or data.",
        verify="Decoded AndroidManifest.xml <permission> declarations.",
        slots=("weak_perms",),
    ),
    "MANIFEST-NETSEC-CFG": dict(
        id="MANIFEST-NETSEC-CFG",
        title="network_security_config weaknesses",
        severity="medium",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-16",
        description="Cleartext domains, user-trust anchors, or missing certificate pinning in the app's network security config. Sections the platform honours only in debuggable builds (debug-overrides and the user trust anchors they add) are downgraded to info on release-signed builds, where they are inert.",
        impact="Some or all traffic remains interceptable despite a modern TLS configuration.",
        remediation="cleartextTrafficPermitted=false globally, pin-set for critical hosts, and no user-trust anchors.",
        verify="decoded res/xml/network_security_config*.xml",
        slots=("netcfg",),
    ),
    "MANIFEST-NO-PINNING": dict(
        id="MANIFEST-NO-PINNING",
        title="No certificate pinning declared",
        severity="info",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        description="No pin-set / CertificatePinner evidence found in config or code.",
        impact="TLS interception with any CA cert would succeed where the client trusts it.",
        remediation="Pin public keys for high-value hosts (with a backup pin) using the standard OkHttp CertificatePinner or network_security_config pin-set.",
        verify="Absence of pin-set in res/xml/*.xml and CertificatePinner in decompiled code.",
        slots=("no_pinning",),
    ),
    "MANIFEST-FLAG-SECURE": dict(
        id="MANIFEST-FLAG-SECURE",
        title="No FLAG_SECURE protection on activity",
        severity="info",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        description="No window FLAG_SECURE usage found in code.",
        impact="Screenshots and screen-recording of sensitive screens are possible.",
        remediation="Call getWindow().setFlags(FLAG_SECURE, FLAG_SECURE) on screens rendering credentials or financial data.",
        verify="Absence of FLAG_SECURE in decompiled sources.",
        slots=("no_flag_secure",),
    ),
    "MANIFEST-SDK": dict(
        id="MANIFEST-SDK",
        title="Weak SDK levels or missing latest-platform protections",
        severity="low",
        masvs="MASVS-CODE-1",
        cwe="CWE-1104",
        description="minSdk/targetSdk levels that leave the app on outdated platform hardening.",
        impact="Legacy permission model, cleartext defaults, and unpatched platform behaviors.",
        remediation="Raise targetSdk to a current level and retire support for legacy Android versions.",
        verify="Decoded AndroidManifest.xml uses-sdk.",
        slots=("sdk",),
    ),
    "MANIFEST-EXPORTED-PROVIDER-PATH": dict(
        id="MANIFEST-EXPORTED-PROVIDER-PATH",
        title="Exported ContentProvider allows unrestricted URI permission grants",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-732",
        description="An exported ContentProvider with android:grantUriPermissions=true and no permission guard permits arbitrary caller apps to request or access sensitive provider content.",
        impact="Arbitrary applications on the device can read or write database content exposed by this provider.",
        remediation="Set android:grantUriPermissions=false or guard the provider with a signature-level android:permission.",
        verify="Decoded AndroidManifest.xml: <provider> has exported=\"true\", grantUriPermissions=\"true\", and no android:permission.",
        slots=("provider_uriperm",),
    ),
    "MANIFEST-DANGEROUS-PERMS": dict(
        id="MANIFEST-DANGEROUS-PERMS",
        title="High-risk dangerous permission requested",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-250",
        description="App requests permissions with elevated privacy or security impact (SMS, Call Log, System Alert Window, or Package Install).",
        impact="Enables the app to perform invasive system actions such as intercepting SMS OTPs, displaying overlay windows, or sideloading arbitrary APKs.",
        remediation="Remove unnecessary dangerous permissions; adopt modern system pickers (e.g. Photo Picker, SMS Retriever API) and scoped storage.",
        verify="Decoded AndroidManifest.xml: inspect <uses-permission> entries.",
        slots=("dangerous_perms",),
    ),
    "MANIFEST-APP-VISIBILITY": dict(
        id="MANIFEST-APP-VISIBILITY",
        title="App requests visibility into all installed packages",
        severity="low",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-200",
        description="The app declares android.permission.QUERY_ALL_PACKAGES, granting it a list of every installed application on the device.",
        impact="Enumerating installed apps is a device fingerprinting primitive that also reveals other vendors' software; Play policy restricts the permission to narrow use cases.",
        remediation="Replace QUERY_ALL_PACKAGES with a scoped <queries> element naming the packages or intent filters the feature actually needs.",
        verify="Decoded AndroidManifest.xml: <uses-permission android:name=\"android.permission.QUERY_ALL_PACKAGES\">.",
        slots=("visibility_perms",),
    ),
    "MANIFEST-EXPLICIT-EXPORT": dict(
        id="MANIFEST-EXPLICIT-EXPORT",
        title="Component with intent-filter lacks explicit android:exported",
        severity="info",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        description="Components declaring <intent-filter> must explicitly declare android:exported on Android 12+ (API 31+); apps omitting it will fail installation or behave unexpectedly on modern devices.",
        impact="Informational finding: on Android 12+, components with intent filters must explicitly set android:exported.",
        remediation="Explicitly specify android:exported=\"true\" or android:exported=\"false\" on all components containing intent filters.",
        verify="Decoded AndroidManifest.xml: identify components with <intent-filter> lacking android:exported attribute.",
        slots=("implicit_exports",),
    ),
    "MANIFEST-LEGACY-STORAGE": dict(
        id="MANIFEST-LEGACY-STORAGE",
        title="android:requestLegacyExternalStorage=true (Scoped Storage opt-out)",
        severity="medium",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-530",
        description="The application declares android:requestLegacyExternalStorage=true. On targetSdk <= 29 this bypasses scoped storage; on targetSdk >= 30 this attribute is ignored by the OS.",
        impact="Allows broad read/write access to shared external storage on Android 10 devices, or serves as a dead legacy configuration on Android 11+.",
        remediation="Migrate to Scoped Storage and MediaStore / Storage Access Framework APIs; remove requestLegacyExternalStorage.",
        verify="Decoded AndroidManifest.xml: <application android:requestLegacyExternalStorage=\"true\">.",
        slots=("legacy_storage",),
    ),
    "MANIFEST-FRAMEWORK": dict(
        id="MANIFEST-FRAMEWORK",
        title="Cross-platform runtime framework detected",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-1107",
        description="The app's UI logic runs inside a cross-platform runtime (Flutter, React Native, Cordova/Ionic, Capacitor, Unity, Xamarin) whose bytecode is not Java.",
        impact="Informational coverage note: code-level rules scanned the Android platform layer only; the Dart/JS/C# application logic was not analysed.",
        remediation="No action - this is a coverage statement. Complement the assessment with a review of the framework's own source and its Dart/JS/C# dependencies.",
        verify="Decoded apktool tree contains the framework's markers (for example assets/flutter_assets, assets/index.android.bundle, lib/<abi>/libflutter.so).",
        slots=("framework",),
    ),
    "MANIFEST-FILEPROVIDER-PATHS": dict(
        id="MANIFEST-FILEPROVIDER-PATHS",
        title="FileProvider configuration grants broad filesystem or external-storage access",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-22",
        description="The FileProvider referenced from AndroidManifest.xml maps one or more broad storage subtrees in its res/xml/*.xml <paths> configuration (root-path, external-path, or a path that escapes its directory).",
        impact="Any app holding a granted URI permission, or a URI-injection bug, can reach files far outside the intended shareable directory.",
        remediation="Reduce the <paths> configuration to the narrowest <files-path>/<cache-path>/<external-path name=\"application specific\"> subtree actually shared; never use root-path and reject '..' or absolute paths.",
        verify="Decoded AndroidManifest.xml provider meta-data FILE_PROVIDER_PATHS -> @xml/<name>, then inspect the matching res/xml/<name>.xml for root-path/external-path/escaping path values.",
        slots=("fileprovider_paths",),
    ),
    "MANIFEST-ACCESSIBILITY-SERVICE": dict(
        id="MANIFEST-ACCESSIBILITY-SERVICE",
        title="App declares an AccessibilityService",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        description="A <service> bound with android.permission.BIND_ACCESSIBILITY_SERVICE can read and interact with the UI of every other app on the device.",
        impact="An accessibility service sees all screen content and accessibility events device-wide; a malicious or compromised build is a device-wide privacy breach and a prime malware pattern.",
        remediation="Do not ship an AccessibilityService unless the product genuinely requires it; if it does, keep the implementation minimal, document the justification, and inform the user prominently at enablement time.",
        verify="Decoded AndroidManifest.xml: <service android:permission=\"android.permission.BIND_ACCESSIBILITY_SERVICE\">.",
        slots=("accessibility",),
    ),
    "MANIFEST-PRIVILEGED-SERVICE": dict(
        id="MANIFEST-PRIVILEGED-SERVICE",
        title="App binds a highly privileged platform service",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-250",
        description="A <service> is bound with a system BIND_* permission that grants device-wide visibility or control: notification listener, input method, device administrator, VPN, autofill, or print service. These are legitimate system integrations, but they are also the standard privilege set of stalkerware and fraud tooling.",
        impact="Notification listeners read every notification, input methods see every keystroke, device administrators can enforce policies and wipe data, VPN services observe traffic, autofill services receive credentials, and print services receive documents.",
        remediation="Remove the service unless the product genuinely requires the platform integration, document the justification, and make the user-facing enablement explicit. Never combine several of these bindings in one build without a reviewed business need.",
        verify="Decoded AndroidManifest.xml: each <service android:permission=\"android.permission.BIND_...\"> declaration names one of the privileged bind permissions; confirm the feature is intentional and disclosed.",
        slots=("privileged_services",),
    ),
    "PLAT-MEDIA-PROJECTION": dict(
        id="PLAT-MEDIA-PROJECTION",
        title="App declares screen-capture capability (MediaProjection)",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-200",
        description="The manifest declares a media-projection foreground service or the FOREGROUND_SERVICE_MEDIA_PROJECTION permission, allowing the app to capture the device screen after user consent.",
        impact="Screen capture can record credentials, messages and financial data shown by other apps; combined with overlay or accessibility abuse it becomes a full remote-viewing capability.",
        remediation="Keep screen capture limited to an explicit user-initiated feature, show a persistent capture indicator, stop the projection when the feature ends, and never capture unrelated apps or sensitive screens.",
        verify="Decoded AndroidManifest.xml: <service android:foregroundServiceType=\"mediaProjection\"> or <uses-permission android:name=\"android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION\">.",
        slots=("media_projection",),
    ),
    "PRIV-USAGE-STATS": dict(
        id="PRIV-USAGE-STATS",
        title="App requests usage-access / running-task visibility",
        severity="medium",
        masvs="MASVS-PRIVACY-2",
        cwe="CWE-359",
        description="The app requests android.permission.PACKAGE_USAGE_STATS (a special-access permission granting app-usage history) or the deprecated GET_TASKS permission.",
        impact="Usage history reveals which apps the user opens, when, and for how long - a behavioural profile that is difficult for the user to revoke and rarely needed by ordinary apps.",
        remediation="Remove PACKAGE_USAGE_STATS/GET_TASKS unless a documented feature requires usage history; prefer scoped APIs (UsageEvents queries for the app's own package) and disclose the access.",
        verify="Decoded AndroidManifest.xml: <uses-permission android:name=\"android.permission.PACKAGE_USAGE_STATS\"> or android.permission.GET_TASKS.",
        slots=("usage_stats",),
    ),
    "MANIFEST-PINNING": dict(
        id="MANIFEST-PINNING",
        title="Certificate pinning configured in network_security_config",
        severity="info",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        description="At least one <domain-config> declares a <pin-set> with certificate pins, binding the app to specific CAs or keys.",
        impact="Positive control: pinning raises the bar for on-path interception on pinned hosts. Note pins carry an expiration date that must be maintained.",
        remediation="No action - this is a strength. Keep pin sets and their expiration dates maintained, and ship a backup pin.",
        verify="Decoded res/xml/network_security_config.xml contains a <pin-set> under the relevant <domain-config>.",
        slots=("pinning",),
    ),
    "MANIFEST-V1-ONLY-SIGNING": dict(
        id="MANIFEST-V1-ONLY-SIGNING",
        title="APK signed with legacy v1 JAR scheme only",
        severity="medium",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-345",
        description="The APK is signed only with the legacy v1 JAR signing scheme without APK Signature Scheme v2/v3 protection. v1 signatures do not protect ZIP metadata and are vulnerable to Janus (CVE-2017-13156) and APK tampering.",
        impact="An attacker can modify APK archive contents or exploit Janus vulnerability to execute code without invalidating the v1 signature on older platforms.",
        remediation="Sign release builds with apksigner using both v2 and v3 signing schemes (--v2-signing-enabled true --v3-signing-enabled true).",
        verify="Run `apksigner verify --verbose <apk>` and confirm 'Verified using v2 scheme: true' or 'v3 scheme: true'.",
        slots=("signing_scheme",),
    ),
    "MANIFEST-SIGNING-MODERN": dict(
        id="MANIFEST-SIGNING-MODERN",
        title="APK signed with modern signature schemes (v2/v3+)",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-345",
        positive=True,
        description="The APK is signed with modern APK Signature Scheme v2/v3, protecting both archive contents and ZIP metadata against modification.",
        impact="Positive control: APK is protected by full-archive cryptographic signing schemes against tampering and Janus attacks.",
        remediation="Maintain modern APK signature scheme v2 and v3/v4 signing in build and release pipelines.",
        verify="Run `apksigner verify --verbose <apk>` and confirm v2/v3/v4 schemes are verified.",
        slots=("signing_scheme",),
    ),
    "MANIFEST-AUTOVERIFY": dict(
        id="MANIFEST-AUTOVERIFY",
        title="App Link intent-filter without autoVerify",
        severity="info",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-939",
        description="An HTTP/HTTPS intent filter handles web URLs but does not declare android:autoVerify=\"true\". Without autoVerify, the system prompts the user with a disambiguation dialog rather than verifying the Digital Asset Links association, leaving the deep link vulnerable to interception by other apps. Remote verification is out of scope.",
        impact="Another app declaring the same web domain scheme can intercept sensitive links or deceive the user via intent disambiguation.",
        remediation="Add android:autoVerify=\"true\" to the <intent-filter> and publish a valid assetlinks.json file at https://<domain>/.well-known/assetlinks.json.",
        verify="Inspect decoded AndroidManifest.xml: confirm all http/https <intent-filter> elements carry android:autoVerify=\"true\".",
        slots=("autoverify",),
    ),
    "MANIFEST-APPLINK-MISMATCH": dict(
        id="MANIFEST-APPLINK-MISMATCH",
        title="App Link autoVerify configuration or assetlinks mismatch",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-939",
        description="An intent-filter declares android:autoVerify=\"true\" with a cleartext http:// scheme, missing or bare-wildcard domain host, non-web scheme, or mismatched bundled Digital Asset Links (assetlinks.json) statement, preventing reliable domain verification.",
        impact="Broken App Link verification lets malicious apps hijack HTTP/wildcard deep links or bypass intended domain trust guarantees.",
        remediation="Restrict autoVerify intent-filters to https:// with explicit verified domain hosts and ensure /.well-known/assetlinks.json matches the app package and handle_all_urls relation.",
        verify="Inspect <intent-filter android:autoVerify=\"true\"> data elements and any bundled assetlinks.json configuration.",
        slots=("applink_mismatch",),
    ),
    "MANIFEST-USER-CA-LEGACY-SDK": dict(
        id="MANIFEST-USER-CA-LEGACY-SDK",
        title="Legacy targetSdkVersion (< 24) trusts user-installed CAs by default",
        severity="medium",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-295",
        description="The application declares targetSdkVersion below 24 (Android 7.0) without restricting trust-anchors via network_security_config, causing Android to trust user-installed CA certificates by default.",
        impact="Any user-installed or attacker-installed CA certificate is trusted for TLS connections, easing traffic interception.",
        remediation="Raise targetSdkVersion to 24 or higher (recommended 34+) and configure network_security_config with system-only trust-anchors.",
        verify="Inspect <uses-sdk android:targetSdkVersion> in AndroidManifest.xml and trust-anchors in network_security_config.xml.",
        slots=("legacy_user_ca",),
    ),
    "MANIFEST-BACKUP-RULES": dict(
        id="MANIFEST-BACKUP-RULES",
        title="Backup / data extraction configuration rules",
        severity="info",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-530",
        description="The application defines custom backup inclusion and exclusion rules (fullBackupContent or dataExtractionRules) specifying which storage domains are backed up.",
        impact="Informational control finding: custom backup rules restrict or specify which private databases, files, and shared preferences can be extracted via backup or device transfer.",
        remediation="Ensure sensitive files, keystores, and database files are explicitly excluded under <exclude domain=\"...\" />.",
        verify="Inspect res/xml/ referenced by android:fullBackupContent or android:dataExtractionRules in AndroidManifest.xml.",
        slots=("backup_rules",),
    ),
    "MANIFEST-SHARED-USER-ID": dict(
        id="MANIFEST-SHARED-USER-ID",
        title="Application declares android:sharedUserId",
        severity="medium",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-732",
        description="Declaring android:sharedUserId allows the app to share its Linux UID with other applications signed by the same certificate, granting direct file-level access and bypassing process isolation. Deprecated since Android 10.",
        impact="Any other app with the same sharedUserId and signature runs with identical Linux UID permissions, eliminating OS sandbox isolation.",
        remediation="Remove android:sharedUserId and use explicit inter-process communication (IPC) with signature-level permissions.",
        verify="Decoded AndroidManifest.xml carries android:sharedUserId on <manifest>.",
        slots=("shared_user_id",),
    ),
    "NET-PIN-STRENGTH": dict(
        id="NET-PIN-STRENGTH",
        title="Certificate pinning configuration strength analysis",
        severity="low",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        description="Evaluation of certificate pin-set in network_security_config for cryptographic strength, expiration maintenance, and backup pin presence.",
        impact="Weak pin digests (SHA-1) reduce collision resistance; missing backup pins risk service outage during key rotation; missing expiration prevents fallback.",
        remediation="Use SHA-256 digests for pins, configure at least two pins per domain (primary + backup), and specify an expiration date.",
        verify="Inspect <pin-set> elements in res/xml/network_security_config*.xml.",
        slots=("pin_strength",),
    ),
    "MANIFEST-INSTALL-PACKAGES": dict(
        id="MANIFEST-INSTALL-PACKAGES",
        title="App requests package install permission (REQUEST_INSTALL_PACKAGES)",
        severity="medium",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-250",
        description="The app declares android.permission.REQUEST_INSTALL_PACKAGES, allowing it to prompt the user to install arbitrary APK packages on the device.",
        impact="Apps requesting this permission can sideload arbitrary code or updates outside the app store, representing a major privilege escalation and malware distribution mechanism.",
        remediation="Remove REQUEST_INSTALL_PACKAGES unless the app is an approved app store; distribute updates through official app stores or managed enterprise channels.",
        verify="Decoded AndroidManifest.xml: <uses-permission android:name=\"android.permission.REQUEST_INSTALL_PACKAGES\">.",
        slots=("install_packages",),
    ),
    "CHAIN-EXPORTED-PROVIDER-TRAVERSAL": dict(
        id="CHAIN-EXPORTED-PROVIDER-TRAVERSAL",
        title="Reachable exported ContentProvider exposes broad paths or uncanonicalized openFile()",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-22",
        description="A reachable exported ContentProvider combines weak or absent signature-level permission enforcement with broad FileProvider <paths> roots (<root-path>, <external-path>, or escaping paths) or uncanonicalized openFile() handling.",
        impact="Third-party apps on the device can traverse provider URIs or granted temporary URI permissions to read or overwrite arbitrary app-private or shared files.",
        remediation="Set android:exported=\"false\" or enforce a signature-level permission (explicitly or on <application>), restrict FileProvider <paths> to dedicated subtrees, and canonicalize ParcelFileDescriptor openFile() paths.",
        verify="Inspect the provider node in AndroidManifest.xml, its FILE_PROVIDER_PATHS <paths> XML, and openFile() implementation.",
        slots=("provider_traversal_chains",),
    ),
    "CHAIN-PENDINGINTENT-HIJACK": dict(
        id="CHAIN-PENDINGINTENT-HIJACK",
        title="Mutable PendingIntent with implicit base Intent and no creator validation",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        description="A PendingIntent constructed without FLAG_IMMUTABLE wraps an empty or implicit Intent lacking an explicit component/package target and without creator identity verification.",
        impact="Malicious apps receiving or intercepting the mutable PendingIntent can populate action, component, data URI, or extras and execute privileged operations with the creator's identity.",
        remediation="Specify PendingIntent.FLAG_IMMUTABLE whenever mutability is unnecessary; when FLAG_MUTABLE is required, bind an explicit component/package on the base Intent and keep clipData restricted.",
        verify="Inspect PendingIntent.get* call sites to confirm FLAG_IMMUTABLE or explicit target Intent configuration.",
        slots=("pending_intent_chains",),
    ),
    "CHAIN-EXPORTED-INPUT-SINK": dict(
        id="CHAIN-EXPORTED-INPUT-SINK",
        title="Untrusted input from an externally reachable component reaches a dangerous sink",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-20",
        description="A component other apps can reach (exported activity/service/receiver/provider with a deep link or consumed extras) reads untrusted input and passes it, within one method, into a WebView load, dynamic JS evaluation, SQL execution, command execution, or Intent.parseUri call.",
        impact="A crafted intent or deep link can steer WebView targets, SQL text, executed commands, or redirected Intents; the reported source-to-sink provenance is method-scoped and unvalidated.",
        remediation="Validate and allow-list the value at the component boundary (scheme/host for URIs, allow-listed targets for redirections), use parameterized SQL, and never pass caller-controlled data into command execution.",
        verify="Inspect each reported input read and sink call in the component class; confirm the value is attacker-influenced and that no validation or containment exists between them.",
        slots=("exported_input_sink",),
    ),
    "CHAIN-UNTRUSTED-KEY-MATERIAL": dict(
        id="CHAIN-UNTRUSTED-KEY-MATERIAL",
        title="Untrusted input used as key or IV material",
        severity="medium",
        masvs="MASVS-CRYPTO-1",
        cwe="CWE-320",
        description="Key or IV material passed to SecretKeySpec, IvParameterSpec, GCMParameterSpec or PBEKeySpec is derived, within one method, from untrusted input read in an externally reachable component (intent extra, deep-link URI data, or query parameter).",
        impact="Attacker-influenced key or IV material can downgrade the confidentiality or integrity of everything encrypted with it, including chosen-IV and known-key attacks.",
        remediation="Derive key material from Android Keystore or a server-side secret; never build keys or IVs from values received through intents, deep links, or query parameters.",
        verify="Inspect the reported input read and key/IV construction in the component class; confirm the material is attacker-influenced rather than an app constant.",
        slots=("untrusted_key_material",),
    ),
}


def lookup(rule_id: str) -> dict:
    """Resolve a manifest rule id to its definition.

    Raises KeyError with a message naming the id instead of failing deep
    inside a scan: every id passed to `static._mk()` must exist in
    MANIFEST_RULES, and a missing one used to abort the whole static stage
    (the historical `MANIFEST-PINNING` KeyError).
    """
    try:
        return MANIFEST_RULES[rule_id]
    except KeyError:
        raise KeyError(
            f"unknown manifest rule id {rule_id!r} - add it to "
            f"rules_manifest.MANIFEST_RULES or fix the caller "
            f"(known ids: {', '.join(sorted(MANIFEST_RULES))})"
        ) from None


def rule_slot_keys() -> set:
    """Every payload slot name referenced by MANIFEST_RULES."""
    slots = set()
    for rule in MANIFEST_RULES.values():
        slots.update(rule.get("slots", ()))
    return slots
