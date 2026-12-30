"""WebView and IPC/component-communication code rules."""
from __future__ import annotations

from typing import Any

# Each rule: id, title, severity, masvs, cwe, regex, glob, confidence, notes.
# The explicit annotation pins the element shape: the entries mix string and
# non-string values, and without it the list's inferred element type would
# collapse for type checkers consuming this table.
WEBVIEW_IPC_RULES: list[dict[str, Any]] = [
    # ---------------- WebView ----------------
    dict(
        id="WEB-JS-BRIDGE",
        title="JavaScript bridge exposed to WebView",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-749",
        glob="*.java",
        confidence="likely",
        regex=r'addJavascriptInterface\s*\(',
        note="Injected objects are reachable by any page the WebView loads.",
    ),
    dict(
        id="WEB-JS-ENABLED",
        title="JavaScript enabled in WebView",
        severity="low",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-749",
        glob="*.java",
        # JavaScript is a configuration observation, not a defect on its own, so
        # it carries the weakest tier of the fixed confidence vocabulary and is
        # triaged as a lead rather than gated as a finding.
        confidence="potential",
        regex=r'setJavaScriptEnabled\s*\(\s*true\s*\)',
        note="Only an issue when combined with remote content or bridges.",
    ),
    dict(
        id="WEB-FILE-ACCESS",
        title="WebView file/universal access from file URLs enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="likely",
        regex=r'setAllow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs|FileAccess)\s*\(\s*true\s*\)',
        note="Allows file:// pages to reach local data and other origins.",
    ),
    dict(
        id="WEB-CONTENT-ACCESS",
        title="WebView content:// provider access enabled with untrusted content",
        severity="medium",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-200",
        glob="*.java",
        confidence="potential",
        # Anchors on explicit setAllowContentAccess(true) or WebView load sites;
        # static_scan_code.py suppresses unless setAllowContentAccess(true) or
        # untrusted content loads with Android's default contentAccess=true.
        regex=r'\bsetAllowContentAccess\s*\(\s*true\s*\)|(?:loadUrl|postUrl|loadData(?:WithBaseURL)?)\s*\(',
        note="WebSettings.allowContentAccess defaults to true on Android, letting untrusted pages fetch content:// URIs unless setAllowContentAccess(false) is set.",
    ),
    dict(
        id="WEB-EVALUATE-JS",
        title="WebView evaluateJavascript with dynamic script expression",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="potential",
        # static_scan_code.py skips static script literals and JSONObject.quote wrappers.
        regex=r'\bevaluateJavascript\s*\(',
        note="Dynamic or intent-influenced strings passed into WebView.evaluateJavascript() create a DOM/JavaScript injection (XSS) sink.",
    ),
    dict(
        id="WEB-SSL-ERROR",
        title="WebView proceeds through TLS errors",
        severity="critical",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-295",
        glob="*.java",
        confidence="likely",
        # Anchor on the callback itself, not on a declared class name: the
        # dominant idiom is the anonymous `new WebViewClient() {...}` client
        # (and every Kotlin `object : WebViewClient()`), which has no class
        # declaration to match.  The window bounds the match to the callback
        # body and binds the SslErrorHandler parameter identifier so an unrelated `.proceed()` elsewhere cannot trigger it.
        # The parameter-list windows are bounded, not `[^)]*`: an unbound
        # character class in front of a repeated group made the scan quadratic
        # on a source file with many unclosed/`onReceivedSslError(`-like
        # fragments (a ReDoS: 800k chars hung the scanner for minutes), and a
        # real signature (WebView, SslErrorHandler, SslError + a couple of
        # annotations) fits comfortably in 200 chars.
        regex=(r'onReceivedSslError\s*\([^)]{0,200}(?:(?:final|@\w{0,40})\s+){0,4}'
               r'(?:[A-Za-z0-9_.]+\.)?SslErrorHandler\s+(\w+)[^)]{0,200}\)'
               r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\('
               r'|onReceivedSslError\s*\([^)]{0,200}(\w+)\s*:\s*(?:[A-Za-z0-9_.]+\.)?SslErrorHandler\??[^)]{0,200}\)'
               r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\2\s*\??\.\s*proceed\s*\('),
        note="Ignoring certificate errors permits silent MITM.",
    ),
    # ---------------- IPC / components ----------------
    dict(
        id="IPC-EXEC",
        title="Runtime command execution",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-78",
        glob="*.java",
        confidence="potential",
        regex=r'Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(|\bProcessBuilder\s*\(',
        note="Native execution widens impact of any code-exec flaw.",
    ),
    dict(
        id="IPC-EXPLICIT-INTENT",
        title="Untrusted Intent extra consumed without validation",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-20",
        glob="*.java",
        confidence="potential",
        # The old alternation prefixed `get` to alternatives that already
        # contain `get` and then required another `(` immediately after, so
        # no realistic code matched at all.  Match the consumption call
        # itself: `.get<Type>Extra(`, or `getIntent()` chained into one.
        regex=(r'\.get(?:String|CharSequence|Int|Long|Boolean|Float|Double|Parcelable'
               r'|Serializable|Bundle)Extra\s*\('
               r'|getIntent\s*\(\s*\)\s*\.\s*get(?:Extras|\w*Extra)\s*\('),
        note="Intent extras from exported components are attacker-controlled.",
    ),
    dict(
        id="IPC-DYNAMIC-LOAD",
        title="Dynamic code loading (DexClassLoader)",
        severity="high",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-470",
        glob="*.java",
        confidence="likely",
        regex=r'\b(?:DexClassLoader|PathClassLoader|InMemoryDexClassLoader)\s*\(',
        note="Runtime-loaded code cannot be statically audited and is a common hiding place.",
    ),
    dict(
        id="IPC-PENDING-MUTABLE",
        title="Mutable PendingIntent created",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="potential",
        regex=r'PendingIntent\s*\.\s*get(?:Activity|Activities|Service|Broadcast|ForegroundService)\s*\(',
        note="Mutable PendingIntents let third parties fill in their own target Intent.",
    ),
    # ---------------- Additional IPC & Intent Security ----------------
    dict(
        id="IPC-INTENT-REDIRECT",
        title="Intent redirection / reflection vulnerability",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-926",
        glob="*.java",
        confidence="likely",
        regex=r'startActivity(?:ForResult)?\s*\(\s*(?:\([A-Za-z0-9_.]*Intent\)\s*)?(?:[A-Za-z0-9_.]+(?:\(\))?\s*\.\s*)?get(?:Parcelable|Serializable)Extra(?:\s*<[^>]+>)?\s*\(',
        note="Passing unvalidated Intent extras directly to startActivity allows caller apps to launch internal, unexported activities with the app's permissions.",
    ),
    dict(
        id="IPC-CLIPBOARD-LEAK",
        title="Sensitive data copied to system clipboard",
        severity="medium",
        masvs="MASVS-PRIVACY-1",
        cwe="CWE-200",
        glob="*.java",
        confidence="likely",
        regex=r'(?i)setPrimaryClip\s*\(\s*ClipData\s*\.\s*newPlainText\s*\(\s*[^,]+,\s*(?:[A-Za-z0-9_.]{0,128}(?:password|token|secret|pin|otp|cvv|key|auth)[A-Za-z0-9_.]{0,128}|"[^"]{0,512}(?:password|token|secret|pin|otp|cvv)[^"]{0,512}")',
        note="Data copied to ClipboardManager is accessible to all foreground applications.",
    ),
    # ---------------- Additional WebView ----------------
    dict(
        id="WEB-INTENT-SCHEME",
        title="Unsanitized intent:// scheme handling in WebView",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="likely",
        # static_scan_code suppresses only when the parsed Intent enforces
        # CATEGORY_BROWSABLE, setComponent(null), and setSelector(null).
        regex=r'Intent\s*\.\s*parseUri\s*\(\s*[^,]+\s*,\s*(?:Intent\s*\.\s*)?URI_INTENT_SCHEME\s*\)',
        note="Parsing URLs with URI_INTENT_SCHEME allows web content to launch arbitrary internal components unless sanitized.",
    ),
    dict(
        id="WEB-MIXED-CONTENT",
        title="WebView permits mixed HTTP/HTTPS content",
        severity="high",
        masvs="MASVS-NETWORK-1",
        cwe="CWE-319",
        glob="*.java",
        confidence="likely",
        regex=r'setMixedContentMode\s*\(\s*(?:WebSettings\s*\.\s*)?MIXED_CONTENT_ALWAYS_ALLOW\s*\)|setMixedContentMode\s*\(\s*0\s*\)',
        note="Allowing mixed content permits active network attackers to inject malicious scripts into HTTPS pages.",
    ),
    dict(
        id="WEB-SAFEBROWSING-DISABLED",
        title="WebView Safe Browsing explicitly disabled",
        severity="low",
        masvs="MASVS-RESILIENCE-2",
        cwe="CWE-16",
        glob="*.java",
        confidence="confirmed",
        regex=r'setSafeBrowsingEnabled\s*\(\s*false\s*\)',
        note="Disabling Safe Browsing removes built-in platform protection against known phishing and malware URLs.",
    ),
    dict(
        id="WEB-HTTPAUTH-PROCEED",
        title="WebView HTTP authentication credentials supplied",
        severity="high",
        masvs="MASVS-NETWORK-2",
        cwe="CWE-287",
        glob="*.java",
        confidence="likely",
        # The parameter-list windows are bounded, not `[^)]*`: an unbound
        # character class ahead of a repeated group makes the scan quadratic on
        # a source file with many unclosed/`onReceivedHttpAuthRequest(`-like
        # fragments, and a real signature (WebView, HttpAuthHandler, host,
        # realm + a couple of annotations) fits comfortably in 200 chars.  The
        # modifier/annotation repetition is bounded to {0,4} for the same
        # reason: an unbounded loop whose body ends in `\s+` nests two
        # unbounded quantifiers, the shape the rule-regex safety lint flags.
        regex=(
            r'onReceivedHttpAuthRequest\s*\([^)]{0,200}(?:(?:final|@\w{0,40})\s+){0,4}'
            r'(?:[A-Za-z0-9_.]+\.)?HttpAuthHandler\s+(\w+)[^)]{0,200}\)'
            r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\1\s*\.\s*proceed\s*\('
            r'|onReceivedHttpAuthRequest\s*\([^)]{0,200}(\w+)\s*:\s*(?:[A-Za-z0-9_.]+\.)?HttpAuthHandler\??[^)]{0,200}\)'
            r'(?:(?!@Override|public|private|protected|fun|\bclass\b)[\s\S]){0,400}?\b\2\s*\??\.\s*proceed\s*\('
        ),
        note="Proceeding with HTTP auth credentials in a WebView sends them to any realm the page claims.",
    ),
    dict(
        id="WEB-UNIVERSAL-FILE-ACCESS",
        title="WebView universal file access enabled",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-79",
        glob="*.java",
        confidence="likely",
        regex=r'setAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)',
        note="file:// content may then request any origin, letting local files be read by injected script.",
    ),
    # ---------------- Broadcast registration (targetSdk-gated) ----------------
    dict(
        id="IPC-RECEIVER-UNEXPORTED",
        title="registerReceiver without RECEIVER_NOT_EXPORTED",
        severity="medium",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-925",
        glob="*.java",
        confidence="potential",
        # Only required on targetSdk 34+, so the rule is skipped when the
        # manifest declares a lower targetSdkVersion (see static.scan_code).
        min_target_sdk=34,
        # RECEIVER_EXPORTED is also an explicit (valid) answer on 34+; only a
        # missing flags argument is a defect (verified in static_scan_code).
        regex=r'\bregisterReceiver\s*\(',
        note="On Android 14+ context-registered receivers must pass RECEIVER_NOT_EXPORTED or the app crashes; without it the receiver is also open to other apps.",
    ),
    dict(
        id="IPC-PENDING-UNSAFE-IMPLICIT",
        title="PendingIntent opts into FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT (Android 14+)",
        severity="high",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="likely",
        min_target_sdk=34,
        regex=r'\bFLAG_ALLOW_UNSAFE_IMPLICIT_INTENT\b',
        note="Android 14+ blocks mutable implicit PendingIntents by default; setting FLAG_ALLOW_UNSAFE_IMPLICIT_INTENT re-exposes the PendingIntent to hijacking.",
    ),
    dict(
        id="IPC-UNTYPED-PARCELABLE",
        title="Legacy untyped getParcelableExtra/getSerializableExtra used on Android 13+",
        severity="medium",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-502",
        glob="*.java",
        confidence="potential",
        min_target_sdk=33,
        # Android 13 (API 33) introduced type-safe (String, Class<T>) overloads;
        # static_scan_code.py skips 2-arg type-safe calls and SDK_INT>=33 branches.
        regex=r'\.(?:getParcelable(?:Array(?:List)?)?Extra|getSerializableExtra)\s*(?:<[^>]+>\s*)?\(',
        note="Android 13+ deprecates untyped getParcelableExtra(String)/getSerializableExtra(String); pass the expected Class<T> via getParcelableExtra(name, Clazz.class) or IntentCompat.",
    ),
    dict(
        id="IPC-PROVIDER-OPENFILE",
        title="ContentProvider openFile path traversal exposure",
        severity="medium",
        masvs="MASVS-CODE-4",
        cwe="CWE-22",
        glob="*.java",
        confidence="potential",
        regex=r'(?:ParcelFileDescriptor\s+openFile|public\s+ParcelFileDescriptor\s+openFile)\s*\([^\)]*\)[\s\S]{0,350}?new\s+File\s*\(',
        note="ContentProvider.openFile implementations must canonicalize paths to prevent directory traversal via crafted URIs.",
    ),
    dict(
        id="WEB-INTENT-REDIRECT",
        title="Arbitrary intent redirection or URL load in shouldOverrideUrlLoading",
        severity="high",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="potential",
        regex=(
            r'shouldOverrideUrlLoading\s*\([^)]{0,200}\)'
            r'(?:(?!@Override|\b(?:p(?:ublic|r(?:ivate|otected))|fun|class)\b)[\s\S]){0,400}?'
            r'(?:(?:startActivity(?:ForResult)?|parseUri)\s*\('
            r'|loadUrl\s*\(\s*(?:[^();]{0,120}\(){0,3}[^();]{0,120}(?:\([^()]{0,120}\)[^();]{0,120}){0,3}(?:getIntent|getStringExtra|getQueryParameter|getUrl)\s*\()'
        ),
        note="shouldOverrideUrlLoading implementations launching external intents or loading unvalidated URLs allow attackers to trigger arbitrary activities or bypass origin restrictions.",
    ),
    dict(
        id="IPC-PENDING-BUILDER",
        title="PendingIntent created with variable flags (potential mutability)",
        severity="medium",
        masvs="MASVS-PLATFORM-3",
        cwe="CWE-1022",
        glob="*.java",
        confidence="potential",
        regex=r'PendingIntent\.get(?:Activity|Service|Broadcast|ForegroundService)\s*\([^;]{0,300}?(?:flags|flag|flg|pendingFlags|intFlags)',
        note="PendingIntent creation using variable flag expressions may omit FLAG_IMMUTABLE, leaving the intent vulnerable to modification by unauthorized apps.",
    ),
    dict(
        id="WEB-SAVE-PASSWORD",
        title="WebView password saving enabled (setSavePassword)",
        severity="low",
        masvs="MASVS-STORAGE-1",
        cwe="CWE-312",
        glob="*.java",
        confidence="potential",
        regex=r'setSavePassword\s*\(\s*true\s*\)',
        note="WebView password saving is enabled; stored credentials may be accessible in plaintext.",
    ),
    dict(
        id="WEB-ASSET-LOADER",
        title="Secure local asset loading via WebViewAssetLoader",
        severity="info",
        masvs="MASVS-PLATFORM-2",
        cwe="CWE-926",
        glob="*.java",
        confidence="confirmed",
        regex=r'WebViewAssetLoader(?:\.Builder)?',
        note="Positive control: WebViewAssetLoader used for secure domain-intercepted local asset loading.",
    ),
    dict(
        id="WEB-RENDER-CRASH",
        title="WebView renderer process termination handler (onRenderProcessGone)",
        severity="info",
        masvs="MASVS-RESILIENCE-1",
        cwe="CWE-755",
        glob="*.java",
        confidence="confirmed",
        regex=r'onRenderProcessGone\s*\(',
        note="WebView renderer process termination handler implemented to prevent application crashes.",
    ),
    dict(
        id="IPC-IMPLICIT-SERVICE-INTENT",
        title="Implicit Intent used to start or bind a Service",
        severity="high",
        masvs="MASVS-PLATFORM-1",
        cwe="CWE-927",
        glob="*.java",
        confidence="likely",
        regex=r'\b(?:startService|startForegroundService|bindService)\s*\(\s*new\s+(?:android\.content\.)?Intent\s*\(\s*"[^"]+"\s*\)',
        note="Starting or binding a Service with an implicit action Intent allows malicious apps with matching intent-filters to intercept it.",
    ),
]
