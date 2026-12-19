"""Android platform permission protection-level evaluator.

A reviewed, versioned snapshot of the Android platform's permission
protection levels plus pure classification functions shared by the
component reachability graph and the manifest guard decisions, so both
surfaces agree on what a given ``android:permission`` value means.

Protection classes modelled here (``protectionLevel`` semantics per
AOSP ``frameworks/base/core/res/AndroidManifest.xml``):

- ``normal``         auto-granted at install time to any requesting app;
                     effectively no identity gate for callers.
- ``dangerous``      runtime permission: a caller must hold it, and the
                     user must have granted it.
- ``signature``      only apps signed with the same certificate hold it.
- ``signature|privileged`` same-signer apps or platform-privileged apps.
                     The ``BIND_*`` service permissions belong here: the
                     holder is the system itself, so a component guarded
                     by one is bound only by the platform.
- ``appop``          special app access (e.g. ``SYSTEM_ALERT_WINDOW``):
                     not install-time, but user-grantable in Settings, so
                     a caller can obtain it without any signer relationship.
- ``platform_unknown`` an ``android.permission.*`` name absent from the
                     reviewed data.  The namespace is platform-reserved,
                     but the protection level cannot be inferred from the
                     name and is reported as unknown instead of being
                     guessed as privileged.

Custom (non-platform) permissions are resolved from the app's own
``<permission>`` declarations; names that are neither declared nor
platform-reserved stay explicitly external/undeclared.
"""
from __future__ import annotations

# Bump when the reviewed data is revisited (new platform release, added
# or re-classified permissions).  Reviewers update the sets and this
# version together.
DATA_VERSION = "2026.12"

DATA_PROVENANCE = {
    "source": "AOSP frameworks/base/core/res/AndroidManifest.xml",
    "baseline_api": 35,
    "reviewed": "2026-12",
    "notes": (
        "Names absent from the reviewed sets classify as platform_unknown "
        "for the android namespace and are never treated as privileged "
        "guards; update the sets (and DATA_VERSION) when new platform "
        "permissions are reviewed."
    ),
}

_PLATFORM_PREFIX = "android.permission."
BIND_PREFIX = "android.permission.BIND_"

# Auto-granted at install: any app may hold them, so a component guarded
# only by one of these is not meaningfully gated against other apps.
NORMAL_PLATFORM: frozenset[str] = frozenset({
    "android.permission.INTERNET",
    "android.permission.ACCESS_NETWORK_STATE",
    "android.permission.ACCESS_WIFI_STATE",
    "android.permission.CHANGE_WIFI_STATE",
    "android.permission.CHANGE_WIFI_MULTICAST_STATE",
    "android.permission.BLUETOOTH",
    "android.permission.BLUETOOTH_ADMIN",
    "android.permission.NFC",
    "android.permission.VIBRATE",
    "android.permission.WAKE_LOCK",
    "android.permission.RECEIVE_BOOT_COMPLETED",
    "android.permission.FOREGROUND_SERVICE",
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "android.permission.REQUEST_DELETE_PACKAGES",
    "android.permission.SET_WALLPAPER",
    "android.permission.EXPAND_STATUS_BAR",
    "android.permission.GET_PACKAGE_SIZE",
    "android.permission.KILL_BACKGROUND_PROCESSES",
    "android.permission.RESTART_PACKAGES",
    "android.permission.INSTALL_SHORTCUT",
    "android.permission.UNINSTALL_SHORTCUT",
    "android.permission.TRANSMIT_IR",
    "android.permission.MODIFY_AUDIO_SETTINGS",
    "android.permission.USE_BIOMETRIC",
    "android.permission.USE_FINGERPRINT",
    "android.permission.ACCESS_NOTIFICATION_POLICY",
    "android.permission.BROADCAST_STICKY",
    "android.permission.DISABLE_KEYGUARD",
    "android.permission.READ_SYNC_SETTINGS",
    "android.permission.WRITE_SYNC_SETTINGS",
    "android.permission.READ_SYNC_STATS",
    "android.permission.ACCESS_LOCATION_EXTRA_COMMANDS",
    "android.permission.GET_TASKS",
    "android.permission.CHANGE_NETWORK_STATE",
    "android.permission.QUERY_ALL_PACKAGES",
    "android.permission.USE_FULL_SCREEN_INTENT",
    "android.permission.MANAGE_OWN_CALLS",
    "android.permission.REORDER_TASKS",
    "android.permission.SET_WALLPAPER_HINTS",
    "android.permission.NFC_TRANSACTION_EVENT",
    "android.permission.USE_EXACT_ALARM",
    "android.permission.REQUEST_COMPANION_RUN_IN_BACKGROUND",
    "android.permission.REQUEST_COMPANION_START_FOREGROUND_SERVICES_FROM_BACKGROUND",
})

# Runtime permissions: the caller must hold the permission and the user
# must have granted it.  A guard at this level gates callers behind user
# consent, not behind signer identity.
DANGEROUS_PLATFORM: frozenset[str] = frozenset({
    "android.permission.READ_CALENDAR",
    "android.permission.WRITE_CALENDAR",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.WRITE_CONTACTS",
    "android.permission.GET_ACCOUNTS",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_COARSE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.READ_PHONE_STATE",
    "android.permission.READ_PHONE_NUMBERS",
    "android.permission.CALL_PHONE",
    "android.permission.ANSWER_PHONE_CALLS",
    "android.permission.READ_CALL_LOG",
    "android.permission.WRITE_CALL_LOG",
    "android.permission.ADD_VOICEMAIL",
    "android.permission.USE_SIP",
    "android.permission.PROCESS_OUTGOING_CALLS",
    "android.permission.BODY_SENSORS",
    "android.permission.BODY_SENSORS_BACKGROUND",
    "android.permission.SEND_SMS",
    "android.permission.RECEIVE_SMS",
    "android.permission.READ_SMS",
    "android.permission.RECEIVE_WAP_PUSH",
    "android.permission.RECEIVE_MMS",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_MEDIA_IMAGES",
    "android.permission.READ_MEDIA_VIDEO",
    "android.permission.READ_MEDIA_AUDIO",
    "android.permission.READ_MEDIA_VISUAL_USER_SELECTED",
    "android.permission.ACTIVITY_RECOGNITION",
    "android.permission.BLUETOOTH_CONNECT",
    "android.permission.BLUETOOTH_SCAN",
    "android.permission.POST_NOTIFICATIONS",
    "android.permission.NEARBY_WIFI_DEVICES",
    "android.permission.UWB_RANGING",
})

# Signature-protected: only same-signer apps can hold them, so a guard at
# this level restricts callers to the app's own signing identity.
SIGNATURE_PLATFORM: frozenset[str] = frozenset({
    "android.permission.INSTALL_PACKAGES",
    "android.permission.WRITE_SECURE_SETTINGS",
    "android.permission.WRITE_APN_SETTINGS",
    "android.permission.ACCOUNT_MANAGER",
    "android.permission.MANAGE_USERS",
    "android.permission.CREATE_USERS",
    "android.permission.INTERACT_ACROSS_USERS",
    "android.permission.INTERACT_ACROSS_USERS_FULL",
    "android.permission.SET_TIME",
    "android.permission.SET_TIME_ZONE",
    "android.permission.CONTROL_LOCATION_UPDATES",
    "android.permission.ACCESS_MOCK_LOCATION",
    "android.permission.BROADCAST_SMS",
    "android.permission.BROADCAST_WAP_PUSH",
    "android.permission.BROADCAST_PACKAGE_REMOVED",
    "android.permission.BIND_APPWIDGET",
    "android.permission.CAPTURE_VIDEO_OUTPUT",
    "android.permission.FORCE_STOP_PACKAGES",
    "android.permission.CLEAR_APP_USER_DATA",
    "android.permission.SET_PREFERRED_APPLICATIONS",
    "android.permission.START_ANY_ACTIVITY",
    "android.permission.WRITE_GSERVICES",
    "android.permission.DEVICE_POWER",
    "android.permission.BRICK",
    "android.permission.FACTORY_TEST",
})

# Signature|privileged: same-signer apps or platform-privileged apps hold
# them, so the guard stays strong against ordinary third-party apps.
SIGNATURE_PRIVILEGED_PLATFORM: frozenset[str] = frozenset({
    "android.permission.READ_PRIVILEGED_PHONE_STATE",
    "android.permission.MODIFY_PHONE_STATE",
    "android.permission.DUMP",
    "android.permission.READ_LOGS",
    "android.permission.REBOOT",
    "android.permission.SHUTDOWN",
    "android.permission.DELETE_PACKAGES",
    "android.permission.CALL_PRIVILEGED",
    "android.permission.CAPTURE_AUDIO_OUTPUT",
    "android.permission.CAPTURE_SECURE_VIDEO_OUTPUT",
    "android.permission.CHANGE_COMPONENT_ENABLED_STATE",
    "android.permission.GET_ACCOUNTS_PRIVILEGED",
    "android.permission.MOVE_PACKAGE",
    "android.permission.READ_FRAME_BUFFER",
    "android.permission.MASTER_CLEAR",
    "android.permission.MEDIA_CONTENT_CONTROL",
    "android.permission.MODIFY_AUDIO_ROUTING",
})

# Special app access: enforced through app-ops and granted by the user in
# Settings rather than at install time.  A guard at this level does not
# require a signer relationship, so it must not be treated as
# signer-equivalent, but a caller still needs the user's explicit consent.
APPOP_PLATFORM: frozenset[str] = frozenset({
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.WRITE_SETTINGS",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.PACKAGE_USAGE_STATS",
    "android.permission.MANAGE_EXTERNAL_STORAGE",
    "android.permission.SCHEDULE_EXACT_ALARM",
})

# Protection level labels emitted by classify().
LEVEL_NORMAL = "normal"
LEVEL_DANGEROUS = "dangerous"
LEVEL_SIGNATURE = "signature"
LEVEL_SIGNATURE_PRIVILEGED = "signature|privileged"
LEVEL_APPOP = "appop"
LEVEL_PLATFORM_UNKNOWN = "platform_unknown"
LEVEL_UNDECLARED_CUSTOM = "undeclared_custom"
LEVEL_EXTERNAL = "external_permission"
LEVEL_EXTERNAL_USES = "external_uses_permission"


def classify_platform(perm_name: str) -> str | None:
    """Protection class of a platform-reserved permission name.

    Returns ``None`` for names outside the ``android.permission.``
    namespace and ``LEVEL_PLATFORM_UNKNOWN`` for platform names that the
    reviewed data does not cover.
    """
    p = str(perm_name or "").strip()
    if not p.startswith(_PLATFORM_PREFIX):
        return None
    if p.startswith(BIND_PREFIX):
        # System service bindings: the holder is the platform itself.
        return LEVEL_SIGNATURE_PRIVILEGED
    if p in NORMAL_PLATFORM:
        return LEVEL_NORMAL
    if p in DANGEROUS_PLATFORM:
        return LEVEL_DANGEROUS
    if p in SIGNATURE_PLATFORM:
        return LEVEL_SIGNATURE
    if p in SIGNATURE_PRIVILEGED_PLATFORM:
        return LEVEL_SIGNATURE_PRIVILEGED
    if p in APPOP_PLATFORM:
        return LEVEL_APPOP
    return LEVEL_PLATFORM_UNKNOWN


def is_platform(perm_name: str) -> bool:
    """True for platform-reserved permission names (android.permission.*)."""
    return str(perm_name or "").strip().startswith(_PLATFORM_PREFIX)


def is_weak_normal_level(level: str | None) -> bool:
    """True when a protection level grants the permission automatically.

    Guards at this level are requested-and-granted by every app, so they
    must not suppress an unguarded-component verdict.
    """
    return str(level or "").strip().lower() == LEVEL_NORMAL


# Protection level flags the platform defines for <permission>
# android:protectionLevel.  A declaration Android cannot parse falls back
# to normal, so unrecognized values are normalized the same way here
# instead of being trusted as a strong guard.
_LEVEL_BASES = {
    "normal": LEVEL_NORMAL,
    "dangerous": LEVEL_DANGEROUS,
    "signature": LEVEL_SIGNATURE,
    "signatureorsystem": LEVEL_SIGNATURE_PRIVILEGED,  # deprecated synonym for signature|privileged
}

_LEVEL_MODIFIERS = frozenset({
    "privileged", "appop", "development", "instant", "preinstalled",
    "pre23", "runtime", "system", "appops",
})


def _normalize_declared_level(raw: str) -> str:
    """Map a declared ``android:protectionLevel`` value to a known level.

    Levels are ``<base>[|<modifier>...]``.  A ``signature`` base with the
    ``privileged`` modifier keeps the privileged class; any unrecognized
    base or modifier falls back to ``normal``, matching the platform's
    treatment of unparseable values.
    """
    flags = [f.strip().lower() for f in str(raw or "").split("|") if f.strip()]
    if not flags:
        return LEVEL_NORMAL
    base = flags[0]
    if base == "signature":
        if "privileged" in flags[1:]:
            return LEVEL_SIGNATURE_PRIVILEGED
        unknown = [f for f in flags[1:] if f not in _LEVEL_MODIFIERS]
        return LEVEL_NORMAL if unknown else LEVEL_SIGNATURE
    return _LEVEL_BASES.get(base, LEVEL_NORMAL)


def classify(
    perm_name: str | None,
    custom_map: dict[str, str],
    uses_perms: set[str],
    app_package: str,
) -> tuple[str | None, bool]:
    """Classify a permission string into ``(protection_level, is_undeclared_app_custom)``.

    Resolution order: platform-reserved names use the reviewed platform
    data (an app cannot redefine a platform permission's protection level,
    so its own ``<permission>`` declaration of a platform name never
    wins); declared custom permissions use their declared protection
    level (defaulting to ``normal`` when the declaration omits
    ``android:protectionLevel``); a name only present in
    ``<uses-permission>`` stays external; names scoped to the app package
    (or lacking any namespace) are undeclared app-scoped custom
    permissions; everything else is external.

    ``custom_map`` maps declared custom permission names to their
    (already lowercased) protection levels; declared values are normalized
    against the platform's known base levels, so an unparseable value
    falls back to ``normal`` rather than being trusted as a strong guard.
    ``uses_perms`` is the set of ``<uses-permission>`` names.
    """
    if not perm_name:
        return (None, False)
    p = str(perm_name).strip()
    if not p:
        return (None, False)
    platform_lvl = classify_platform(p)
    if platform_lvl is not None:
        return (platform_lvl, False)
    if p in custom_map:
        return (_normalize_declared_level(custom_map[p]), False)
    if p in uses_perms:
        return (LEVEL_EXTERNAL_USES, False)
    # Only flag missing declarations for permissions clearly scoped to this app.
    is_app_scoped = (
        bool(app_package and p.startswith(app_package + "."))
        or ("." not in p)
    )
    return (LEVEL_UNDECLARED_CUSTOM if is_app_scoped else LEVEL_EXTERNAL, is_app_scoped)
