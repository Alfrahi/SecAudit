"""iOS parity package: IPA ingestion, Info.plist/Entitlements, Mach-O parser, Frida iOS hooks."""
from __future__ import annotations

from .analyse import analyse_ipa, inventory_ipa
from .dynamic_ios import (
    IOS_DEFAULT_HOOKS,
    IOS_HOOK_DIR,
    load_ios_scripts,
    run_ios_dynamic,
)
from .events import classify_ios_event, classify_ios_events, ios_event_observations
from .ipa import (
    capacitor_plugin_findings,
    entitlement_findings,
    entitlement_profile_mismatch_findings,
    inspect_ipa,
    is_ipa,
    missing_privacy_manifest_finding,
    plist_findings,
    privacy_manifest_findings,
)
from .macho import MachoInfo, evaluate_macho, parse_macho, run_ipsw_info, run_rizin_macho
from .rules_ios import IOS_POSITIVE_IDS, IOS_REDACT_RULES, IOS_RULE_META

__all__ = [
    "IOS_DEFAULT_HOOKS",
    "IOS_HOOK_DIR",
    "IOS_POSITIVE_IDS",
    "IOS_REDACT_RULES",
    "IOS_RULE_META",
    "MachoInfo",
    "analyse_ipa",
    "capacitor_plugin_findings",
    "classify_ios_event",
    "classify_ios_events",
    "entitlement_findings",
    "entitlement_profile_mismatch_findings",
    "evaluate_macho",
    "inspect_ipa",
    "inventory_ipa",
    "ios_event_observations",
    "is_ipa",
    "load_ios_scripts",
    "missing_privacy_manifest_finding",
    "parse_macho",
    "plist_findings",
    "privacy_manifest_findings",
    "run_ipsw_info",
    "run_rizin_macho",
    "run_ios_dynamic",
]
