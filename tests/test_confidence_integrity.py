"""Guard: ``confirmed`` confidence is emitted only where evidence is locally
authoritative.

The confidence vocabulary is fixed (``confirmed | likely | potential``) and
heuristic matches must never read as verified fact.  Within the static
rule-emission surface this test pins, ``confirmed`` is reserved for findings
whose evidence the toolkit itself proves: literal manifest/XML attribute
values, structurally validated secret formats, ELF/Mach-O structural
properties, and presence/absence the decoded tree shows.  Checks that compare
local artefacts against an external authority the offline toolkit cannot reach
(for example the hosted Digital Asset Links statement behind App Links
verification) must stay at ``likely``/``potential`` and say so in their
evidence.

Three frozen allowlists are asserted against the source via AST inspection:

* rule tables (``audit/lib/rules/*.py``): the ids whose rule dict carries a
  ``confirmed`` default confidence — these flow into Java/Kotlin, smali,
  native, and resource findings through the scanners;
* static emission modules (``audit/lib/static_*.py``, ``audit/lib/xplat/*.py``,
  and the iOS static analysers): the ids emitted with a literal ``confirmed``
  at a call site of the shared emission helpers;
* per-module literal accounting: the total number of string literals exactly
  equal to ``confirmed`` in each enumerated module must equal the number of
  recognised emission sites plus the documented extras.  This closes every
  mediated shape (fallback defaults, keyword arguments, assignments, dict
  literals, conditional expressions, named expressions, parameter defaults):
  any ``confirmed`` literal the emission extractor cannot attribute makes the
  count diverge and fails.

All three directions are pinned: an unregistered ``confirmed`` emission fails,
a registered id that stops emitting fails too, and an unattributed literal
fails — so the allowlists can never silently drift.  Any change must be made
deliberately, with a one-line justification next to the allowlist entry.

Deliberately out of scope (legitimate ``confirmed`` for direct observations or
vocabulary tables, not heuristic static claims): the dynamic collectors
(``lib/dynamic``, ``lib/ios/events.py``/``lib/ios/dynamic_ios.py``), plugin
and tool adapters (apkid, MobSF, SCA, SBOM, syft, exodus, rizin/r2frida, OSV,
...), the structurally validated secrets classifier (``lib/secrets.py``), and
the arbitration/correlation/report machinery.
"""
from __future__ import annotations

import ast
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for _p in (str(ROOT), str(AUDIT_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

LIB = AUDIT_DIR / "lib"

# Emission helpers whose second positional argument is the finding confidence.
_EMISSION_HELPERS = frozenset({"_mk", "_mk_xplat", "_mk_ipa_finding", "_mk_ios"})

# Rule ids whose rule-table default confidence is ``confirmed``.  Every entry
# is locally authoritative: positive controls and literal API/attribute
# presence (NET/CRYPTO/STORE/WEB/PLAT/AUTH/RES), structurally validated secret
# formats (SECRET-*), and parsed ELF structure/symbol properties (NATIVE-*).
# The smali table re-declares a subset of the Java/Kotlin ids for the smali
# fallback surface with the same evidence semantics.
_RULE_TABLE_ALLOWLIST: dict[str, frozenset[str]] = {
    "audit/lib/rules/__init__.py": frozenset(),
    "audit/lib/rules/crypto.py": frozenset({
        "CRYPTO-DEVICE-LOCK-CHECK",
        "CRYPTO-HARDCODED-KEY",
    }),
    "audit/lib/rules/metadata.py": frozenset(),
    "audit/lib/rules/native.py": frozenset({
        "NATIVE-CERT-PINNING",
        "NATIVE-HARDENING-EXEC-STACK",
        "NATIVE-HARDENING-NO-RELRO",
        "NATIVE-HARDENING-NOT-STRIPPED",
        "NATIVE-HARDENING-RPATH",
        "NATIVE-JNI-EXPORT",
        "NATIVE-KEYSTORE",
    }),
    "audit/lib/rules/network.py": frozenset({
        "NET-CERT-PINNING",
        "NET-GMS-PROVIDER-UPDATED",
    }),
    "audit/lib/rules/privacy_platform.py": frozenset({
        "AUTH-BIOMETRIC-CREDENTIAL-FALLBACK",
        "AUTH-CREDENTIAL-AUTOFILL",
        "CODE-ENFORCED-UPDATE",
        "PLAT-ENCRYPTED-SP",
        "PLAT-KEYBOARD-CACHE-DISABLED",
        "PLAT-SCREEN-PROTECTION",
        "PLAT-TAPJACKING-PROTECTED",
        "RES-APP-INTEGRITY-CHECK",
        "RES-DEBUGGER-DETECTION",
        "RES-DEVICE-ATTESTATION",
    }),
    "audit/lib/rules/secrets_rules.py": frozenset({
        "SECRET-AWS-KEY",
        "SECRET-PRIVATEKEY",
        "SECRET-SLACK-WEBHOOK",
        "SECRET-STRIPE-KEY",
    }),
    "audit/lib/rules/smali.py": frozenset({
        "CRYPTO-HARDCODED-KEY",
        "NET-CERT-PINNING",
        "SECRET-AWS-KEY",
        "SECRET-PRIVATEKEY",
        "SECRET-SLACK-WEBHOOK",
        "SECRET-STRIPE-KEY",
    }),
    "audit/lib/rules/storage.py": frozenset({
        "STORE-ENCRYPTED-DATASTORE",
        "STORE-ENCRYPTED-DB",
    }),
    "audit/lib/rules/webview_ipc.py": frozenset({
        "WEB-ASSET-LOADER",
        "WEB-RENDER-CRASH",
        "WEB-SAFEBROWSING-DISABLED",
    }),
}

# Rule ids emitted with a literal ``confirmed`` confidence at a call site in a
# static emission module.  All are decoded-tree facts: manifest/XML attribute
# values, parsed signing-scheme results, framework/asset markers, cross-platform
# artifact presence, literal config directives, iOS plist/entitlements values,
# Mach-O header properties, and the two-artifact entitlement divergence that
# the IPA itself carries.  The component graph deliberately emits no
# ``confirmed``: its verdicts correlate several local signals.
_EMISSION_ALLOWLIST: dict[str, frozenset[str]] = {
    "audit/lib/ios/__init__.py": frozenset(),
    "audit/lib/ios/analyse.py": frozenset(),
    "audit/lib/ios/ipa.py": frozenset({
        "IOS-ENT-APP-GROUPS",
        "IOS-ENT-ASSOCIATED-DOMAINS",
        "IOS-ENT-DEBUGGABLE",
        "IOS-ENT-DEV-APS",
        "IOS-ENT-ICLOUD",
        "IOS-ENT-KEYCHAIN-GROUPS",
        "IOS-ENT-PRIVILEGED-SANDBOX",
        "IOS-ENT-PROFILE-MISMATCH",
        "IOS-PLIST-APP-EXTENSION",
        "IOS-PLIST-ATS-ARBITRARY-LOADS",
        "IOS-PLIST-ATS-WEAK-TLS",
        "IOS-PLIST-DOCUMENT-TYPES",
        "IOS-PLIST-FILE-SHARING",
        "IOS-PLIST-KEYBOARD-OPEN-ACCESS",
        "IOS-PLIST-PRIVACY-PERMISSIONS",
        "IOS-PLIST-QUERY-SCHEMES",
        "IOS-PLIST-URL-SCHEMES",
        "IOS-PRIVACY-MANIFEST-API",
        "IOS-PRIVACY-MANIFEST-TRACKING",
        "IOS-XPLAT-CAPACITOR-PLUGINS",
    }),
    "audit/lib/ios/macho.py": frozenset({
        "IOS-MACHO-ENCRYPTED",
        "IOS-MACHO-NO-PIE",
        "IOS-MACHO-UNENCRYPTED",
    }),
    "audit/lib/ios/rules_ios.py": frozenset(),
    "audit/lib/static_analyse.py": frozenset(),
    "audit/lib/static_ast.py": frozenset(),
    "audit/lib/static_common.py": frozenset(),
    "audit/lib/static_crossplatform.py": frozenset({
        "XPLAT-XAMARIN-ASSEMBLIES",
    }),
    "audit/lib/static_decode.py": frozenset(),
    "audit/lib/static_flows.py": frozenset(),
    "audit/lib/static_graph.py": frozenset(),
    "audit/lib/static_manifest.py": frozenset({
        "MANIFEST-ACCESSIBILITY-SERVICE",
        "MANIFEST-ALLOWBACKUP",
        "MANIFEST-APP-VISIBILITY",
        "MANIFEST-APPLINK-MISMATCH",
        "MANIFEST-BACKUP-RULES",
        "MANIFEST-CLEARTEXT",
        "MANIFEST-CUSTOM-PERM",
        "MANIFEST-DANGEROUS-PERMS",
        "MANIFEST-DEBUGGABLE",
        "MANIFEST-DEEPLINK",
        "MANIFEST-EXPLICIT-EXPORT",
        "MANIFEST-EXPORTED-COMPONENTS",
        "MANIFEST-EXPORTED-NO-PERM",
        "MANIFEST-EXPORTED-PROVIDER-PATH",
        "MANIFEST-FILEPROVIDER-PATHS",
        "MANIFEST-FRAMEWORK",
        "MANIFEST-INSTALL-PACKAGES",
        "MANIFEST-LEGACY-STORAGE",
        "MANIFEST-NETSEC-CFG",
        "MANIFEST-PINNING",
        "MANIFEST-PRIVILEGED-SERVICE",
        "MANIFEST-SDK",
        "MANIFEST-SHARED-USER-ID",
        "MANIFEST-SIGNING-MODERN",
        "MANIFEST-USER-CA-LEGACY-SDK",
        "MANIFEST-V1-ONLY-SIGNING",
        "MANIFEST-WEAK-PERM-GUARD",
        "NET-PIN-STRENGTH",
        "PLAT-MEDIA-PROJECTION",
        "PRIV-USAGE-STATS",
    }),
    "audit/lib/static_scan_code.py": frozenset(),
    "audit/lib/static_scan_native.py": frozenset(),
    "audit/lib/static_scan_resources.py": frozenset(),
    "audit/lib/static_scan_smali.py": frozenset(),
    "audit/lib/static_webview.py": frozenset(),
    "audit/lib/xplat/__init__.py": frozenset(),
    "audit/lib/xplat/common.py": frozenset(),
    "audit/lib/xplat/cordova_capacitor.py": frozenset({
        "XPLAT-CAPACITOR-CONFIG",
        "XPLAT-CORDOVA-CONFIG",
    }),
    "audit/lib/xplat/flutter.py": frozenset({
        "XPLAT-FLUTTER-METADATA",
    }),
    "audit/lib/xplat/react_native.py": frozenset({
        "XPLAT-RN-HERMES",
    }),
    "audit/lib/xplat/rule_meta.py": frozenset(),
    "audit/lib/xplat/unity_il2cpp.py": frozenset({
        "XPLAT-UNITY-IL2CPP",
    }),
    "audit/lib/xplat/xamarin_maui.py": frozenset({
        "XPLAT-XAMARIN-ASSEMBLIES",
    }),
}

# Literals exactly equal to ``confirmed`` that exist in an enumerated module
# without being an emission site, with the justification for each.  Anything
# not listed here must be an allowlisted emission call site.
_EXTRA_CONFIRMED_LITERALS: dict[str, int] = {
    # The occurrence-aggregation rank table in static_scan_code.py is keyed by
    # the confidence vocabulary itself ("potential" < "likely" < "confirmed");
    # it classifies matches that were already emitted, never emitting one.
    "audit/lib/static_scan_code.py": 1,
}

# Discovered under audit/lib/ios/ but deliberately outside the guard scope:
# the dynamic event collectors emit ``confirmed`` for direct runtime
# observations with concrete values, which is their contract, not a heuristic
# static claim.  The scope test pins this set so the boundary cannot move
# silently.
_IOS_DYNAMIC_EXCLUDED = (
    "audit/lib/ios/dynamic_ios.py",
    "audit/lib/ios/events.py",
)


def _rel(p: Path) -> str:
    return str(p.relative_to(ROOT))


def _emission_modules() -> list[str]:
    """Every module the emission allowlist must cover, discovered from disk."""
    paths = sorted(LIB.glob("static_*.py"))
    paths += sorted((LIB / "xplat").glob("*.py"))
    paths += sorted((LIB / "ios").glob("*.py"))
    return sorted(_rel(p) for p in paths if _rel(p) not in _IOS_DYNAMIC_EXCLUDED)


def _rule_table_modules() -> list[str]:
    """Every rule-table module the rule-table allowlist must cover."""
    return sorted(_rel(p) for p in sorted((LIB / "rules").glob("*.py")))


def _constant(node: ast.AST) -> object | None:
    return node.value if isinstance(node, ast.Constant) else None


def _rule_table_confirmed_ids(rel_path: str) -> set[str]:
    """Ids of rule dicts in *rel_path* whose ``confidence`` is ``confirmed``."""
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    ids: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict":
            by_kw = {k.arg: k.value for k in node.keywords if k.arg}
            rid, conf = _constant(by_kw.get("id")), _constant(by_kw.get("confidence"))
        elif isinstance(node, ast.Dict):
            def _value_at(key: object) -> object | None:
                for k, v in zip(node.keys, node.values, strict=False):
                    if isinstance(k, ast.Constant) and k.value == key:
                        return _constant(v)
                return None
            rid, conf = _value_at("id"), _value_at("confidence")
        else:
            continue
        if rid is not None and conf == "confirmed":
            ids.add(str(rid))
    return ids


def _emission_confirmed_ids(rel_path: str) -> tuple[set[str], int]:
    """Ids and recognised call-site count of literal ``confirmed`` emissions.

    A site is a call to one of ``_EMISSION_HELPERS`` whose second positional
    argument is the literal ``"confirmed"`` (all shared helpers take the
    confidence there).  The site count feeds the literal-accounting test, so
    every ``confirmed`` literal in the module must be either a recognised site
    or a documented extra.
    """
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    ids: set[str] = set()
    sites = 0
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            fname = node.func.id
        elif isinstance(node.func, ast.Attribute):
            fname = node.func.attr
        else:
            continue
        if fname not in _EMISSION_HELPERS or len(node.args) < 2:
            continue
        if _constant(node.args[1]) == "confirmed":
            sites += 1
            rid = _constant(node.args[0])
            ids.add(str(rid) if rid is not None else "<non-literal-rule-id>")
    return ids, sites


def _confirmed_literal_count(rel_path: str) -> int:
    """Number of string literals in *rel_path* exactly equal to ``confirmed``."""
    tree = ast.parse((ROOT / rel_path).read_text(encoding="utf-8"))
    return sum(
        1 for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and node.value == "confirmed"
    )


class TestConfirmedConfidenceIsLocallyAuthoritative(unittest.TestCase):
    """The static emission surface may confirm only locally authoritative evidence."""

    def _assert_module_sets_covered(self, allowlist: dict[str, frozenset[str]],
                                    modules: list[str], surface: str) -> None:
        self.assertEqual(
            sorted(allowlist), modules,
            f"the {surface} allowlist and the modules on disk disagree; every "
            f"module must be listed (an empty set is fine) so new files are "
            f"picked up deliberately",
        )

    def test_rule_table_confirmed_allowlist_matches_source(self):
        self._assert_module_sets_covered(
            _RULE_TABLE_ALLOWLIST, _rule_table_modules(), "rule-table confidence")
        for rel_path in _rule_table_modules():
            found = _rule_table_confirmed_ids(rel_path)
            expected = set(_RULE_TABLE_ALLOWLIST[rel_path])
            self.assertEqual(
                found, expected,
                f"rule-table 'confirmed' default confidence in {rel_path} "
                f"drifted from the frozen allowlist. A heuristic rule must "
                f"carry 'likely'/'potential'; only locally authoritative "
                f"patterns may keep 'confirmed' — in that case add the id to "
                f"the allowlist with a one-line justification; a removed id "
                f"means the allowlist entry is stale and must be dropped",
            )

    def test_emission_confirmed_allowlist_matches_source(self):
        self._assert_module_sets_covered(
            _EMISSION_ALLOWLIST, _emission_modules(), "emission confidence")
        for rel_path in _emission_modules():
            found, _sites = _emission_confirmed_ids(rel_path)
            expected = set(_EMISSION_ALLOWLIST[rel_path])
            self.assertEqual(
                found, expected,
                f"hard-coded 'confirmed' confidence in {rel_path} drifted from "
                f"the frozen allowlist. Unregistered emissions must be "
                f"downgraded to 'likely'/'potential' unless the evidence is "
                f"locally authoritative — in that case add the id to the "
                f"allowlist with a one-line justification; a removed emission "
                f"means the allowlist entry is stale and must be dropped",
            )

    def test_every_confirmed_literal_is_accounted_for(self):
        """Literal accounting closes every mediated promotion shape.

        Any ``confirmed`` literal that is not a recognised emission call site
        and not a documented extra — a fallback default, keyword argument,
        assignment, dict literal, conditional or named expression, or parameter
        default — makes this count diverge.  Variable-mediated confidences are
        legitimate when sourced from the structurally validated secrets
        classifier or direct observations, but a literal ``confirmed`` reaching
        one of those shapes inside the enumerated modules must be a deliberate,
        reviewed decision.
        """
        for rel_path in _emission_modules():
            _ids, sites = _emission_confirmed_ids(rel_path)
            expected = sites + _EXTRA_CONFIRMED_LITERALS.get(rel_path, 0)
            actual = _confirmed_literal_count(rel_path)
            self.assertEqual(
                actual, expected,
                f"{rel_path} holds {actual} 'confirmed' literal(s) but only "
                f"{expected} are accounted for ({sites} allowlisted emission "
                f"site(s) + {_EXTRA_CONFIRMED_LITERALS.get(rel_path, 0)} "
                f"documented extra(s)). Every 'confirmed' literal in a static "
                f"emission module must be an allowlisted emission or a "
                f"documented extra — mediated shapes (fallback defaults, "
                f"assignments, conditionals) must not mint confirmed",
            )

    def test_rule_table_literals_are_accounted_for(self):
        """Rule-table ``confirmed`` literals must all be rule dict defaults."""
        for rel_path in _rule_table_modules():
            expected = len(_rule_table_confirmed_ids(rel_path))
            actual = _confirmed_literal_count(rel_path)
            self.assertEqual(
                actual, expected,
                f"{rel_path} holds {actual} 'confirmed' literal(s) but only "
                f"{expected} rule dict(s) declare that default. A mediated "
                f"shape (shared constant, fallback default) must not mint "
                f"confirmed rule confidence",
            )

    def test_ios_dynamic_collectors_stay_out_of_scope(self):
        """The guard stays narrowly scoped: dynamic collectors are excluded.

        The excluded set must be exactly the dynamic collector modules, and
        each must still carry direct-observation ``confirmed`` literals — if a
        collector stops emitting or a new dynamic module appears, this fails so
        the scope boundary is reconsidered deliberately.
        """
        ios_files = {_rel(p) for p in (LIB / "ios").glob("*.py")}
        self.assertEqual(set(_IOS_DYNAMIC_EXCLUDED), ios_files & set(_IOS_DYNAMIC_EXCLUDED))
        self.assertEqual(
            set(_IOS_DYNAMIC_EXCLUDED), {"audit/lib/ios/events.py", "audit/lib/ios/dynamic_ios.py"},
            "the dynamic-collector exclusion set changed; the guard scope must "
            "follow deliberately",
        )
        # The iOS event collector is the excluded surface that actually emits:
        # its literals are direct runtime observations, which is why the
        # dynamic files stay outside the static emission allowlist.
        self.assertGreater(
            _confirmed_literal_count("audit/lib/ios/events.py"), 0,
            "the iOS event collector no longer carries direct-observation "
            "'confirmed' literals; revisit the guard exclusion set",
        )
        for rel_path in _IOS_DYNAMIC_EXCLUDED:
            self.assertNotIn(rel_path, _EMISSION_ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
