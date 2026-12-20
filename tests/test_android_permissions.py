"""Unit tests for the shared Android platform permission protection-level evaluator.

The evaluator backs both the component reachability graph and the manifest
guard decisions, so these tests pin the classification of every protection
class and prove both consumers agree for the same manifest input.
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import android_permissions as AP  # noqa: E402
from lib import common as C  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_graph as SG  # noqa: E402


def _write_tree(base: Path, files: dict[str, str]) -> None:
    for rel, content in files.items():
        target = base / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")


class TestPlatformPermissionClassification(unittest.TestCase):
    """Protection-level resolution for every class the evaluator models."""

    def test_normal_platform_permissions_classified_normal(self):
        for perm in (
            "android.permission.INTERNET",
            "android.permission.ACCESS_NETWORK_STATE",
            "android.permission.WAKE_LOCK",
            "android.permission.RECEIVE_BOOT_COMPLETED",
            "android.permission.FOREGROUND_SERVICE",
        ):
            self.assertEqual(AP.classify_platform(perm), "normal", perm)

    def test_dangerous_platform_permissions_classified_dangerous(self):
        for perm in (
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.SEND_SMS",
            "android.permission.POST_NOTIFICATIONS",
        ):
            self.assertEqual(AP.classify_platform(perm), "dangerous", perm)

    def test_signature_platform_permissions_classified_signature(self):
        for perm in (
            "android.permission.INSTALL_PACKAGES",
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.SET_TIME",
        ):
            self.assertEqual(AP.classify_platform(perm), "signature", perm)

    def test_signature_privileged_platform_permissions_classified(self):
        for perm in (
            "android.permission.READ_PRIVILEGED_PHONE_STATE",
            "android.permission.MODIFY_PHONE_STATE",
            "android.permission.DUMP",
        ):
            self.assertEqual(AP.classify_platform(perm), "signature|privileged", perm)

    def test_bind_service_permissions_are_signature_privileged(self):
        for perm in (
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.BIND_INPUT_METHOD",
            "android.permission.BIND_VPN_SERVICE",
        ):
            self.assertEqual(AP.classify_platform(perm), "signature|privileged", perm)

    def test_special_app_access_permissions_classified_appop(self):
        for perm in (
            "android.permission.SYSTEM_ALERT_WINDOW",
            "android.permission.WRITE_SETTINGS",
            "android.permission.REQUEST_INSTALL_PACKAGES",
            "android.permission.PACKAGE_USAGE_STATS",
            "android.permission.MANAGE_EXTERNAL_STORAGE",
        ):
            self.assertEqual(AP.classify_platform(perm), "appop", perm)

    def test_unreviewed_platform_permission_stays_unknown(self):
        # A platform-reserved name absent from the reviewed data must stay
        # explicitly unknown instead of inheriting a protection level.
        self.assertEqual(
            AP.classify_platform("android.permission.SOME_FUTURE_PLATFORM_PERM"),
            "platform_unknown",
        )
        self.assertNotIn(
            "privileged",
            AP.classify("android.permission.SOME_FUTURE_PLATFORM_PERM", {}, set(), "com.demo")[0],
        )

    def test_non_platform_names_do_not_classify_as_platform(self):
        self.assertIsNone(AP.classify_platform("com.example.app.PERMISSION"))
        self.assertIsNone(AP.classify_platform("SIMPLE_NAME"))
        self.assertFalse(AP.is_platform("com.example.app.PERMISSION"))
        self.assertTrue(AP.is_platform("android.permission.INTERNET"))

    def test_declared_custom_permissions_use_declared_level(self):
        custom = {
            "com.demo.app.OPEN": "normal",
            "com.demo.app.SIG": "signature",
            "com.demo.app.GATED": "dangerous",
            "com.demo.app.SIGPRIV": "signature|privileged",
        }
        for name, expected in custom.items():
            self.assertEqual(AP.classify(name, custom, set(), "com.demo.app"), (expected, False), name)

    def test_app_declaration_cannot_redefine_a_platform_permission_level(self):
        # The platform owns the android.permission.* namespace: a manifest
        # declaring a platform name with a stronger protectionLevel must not
        # turn a normal-permission guard into a signer-equivalent one.
        custom = {"android.permission.INTERNET": "signature"}
        self.assertEqual(AP.classify("android.permission.INTERNET", custom, set(), "com.demo.app"),
                         ("normal", False))

    def test_declared_custom_permission_without_protection_level_defaults_to_normal(self):
        self.assertEqual(AP.classify("com.demo.app.DEFAULTED", {"com.demo.app.DEFAULTED": ""}, set(), "com.demo.app"),
                         ("normal", False))

    def test_undeclared_app_scoped_custom_permission_is_flagged(self):
        self.assertEqual(AP.classify("com.demo.app.PRIV", {}, set(), "com.demo.app"), ("undeclared_custom", True))
        self.assertEqual(AP.classify("DOTLESS", {}, set(), "com.demo.app"), ("undeclared_custom", True))
        self.assertEqual(AP.classify("com.other.vend.PERM", {}, set(), "com.demo.app"),
                         ("external_permission", False))

    def test_uses_permission_names_stay_external(self):
        self.assertEqual(
            AP.classify("com.other.vend.PERM", {}, {"com.other.vend.PERM"}, "com.demo.app"),
            ("external_uses_permission", False),
        )

    def test_empty_and_blank_names_classify_none(self):
        self.assertEqual(AP.classify(None, {}, set(), "com.demo.app"), (None, False))
        self.assertEqual(AP.classify("   ", {}, set(), "com.demo.app"), (None, False))

    def test_reviewed_data_carries_version_and_provenance(self):
        self.assertRegex(AP.DATA_VERSION, r"^\d{4}\.\d{2}$")
        self.assertIn("source", AP.DATA_PROVENANCE)
        self.assertIn("baseline_api", AP.DATA_PROVENANCE)
        self.assertIn("reviewed", AP.DATA_PROVENANCE)
        # The unknown-name policy is documented so future platform additions
        # are deliberate review events, never silent classification changes.
        self.assertIn("platform_unknown", AP.DATA_PROVENANCE["notes"])

    def test_weak_normal_level_predicate(self):
        self.assertTrue(AP.is_weak_normal_level("normal"))
        self.assertTrue(AP.is_weak_normal_level("NORMAL"))
        for lvl in ("dangerous", "signature", "signature|privileged", "appop", "platform_unknown", None, ""):
            self.assertFalse(AP.is_weak_normal_level(lvl), lvl)


class TestGuardDecisionAgreement(unittest.TestCase):
    """Graph reachability and manifest guard decisions agree for the same input."""

    def setUp(self):
        self.old_cfg = C.CONFIG
        C.load_config()

    def tearDown(self):
        C.CONFIG = self.old_cfg

    _MANIFEST_TMPL = (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.perms">\n'
        '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
        '  {app_perm}'
        '  <application>\n'
        '    <service android:name=".PermService" android:exported="true" android:permission="{perm}"/>\n'
        '  </application>\n'
        '</manifest>\n'
    )

    def _analyse_guarded_service(self, *, perm: str) -> tuple[dict, list]:
        manifest = self._MANIFEST_TMPL.format(perm=perm, app_perm="")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": manifest})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            findings = S.manifest_findings(md, [], None)
            return graph, findings

    def test_each_guard_class_reaches_the_expected_verdict(self):
        cases = {
            # Guard permission -> (expected reachability, expected protection level)
            "android.permission.INTERNET": ("weak_permission_guarded", "normal"),
            "android.permission.CAMERA": ("permission_guarded", "dangerous"),
            "android.permission.SYSTEM_ALERT_WINDOW": ("permission_guarded", "appop"),
            "android.permission.WRITE_SECURE_SETTINGS": ("same_signer", "signature"),
            "android.permission.READ_PRIVILEGED_PHONE_STATE": ("privileged", "signature|privileged"),
            "android.permission.BIND_INPUT_METHOD": ("privileged", "signature|privileged"),
            "android.permission.SOME_FUTURE_PLATFORM_PERM": ("permission_guarded", "platform_unknown"),
            "com.demo.perms.UNDECLARED": ("permission_guarded", "undeclared_custom"),
        }
        for perm, (verdict, level) in cases.items():
            graph, _findings = self._analyse_guarded_service(perm=perm)
            node = graph["components"][0]
            self.assertEqual(node["reachability"], verdict, perm)
            self.assertEqual(node["protection_level"], level, perm)

    def test_normal_platform_guard_never_yields_privileged_reachability(self):
        # Regression shape: the previous mapping sent every unreviewed
        # android.permission.* to a privileged-equivalent verdict, which
        # silenced the weak-guard evidence for auto-granted permissions.
        graph, _findings = self._analyse_guarded_service(perm="android.permission.INTERNET")
        node = graph["components"][0]
        self.assertNotEqual(node["reachability"], "privileged")
        self.assertNotEqual(node["reachability"], "same_signer")
        self.assertEqual(node["reachability"], "weak_permission_guarded")
        self.assertIn("granted automatically", node["reachability_reason"])

    def test_dangerous_guard_preserves_user_grant_context(self):
        graph, _findings = self._analyse_guarded_service(perm="android.permission.CAMERA")
        node = graph["components"][0]
        self.assertEqual(node["reachability"], "permission_guarded")
        # Not signer-equivalent and not "every app": the caller must hold the
        # permission and the user must grant it.
        self.assertNotIn(node["reachability"], ("any_app", "same_signer", "privileged"))
        self.assertIn("user", node["reachability_reason"])
        self.assertIn("must hold", node["reachability_reason"])

    def test_special_app_access_guard_is_user_gated_not_signer_equivalent(self):
        graph, _findings = self._analyse_guarded_service(perm="android.permission.SYSTEM_ALERT_WINDOW")
        node = graph["components"][0]
        self.assertEqual(node["reachability"], "permission_guarded")
        self.assertIn("Settings", node["reachability_reason"])

    def test_weak_platform_guard_fires_visible_manifest_finding(self):
        graph, findings = self._analyse_guarded_service(perm="android.permission.INTERNET")
        weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
        self.assertEqual(len(weak), 1)
        self.assertIn(".PermService", weak[0].evidence)
        self.assertIn("android.permission.INTERNET", weak[0].evidence)
        # The primary unguarded finding stays silent (a permission IS declared)
        # and the strong-guard clean cases stay silent too.
        self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))
        # Graph verdict and manifest finding agree.
        self.assertEqual(graph["components"][0]["reachability"], "weak_permission_guarded")

    def test_strong_and_user_gated_guards_do_not_fire_weak_finding(self):
        for perm in (
            "android.permission.WRITE_SECURE_SETTINGS",
            "android.permission.READ_PRIVILEGED_PHONE_STATE",
            "android.permission.BIND_INPUT_METHOD",
            "android.permission.CAMERA",
            "android.permission.SYSTEM_ALERT_WINDOW",
            "com.demo.perms.UNDECLARED",
        ):
            _graph, findings = self._analyse_guarded_service(perm=perm)
            self.assertFalse(
                any(f.rule_id == "MANIFEST-WEAK-PERM-GUARD" for f in findings),
                perm,
            )
            self.assertFalse(
                any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings),
                perm,
            )

    def test_inherited_app_level_platform_permission_agrees_with_direct(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.inh">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                '  <application android:permission="android.permission.INTERNET">\n'
                '    <service android:name=".InheritedService" android:exported="true"/>\n'
                '    <service android:name=".DirectService" android:exported="true" '
                'android:permission="android.permission.CAMERA"/>\n'
                '  </application>\n'
                '</manifest>\n'
            )})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            by_name = {c["name"]: c for c in graph["components"]}
            # Inherited guard: weak, exactly like a directly declared normal guard.
            self.assertEqual(by_name[".InheritedService"]["reachability"], "weak_permission_guarded")
            self.assertEqual(by_name[".InheritedService"]["protection_level"], "normal")
            self.assertEqual(by_name[".InheritedService"]["inherited_permission"], "android.permission.INTERNET")
            # A direct component permission overrides the inherited one.
            self.assertEqual(by_name[".DirectService"]["reachability"], "permission_guarded")
            self.assertEqual(by_name[".DirectService"]["protection_level"], "dangerous")
            self.assertIsNone(by_name[".DirectService"]["inherited_permission"])

            findings = S.manifest_findings(md, [], None)
            weak = {f.extra.get("component") for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"}
            self.assertEqual(weak, {".InheritedService"})

    def test_provider_normal_direction_reports_weak_guard_in_both_surfaces(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.rw">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                '  <application>\n'
                '    <provider android:name=".SplitProvider" android:authorities="com.demo.rw.p" '
                'android:exported="true" android:readPermission="android.permission.WRITE_SECURE_SETTINGS" '
                'android:writePermission="android.permission.INTERNET"/>\n'
                '  </application>\n'
                '</manifest>\n'
            )})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            node = graph["components"][0]
            # The normal-level write direction leaves the provider weakly guarded.
            self.assertEqual(node["reachability"], "weak_permission_guarded")

            # The manifest surface reports the same weak guard, not a fully
            # unguarded provider: a permission IS declared per direction.
            findings = S.manifest_findings(md, [], None)
            weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
            self.assertEqual(len(weak), 1)
            self.assertEqual(weak[0].severity, "high")
            self.assertIn("android.permission.WRITE_SECURE_SETTINGS", weak[0].evidence)
            self.assertIn("android.permission.INTERNET", weak[0].evidence)
            self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_redeclared_platform_permission_keeps_platform_semantics(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.redecl">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                '  <permission android:name="android.permission.INTERNET" android:protectionLevel="signature"/>\n'
                '  <application>\n'
                '    <service android:name=".GuardedService" android:exported="true" '
                'android:permission="android.permission.INTERNET"/>\n'
                '  </application>\n'
                '</manifest>\n'
            )})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            node = graph["components"][0]
            # The platform's own normal definition wins over the app's
            # signature re-declaration.
            self.assertEqual(node["protection_level"], "normal")
            self.assertEqual(node["reachability"], "weak_permission_guarded")

            findings = S.manifest_findings(md, [], None)
            self.assertTrue(any(f.rule_id == "MANIFEST-WEAK-PERM-GUARD" for f in findings))
            self.assertFalse(any(f.rule_id == "MANIFEST-EXPORTED-NO-PERM" for f in findings))

    def test_custom_permission_named_bind_is_not_a_platform_guard(self):
        # A custom permission whose name merely contains BIND_ is classified
        # by its declared level, never by name spelling: a normal-level
        # custom permission must not reach a privileged verdict.
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.bind">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                '  <permission android:name="com.demo.bind.BIND_WIDGET" android:protectionLevel="normal"/>\n'
                '  <application>\n'
                '    <service android:name=".WidgetService" android:exported="true" '
                'android:permission="com.demo.bind.BIND_WIDGET"/>\n'
                '  </application>\n'
                '</manifest>\n'
            )})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            node = graph["components"][0]
            self.assertEqual(node["protection_level"], "normal")
            self.assertEqual(node["reachability"], "weak_permission_guarded")

    def test_unparseable_custom_protection_level_falls_back_to_normal(self):
        # Android treats an unrecognized protectionLevel value as normal, so
        # a malformed declaration must not be reported as a strong guard.
        for declared, expected in (
            ("privileged", "normal"),
            ("not-a-level", "normal"),
            ("signature|bogus", "normal"),
            ("signature|privileged", "signature|privileged"),
            ("signatureOrSystem", "signature|privileged"),
            ("SIGNATURE", "signature"),
            ("", "normal"),
        ):
            self.assertEqual(
                AP.classify("com.demo.bad.PERM", {"com.demo.bad.PERM": declared}, set(), "com.demo.bad"),
                (expected, False),
                declared,
            )

    def test_custom_permission_guard_semantics_match_graph(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ap = root / "apktool"
            _write_tree(ap, {"AndroidManifest.xml": (
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo.cust">\n'
                '  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>\n'
                '  <permission android:name="com.demo.cust.SIG" android:protectionLevel="signature"/>\n'
                '  <permission android:name="com.demo.cust.OPEN" android:protectionLevel="normal"/>\n'
                '  <application>\n'
                '    <service android:name=".SigService" android:exported="true" '
                'android:permission="com.demo.cust.SIG"/>\n'
                '    <service android:name=".OpenService" android:exported="true" '
                'android:permission="com.demo.cust.OPEN"/>\n'
                '  </application>\n'
                '</manifest>\n'
            )})
            md = S.parse_manifest(ap / "AndroidManifest.xml")
            graph = SG.build_component_graph(md, ap=ap)
            by_name = {c["name"]: c for c in graph["components"]}
            self.assertEqual(by_name[".SigService"]["reachability"], "same_signer")
            self.assertEqual(by_name[".OpenService"]["reachability"], "weak_permission_guarded")

            findings = S.manifest_findings(md, [], None)
            # The declaration-level weakness rule keeps its single finding; the
            # component guarded by the normal-level custom permission is linked
            # by the weak-guard rule, agreeing with the graph verdict above.
            custom = [f for f in findings if f.rule_id == "MANIFEST-CUSTOM-PERM"]
            self.assertEqual(len(custom), 1)
            weak = [f for f in findings if f.rule_id == "MANIFEST-WEAK-PERM-GUARD"]
            self.assertEqual(len(weak), 1)
            self.assertEqual(weak[0].extra.get("component"), ".OpenService")
            self.assertNotIn(".SigService", weak[0].evidence)
