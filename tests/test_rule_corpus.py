"""Positive and negative regression corpora for native, smali, and manifest rules."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
if str(ROOT / "audit") not in sys.path:
    sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C
from lib import rules_code as RC
from lib import rules_manifest as RM
from lib import static as S


def _manifest_xml(
    *,
    package: str = "com.example.test",
    manifest_attrs: str = "",
    manifest_body: str = "",
    app_attrs: str = "",
    app_body: str = "",
    target_sdk: int | None = None,
    min_sdk: int = 24,
) -> str:
    """Build a decoded AndroidManifest.xml snippet for manifest rule corpus tests."""
    sdk_el = ""
    if target_sdk is not None:
        sdk_el = (
            f'<uses-sdk android:minSdkVersion="{min_sdk}" '
            f'android:targetSdkVersion="{target_sdk}"/>'
        )
    extra_mf = f" {manifest_attrs.strip()}" if manifest_attrs.strip() else ""
    extra_app = f" {app_attrs.strip()}" if app_attrs.strip() else ""
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n'
        f'<manifest xmlns:android="http://schemas.android.com/apk/res/android" '
        f'package="{package}"{extra_mf}>\n'
        f"  {sdk_el}\n"
        f"  {manifest_body}\n"
        f"  <application{extra_app}>\n"
        f"    {app_body}\n"
        "  </application>\n"
        "</manifest>\n"
    )


def _eval_manifest_sample(tmp_root: Path, sample: dict) -> set[str]:
    """Run the manifest, netcfg, framework, FileProvider, backup, and signing checks."""
    ap = tmp_root / "apktool"
    ap.mkdir(parents=True, exist_ok=True)
    mf_xml = sample.get("manifest") or _manifest_xml()
    (ap / "AndroidManifest.xml").write_text(mf_xml, encoding="utf-8")

    for rel, content in (sample.get("files") or {}).items():
        target = ap / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            target.write_bytes(content)
        else:
            target.write_text(content, encoding="utf-8")

    java_src: Path | None = None
    if sample.get("java") is not None:
        java_src = tmp_root / "jadx" / "sources"
        java_src.mkdir(parents=True, exist_ok=True)
        if isinstance(sample["java"], str):
            (java_src / "Main.java").write_text(sample["java"], encoding="utf-8")
        else:
            for rel, content in sample["java"].items():
                target = java_src / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content, encoding="utf-8")

    inv = sample.get("inv")
    mf = S.parse_manifest(ap / "AndroidManifest.xml")
    res_dir = ap / "res" if (ap / "res").exists() else ap
    netcfg = S._netcfg_findings(res_dir)
    findings = S.manifest_findings(mf, netcfg, java_src, inv=inv)

    framework_finding = S._framework_finding(S.detect_framework(ap))
    if framework_finding:
        findings.append(framework_finding)
    paths_finding = S._paths_finding(ap, mf)
    if paths_finding:
        findings.append(paths_finding)
    backup_finding = S._backup_rules_finding(ap, mf)
    if backup_finding:
        findings.append(backup_finding)
    if inv is not None:
        signing_finding = S._signing_scheme_finding(inv)
        if signing_finding:
            findings.append(signing_finding)

    return {f.rule_id for f in findings}


class TestNativeRuleCorpus(unittest.TestCase):
    """Per-rule positive/negative samples for native shared-library (.so) rules."""

    # rule_id -> (must match, must not match)
    # Every string sample must be >= 8 printable ASCII chars so _ascii_strings extracts it.
    CORPUS = {
        "NATIVE-CLEARTEXT": (
            [
                "http://api.example.org/v1/login",
                "ws://stream.example.net/events",
            ],
            [
                "https://api.example.org/v1/login",
                "http://localhost:8080/health",
                "http://schemas.android.com/apk/res/android",
            ],
        ),
        "NATIVE-SECRET": (
            [
                "AKIAIOSFODNN7EXAMPLE",
                "api_key=ABCDEFGHIJKLMNOP1234",
            ],
            [
                "api_key=placeholder",
                "harmless native configuration string",
            ],
        ),
        "NATIVE-CRYPTO-ECB": (
            [
                "AES/ECB/PKCS5Padding",
                "EVP_aes_256_ecb",
            ],
            [
                "AES/GCM/NoPadding",
                "EVP_aes_256_gcm",
            ],
        ),
        "NATIVE-CRYPTO-WEAK": (
            [
                "cipher_init: RC4",
                "DES_ecb_encrypt",
            ],
            [
                "cipher_init: AES-256-GCM",
                "EVP_aes_256_gcm",
            ],
        ),
        "NATIVE-CRYPTO-STATIC-IV": (
            [
                "static_iv=MDEyMzQ1Njc4OWFiY2RlZg==",
                "fixed_iv: ABCDEFGHIJKLMNOPQRSTUVWXYZ01",
            ],
            [
                "random_iv_from_getrandom",
                "static_iv=short",
            ],
        ),
        "NATIVE-CLEARTEXT-IP": (
            [
                "http://192.168.1.50:8080/api",
                "ws://10.1.2.3/feed",
            ],
            [
                "https://192.168.1.50:8080/api",
                "http://127.0.0.1:8080/local",
                "http://10.0.2.2:8080/bridge",
            ],
        ),
        "NATIVE-CERT-PINNING": (
            [
                "enable ssl_pinning check",
                "public_key_pin verifier",
            ],
            [
                "tls_handshake_complete",
                "certificate_chain_ignored",
            ],
        ),
        "NATIVE-KEYSTORE": (
            [
                "init AndroidKeyStore provider",
                "load libkeystore-engine",
            ],
            [
                "plain_file_key_storage",
                "soft_crypto_module",
            ],
        ),
    }

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"report": {"evidence_locations": 20}}
        self.td = tempfile.TemporaryDirectory()
        self.lib_dir = Path(self.td.name) / "apktool" / "lib"
        (self.lib_dir / "arm64-v8a").mkdir(parents=True)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _ids(self, text: str) -> set[str]:
        so_path = self.lib_dir / "arm64-v8a" / "libsample.so"
        payload = b"\x7fELF\x02\x01\x01\x00\x00" + text.encode("ascii") + b"\x00"
        so_path.write_bytes(payload)
        return {f.rule_id for f in S.scan_native(self.lib_dir)}

    def test_native_corpus_covers_all_rules(self):
        expected = {r["id"] for r in RC.NATIVE_RULES}
        self.assertEqual(set(self.CORPUS.keys()), expected)

    def test_native_samples_have_extractable_length(self):
        for rule_id, (positives, negatives) in self.CORPUS.items():
            for sample in positives + negatives:
                self.assertGreaterEqual(
                    len(sample), 8,
                    f"{rule_id} native sample too short for _ascii_strings: {sample!r}",
                )

    def test_native_positive_samples_fire(self):
        for rule_id, (positives, _) in self.CORPUS.items():
            for sample in positives:
                with self.subTest(rule_id=rule_id, sample=sample):
                    self.assertIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} did not fire on: {sample!r}",
                    )

    def test_native_negative_samples_stay_silent(self):
        for rule_id, (_, negatives) in self.CORPUS.items():
            for sample in negatives:
                with self.subTest(rule_id=rule_id, sample=sample):
                    self.assertNotIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} false positive on: {sample!r}",
                    )


class TestSmaliRuleCorpus(unittest.TestCase):
    """Per-rule positive/negative samples for smali fallback rules."""

    # rule_id -> (must match, must not match)
    CORPUS = {
        "NET-CLEARTEXT": (
            [
                'const-string v0, "http://api.example.org/v1/login"',
                'const-string v1, "ws://socket.example.net/stream"',
            ],
            [
                'const-string v0, "https://api.example.org/v1/login"',
                'const-string v1, "http://localhost:8080/health"',
                'const-string v2, "http://schemas.android.com/apk/res/android"',
            ],
        ),
        "CRYPTO-ECB": (
            [
                'const-string v0, "AES/ECB/PKCS5Padding"',
                'const-string v0, "DES/ECB"',
            ],
            [
                'const-string v0, "AES/GCM/NoPadding"',
            ],
        ),
        "CRYPTO-LEGACY": (
            [
                'const-string v0, "MD5"',
                'const-string v0, "SHA-1"',
            ],
            [
                'const-string v0, "SHA-256"',
                'const-string v0, "SHA-512"',
            ],
        ),
        "CRYPTO-WEAK-CIPHER": (
            [
                (
                    'const-string v0, "DES"\n'
                    'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'
                ),
                (
                    'const-string v0, "RC4"\n'
                    'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'
                ),
            ],
            [
                (
                    'const-string v0, "AES/GCM/NoPadding"\n'
                    'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'
                ),
                'const-string v0, "DES"',
            ],
        ),
        "IPC-EXEC": (
            [
                'invoke-virtual {v0, v1}, Ljava/lang/Runtime;->exec(Ljava/lang/String;)Ljava/lang/Process;',
                'invoke-virtual {v0}, Ljava/lang/ProcessBuilder;->start()Ljava/lang/Process;',
            ],
            [
                'invoke-static {v0, v1}, Landroid/util/Log;->i(Ljava/lang/String;Ljava/lang/String;)I',
            ],
        ),
        "STORE-EXTERNAL": (
            [
                'invoke-static {}, Landroid/os/Environment;->getExternalStorageDirectory()Ljava/io/File;',
            ],
            [
                'invoke-virtual {p0}, Landroid/content/Context;->getFilesDir()Ljava/io/File;',
            ],
        ),
        "CODE-DESERIALIZE": (
            [
                'invoke-virtual {v0}, Ljava/io/ObjectInputStream;->readObject()Ljava/lang/Object;',
            ],
            [
                'invoke-virtual {v0}, Landroid/util/JsonReader;->beginObject()V',
            ],
        ),
        "PRIV-DEVICE-ID": (
            [
                'invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getImei()Ljava/lang/String;',
                'invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getDeviceId()Ljava/lang/String;',
            ],
            [
                'invoke-static {}, Ljava/util/UUID;->randomUUID()Ljava/util/UUID;',
            ],
        ),
        "PRIV-SMS": (
            [
                'const-string v0, "content://sms/inbox"',
                (
                    'invoke-virtual/range {v0 .. v5}, Landroid/telephony/SmsManager;->'
                    'sendTextMessage(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;'
                    'Landroid/app/PendingIntent;Landroid/app/PendingIntent;)V'
                ),
            ],
            [
                'const-string v0, "content://com.example.app.provider/messages"',
            ],
        ),
        "PRIV-LOCATION": (
            [
                (
                    'invoke-virtual {v0, v1}, Landroid/location/LocationManager;->'
                    'getLastKnownLocation(Ljava/lang/String;)Landroid/location/Location;'
                ),
            ],
            [
                'invoke-virtual {v0}, Landroid/location/LocationManager;->isLocationEnabled()Z',
            ],
        ),
        "PLAT-OVERLAY-WINDOW": (
            [
                'sget v0, Landroid/view/WindowManager$LayoutParams;->TYPE_APPLICATION_OVERLAY:I',
            ],
            [
                'sget v0, Landroid/view/WindowManager$LayoutParams;->TYPE_APPLICATION:I',
            ],
        ),
        "NET-CERT-PINNING": (
            [
                'new-instance v0, Lokhttp3/CertificatePinner$Builder;',
            ],
            [
                'new-instance v0, Lokhttp3/OkHttpClient$Builder;',
            ],
        ),
        "PRIV-BROADCAST": (
            [
                'invoke-virtual {p0, v0}, Landroid/content/Context;->sendBroadcast(Landroid/content/Intent;)V',
            ],
            [
                'invoke-virtual {p0, v0}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V',
            ],
        ),
    }

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}
        self.td = tempfile.TemporaryDirectory()
        self.smali_dir = Path(self.td.name) / "smali"
        (self.smali_dir / "com" / "example" / "app").mkdir(parents=True)

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _ids(self, text: str) -> set[str]:
        target = self.smali_dir / "com" / "example" / "app" / "Sample.smali"
        body = (
            ".class public Lcom/example/app/Sample;\n"
            ".super Ljava/lang/Object;\n"
            ".method public run()V\n"
            f"{text}\n"
            "    return-void\n"
            ".end method\n"
        )
        target.write_text(body, encoding="utf-8")
        return {
            f.rule_id
            for f in S.scan_smali(self.smali_dir, app_package="com.example.app")
        }

    def test_smali_corpus_covers_all_rules(self):
        expected = {r["id"] for r in RC.SMALI_RULES}
        self.assertEqual(set(self.CORPUS.keys()), expected)

    def test_smali_positive_samples_fire(self):
        for rule_id, (positives, _) in self.CORPUS.items():
            for sample in positives:
                with self.subTest(rule_id=rule_id, sample=sample):
                    self.assertIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} did not fire on: {sample!r}",
                    )

    def test_smali_negative_samples_stay_silent(self):
        for rule_id, (_, negatives) in self.CORPUS.items():
            for sample in negatives:
                with self.subTest(rule_id=rule_id, sample=sample):
                    self.assertNotIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} false positive on: {sample!r}",
                    )


class TestManifestRuleCorpus(unittest.TestCase):
    """Per-rule positive/negative samples for manifest, resource, and signing rules."""

    # rule_id -> (must fire, must stay silent)
    CORPUS = {
        "MANIFEST-DEBUGGABLE": (
            [{"manifest": _manifest_xml(app_attrs='android:debuggable="true"')}],
            [{"manifest": _manifest_xml(app_attrs='android:debuggable="false"')}],
        ),
        "MANIFEST-ALLOWBACKUP": (
            [{"manifest": _manifest_xml(app_attrs='android:allowBackup="true"')}],
            [{"manifest": _manifest_xml(app_attrs='android:allowBackup="false"')}],
        ),
        "MANIFEST-CLEARTEXT": (
            [{"manifest": _manifest_xml(app_attrs='android:usesCleartextTraffic="true"')}],
            [{"manifest": _manifest_xml(app_attrs='android:usesCleartextTraffic="false"')}],
        ),
        "MANIFEST-EXPORTED-NO-PERM": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body='<service android:name=".SyncService" android:exported="true"/>'
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".SyncService" android:exported="true" '
                            'android:permission="com.example.test.PERM"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".MainActivity" android:exported="true">'
                            '<intent-filter>'
                            '<action android:name="android.intent.action.MAIN"/>'
                            '<category android:name="android.intent.category.LAUNCHER"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
            ],
        ),
        "MANIFEST-EXPORTED-COMPONENTS": (
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body='<activity android:name=".DeepActivity" android:exported="true"/>',
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body='<activity android:name=".InternalActivity" android:exported="false"/>',
                    )
                },
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".ImplicitActivity">'
                            '<intent-filter>'
                            '<action android:name="android.intent.action.VIEW"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    )
                },
            ],
        ),
        "MANIFEST-DEEPLINK": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".LinkActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.DEFAULT"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="myapp" android:host="open"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".LinkActivity" android:exported="false">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<data android:scheme="myapp" android:host="open"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
            ],
        ),
        "MANIFEST-TASKAFFINITY": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".AuthActivity" '
                            'android:launchMode="singleTask" '
                            'android:taskAffinity="com.other.task"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body='<activity android:name=".ReparentActivity" android:allowTaskReparenting="true"/>'
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body='<activity android:name=".AuthActivity" android:launchMode="singleTask"/>'
                    )
                },
            ],
        ),
        "MANIFEST-CUSTOM-PERM": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<permission android:name="com.example.test.OPEN_PERM" '
                            'android:protectionLevel="normal"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<permission android:name="com.example.test.PRIV_PERM" '
                            'android:protectionLevel="signature"/>'
                        )
                    )
                },
            ],
        ),
        "MANIFEST-NETSEC-CFG": (
            [
                {
                    "manifest": _manifest_xml(
                        app_attrs='android:networkSecurityConfig="@xml/network_security_config"'
                    ),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            '<base-config cleartextTrafficPermitted="true"/>'
                            "</network-security-config>"
                        )
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_attrs='android:networkSecurityConfig="@xml/network_security_config"'
                    ),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            '<base-config cleartextTrafficPermitted="false">'
                            '<trust-anchors><certificates src="system"/></trust-anchors>'
                            "</base-config>"
                            "</network-security-config>"
                        )
                    },
                },
            ],
        ),
        "MANIFEST-NO-PINNING": (
            [
                {
                    "manifest": _manifest_xml(),
                    "java": "package com.example.test; class Net { void open() {} }",
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "java": "package com.example.test; class Net { void open() {} }",
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            "<domain-config>"
                            "<domain>api.example.com</domain>"
                            '<pin-set expiration="2028-01-01">'
                            '<pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>'
                            '<pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>'
                            "</pin-set>"
                            "</domain-config>"
                            "</network-security-config>"
                        )
                    },
                },
                {
                    "manifest": _manifest_xml(),
                    "java": (
                        "package com.example.test;\n"
                        "class Net { CertificatePinner p = new CertificatePinner.Builder().build(); }"
                    ),
                },
            ],
        ),
        "MANIFEST-FLAG-SECURE": (
            [
                {
                    "manifest": _manifest_xml(),
                    "java": "package com.example.test; class MainActivity { void onCreate() {} }",
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "java": (
                        "package com.example.test;\n"
                        "class MainActivity { void onCreate() { "
                        "getWindow().setFlags(WindowManager.LayoutParams.FLAG_SECURE, "
                        "WindowManager.LayoutParams.FLAG_SECURE); } }"
                    ),
                },
            ],
        ),
        "MANIFEST-SDK": (
            [{"manifest": _manifest_xml(target_sdk=30)}],
            [{"manifest": _manifest_xml(target_sdk=34)}],
        ),
        "MANIFEST-EXPORTED-PROVIDER-PATH": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<provider android:name=".DocProvider" '
                            'android:authorities="com.example.test.docs" '
                            'android:exported="true" '
                            'android:grantUriPermissions="true"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<provider android:name=".DocProvider" '
                            'android:authorities="com.example.test.docs" '
                            'android:exported="false" '
                            'android:grantUriPermissions="true"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<provider android:name=".DocProvider" '
                            'android:authorities="com.example.test.docs" '
                            'android:exported="true" '
                            'android:grantUriPermissions="true" '
                            'android:permission="com.example.test.PERM"/>'
                        )
                    )
                },
            ],
        ),
        "MANIFEST-DANGEROUS-PERMS": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.SEND_SMS"/>'
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.INTERNET"/>'
                    )
                },
            ],
        ),
        "MANIFEST-APP-VISIBILITY": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>'
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.INTERNET"/>'
                    )
                },
            ],
        ),
        "MANIFEST-EXPLICIT-EXPORT": (
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".DeepActivity">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".DeepActivity" android:exported="false">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    )
                },
            ],
        ),
        "MANIFEST-LEGACY-STORAGE": (
            [{"manifest": _manifest_xml(app_attrs='android:requestLegacyExternalStorage="true"')}],
            [{"manifest": _manifest_xml(app_attrs='android:requestLegacyExternalStorage="false"')}],
        ),
        "MANIFEST-FRAMEWORK": (
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {"assets/flutter_assets/kernel_blob.bin": b"dart-kernel"},
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {"lib/arm64-v8a/libcustom.so": b"\x7fELF"},
                },
            ],
        ),
        "MANIFEST-FILEPROVIDER-PATHS": (
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/file_paths.xml": '<paths><root-path name="all" path="/"/></paths>'
                    },
                },
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/file_paths.xml": '<paths><files-path name="up" path="../escape"/></paths>'
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/file_paths.xml": '<paths><files-path name="docs" path="docs/"/></paths>'
                    },
                },
            ],
        ),
        "MANIFEST-ACCESSIBILITY-SERVICE": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".ReaderService" '
                            'android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" '
                            'android:exported="true"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".WorkerService" '
                            'android:permission="com.example.test.PRIV" '
                            'android:exported="false"/>'
                        )
                    )
                },
            ],
        ),
        "MANIFEST-PINNING": (
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            "<domain-config>"
                            "<domain>api.example.com</domain>"
                            '<pin-set expiration="2028-01-01">'
                            '<pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>'
                            '<pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>'
                            "</pin-set>"
                            "</domain-config>"
                            "</network-security-config>"
                        )
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            '<base-config cleartextTrafficPermitted="false"/>'
                            "</network-security-config>"
                        )
                    },
                },
            ],
        ),
        "MANIFEST-V1-ONLY-SIGNING": (
            [
                {
                    "manifest": _manifest_xml(),
                    "inv": {"cert": {"v1_only": True, "schemes": ["v1"]}},
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "inv": {"cert": {"v1_only": False, "schemes": ["v1", "v2", "v3"]}},
                },
            ],
        ),
        "MANIFEST-SIGNING-MODERN": (
            [
                {
                    "manifest": _manifest_xml(),
                    "inv": {"cert": {"v1_only": False, "schemes": ["v1", "v2", "v3"]}},
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "inv": {"cert": {"v1_only": True, "schemes": ["v1"]}},
                },
            ],
        ),
        "MANIFEST-AUTOVERIFY": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".WebLink" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<data android:scheme="https" android:host="app.example.com"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".WebLink" android:exported="true">'
                            '<intent-filter android:autoVerify="true">'
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<data android:scheme="https" android:host="app.example.com"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
            ],
        ),
        "MANIFEST-BACKUP-RULES": (
            [
                {
                    "manifest": _manifest_xml(
                        app_attrs='android:allowBackup="true" android:fullBackupContent="@xml/backup_rules"'
                    ),
                    "files": {
                        "res/xml/backup_rules.xml": (
                            "<full-backup-content>"
                            '<exclude domain="sharedpref" path="tokens.xml"/>'
                            "</full-backup-content>"
                        )
                    },
                },
            ],
            [
                {"manifest": _manifest_xml(app_attrs='android:allowBackup="false"')},
            ],
        ),
        "MANIFEST-SHARED-USER-ID": (
            [{"manifest": _manifest_xml(manifest_attrs='android:sharedUserId="com.example.shared"')}],
            [{"manifest": _manifest_xml()}],
        ),
        "NET-PIN-STRENGTH": (
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            "<domain-config>"
                            "<domain>api.example.com</domain>"
                            "<pin-set>"
                            '<pin digest="SHA-1">47DEQpj8HBSa+/TImW+5JCeuQeR=</pin>'
                            "</pin-set>"
                            "</domain-config>"
                            "</network-security-config>"
                        )
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            "<domain-config>"
                            "<domain>api.example.com</domain>"
                            '<pin-set expiration="2028-01-01">'
                            '<pin digest="SHA-256">47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=</pin>'
                            '<pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>'
                            "</pin-set>"
                            "</domain-config>"
                            "</network-security-config>"
                        )
                    },
                },
            ],
        ),
        "MANIFEST-INSTALL-PACKAGES": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES"/>'
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<uses-permission android:name="android.permission.INTERNET"/>'
                    )
                },
            ],
        ),
    }

    def setUp(self):
        self.old_config = C.CONFIG
        C.CONFIG = {"scan": {"skip_thirdparty_paths": []}}

    def tearDown(self):
        C.CONFIG = self.old_config

    def _ids(self, sample: dict) -> set[str]:
        with tempfile.TemporaryDirectory() as td:
            return _eval_manifest_sample(Path(td), sample)

    def test_manifest_corpus_covers_all_rules(self):
        expected = set(RM.MANIFEST_RULES.keys())
        self.assertEqual(set(self.CORPUS.keys()), expected)

    def test_manifest_positive_samples_fire(self):
        for rule_id, (positives, _) in self.CORPUS.items():
            for idx, sample in enumerate(positives):
                with self.subTest(rule_id=rule_id, idx=idx):
                    self.assertIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} did not fire on positive sample #{idx}",
                    )

    def test_manifest_negative_samples_stay_silent(self):
        for rule_id, (_, negatives) in self.CORPUS.items():
            for idx, sample in enumerate(negatives):
                with self.subTest(rule_id=rule_id, idx=idx):
                    self.assertNotIn(
                        rule_id,
                        self._ids(sample),
                        f"{rule_id} false positive on negative sample #{idx}",
                    )
