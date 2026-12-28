"""Positive and negative regression corpora for native, smali, and manifest rules."""
from __future__ import annotations

import struct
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
    findings.extend(S.graph_findings(mf, ap=ap, java_src=java_src))

    if java_src is not None:
        component_graph = S.build_component_graph(mf, ap=ap, java_src=java_src)
        flows_model = S.build_focused_flows(
            java_src,
            app_package=str(mf.get("package_attr") or ""),
            component_graph=component_graph,
        )
        findings.extend(S.flow_findings(flows_model))

    return {f.rule_id for f in findings}


def _corpus_elf(
    *,
    e_type: int = 3,
    has_pt_interp: bool = False,
    exec_stack: bool = False,
    has_relro: bool = True,
    bind_now: bool = True,
    df_1_pie: bool = False,
    has_textrel: bool = False,
    rpath: str = "",
    runpath: str = "",
    dynsyms: tuple[tuple[str, bool], ...] = (("__stack_chk_fail", False),),
    symtab_symbols: tuple[tuple[str, bool], ...] | None = None,
) -> bytes:
    """Build a minimal valid 64-bit little-endian ELF binary for native corpus checks."""
    ehsize, phent, shent = 64, 56, 64
    shstr_names = [b"", b".shstrtab", b".dynstr", b".dynsym", b".dynamic"]
    if symtab_symbols is not None:
        shstr_names.extend([b".strtab", b".symtab"])
    shstrtab = bytearray()
    shstr_offs = {}
    for nm in shstr_names:
        shstr_offs[nm] = len(shstrtab)
        shstrtab.extend(nm + b"\x00")

    dynstr = bytearray(b"\x00")
    dyn_ents: list[tuple[int, str, bool]] = [(0, "", False)]
    for sym_name, exported in dynsyms:
        off = len(dynstr)
        dynstr.extend(sym_name.encode("utf-8") + b"\x00")
        dyn_ents.append((off, sym_name, exported))

    def _add_dynstr(val: str) -> int:
        off = len(dynstr)
        dynstr.extend(val.encode("utf-8") + b"\x00")
        return off

    rpath_off = _add_dynstr(rpath) if rpath else 0
    runpath_off = _add_dynstr(runpath) if runpath else 0

    dynsym_bytes = bytearray()
    for off, _nm, exp in dyn_ents:
        info = (1 << 4) | 2 if off else 0
        shndx = 1 if (off and exp) else 0
        dynsym_bytes.extend(struct.pack("<IBBHQQ", off, info, 0, shndx, 0x1000 if shndx else 0, 16 if shndx else 0))

    symtab_bytes = bytearray()
    strtab_bytes = bytearray(b"\x00")
    if symtab_symbols is not None:
        symtab_bytes.extend(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
        for sym_name, exp in symtab_symbols:
            off = len(strtab_bytes)
            strtab_bytes.extend(sym_name.encode("utf-8") + b"\x00")
            info = (1 << 4) | 2
            shndx = 1 if exp else 0
            symtab_bytes.extend(struct.pack("<IBBHQQ", off, info, 0, shndx, 0x2000 if shndx else 0, 8 if shndx else 0))

    phdrs_count = 3 + int(has_pt_interp) + int(has_relro)
    cursor = ehsize + phdrs_count * phent

    shstr_off = cursor
    cursor += len(shstrtab)
    dynstr_off = cursor
    cursor += len(dynstr)
    dynsym_off = cursor
    cursor += len(dynsym_bytes)

    dyn_items: list[tuple[int, int]] = [(5, dynstr_off), (10, len(dynstr)), (6, dynsym_off), (11, 24)]
    if rpath:
        dyn_items.append((15, rpath_off))
    if runpath:
        dyn_items.append((29, runpath_off))
    if has_textrel:
        dyn_items.append((22, 0))
    flags = 0x8 if bind_now else 0
    if has_textrel:
        flags |= 0x4
    if flags:
        dyn_items.append((30, flags))
    flags_1 = (0x1 if bind_now else 0) | (0x08000000 if df_1_pie else 0)
    if flags_1:
        dyn_items.append((0x6FFFFFFB, flags_1))
    if bind_now:
        dyn_items.append((24, 0))
    dyn_items.append((0, 0))
    dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_items)
    dyn_off = cursor
    cursor += len(dyn_bytes)

    strtab_off = symtab_off = 0
    if symtab_symbols is not None:
        strtab_off = cursor
        cursor += len(strtab_bytes)
        symtab_off = cursor
        cursor += len(symtab_bytes)

    sh_off = cursor
    sh_list: list[bytes] = [struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)]
    sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".shstrtab"], 3, 0, shstr_off, shstr_off, len(shstrtab), 0, 0, 1, 0))
    sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".dynstr"], 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0))
    sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".dynsym"], 11, 2, dynsym_off, dynsym_off, len(dynsym_bytes), 2, 1, 8, 24))
    sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".dynamic"], 6, 3, dyn_off, dyn_off, len(dyn_bytes), 2, 0, 8, 16))
    if symtab_symbols is not None:
        sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".strtab"], 3, 0, strtab_off, strtab_off, len(strtab_bytes), 0, 0, 1, 0))
        sh_list.append(struct.pack("<IIQQQQIIQQ", shstr_offs[b".symtab"], 2, 0, symtab_off, symtab_off, len(symtab_bytes), 5, 1, 8, 24))
    total_size = sh_off + len(sh_list) * shent

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", e_type, 183, 1, 0, ehsize, sh_off, 0, ehsize, phent, phdrs_count, shent, len(sh_list), 1)
    phdrs = [
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_size, total_size, 0x1000),
        struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8),
        struct.pack("<IIQQQQQQ", 0x6474E551, 7 if exec_stack else 6, 0, 0, 0, 0, 0, 16),
    ]
    if has_pt_interp:
        phdrs.append(struct.pack("<IIQQQQQQ", 3, 4, 0, 0, 0, 1, 1, 1))
    if has_relro:
        phdrs.append(struct.pack("<IIQQQQQQ", 0x6474E552, 4, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 1))

    out = bytearray(ehdr)
    for p in phdrs:
        out.extend(p)
    out.extend(shstrtab)
    out.extend(dynstr)
    out.extend(dynsym_bytes)
    out.extend(dyn_bytes)
    if symtab_symbols is not None:
        out.extend(strtab_bytes)
        out.extend(symtab_bytes)
    for sh in sh_list:
        out.extend(sh)
    return bytes(out)


class TestNativeRuleCorpus(unittest.TestCase):
    """Per-rule positive/negative samples for native shared-library (.so) rules."""

    # rule_id -> (must match, must not match)
    # String samples must be >= 8 printable ASCII chars so _ascii_strings extracts them;
    # ELF structural samples are constructed as complete valid ELF binaries via _corpus_elf.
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
                "http://json-schema.org/draft-07/schema",
                "http://example.com/docs/spec",
                "http://schemas.xmlsoap.org/soap/envelope",
                "http://www.springframework.org/schema/beans",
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
        "NATIVE-HARDENING-NO-PIE": (
            [
                _corpus_elf(e_type=2, has_pt_interp=True),
                _corpus_elf(e_type=3, has_pt_interp=False, has_textrel=True),
            ],
            [
                _corpus_elf(e_type=3, has_pt_interp=False, has_textrel=False),
                _corpus_elf(e_type=3, has_pt_interp=True, df_1_pie=True),
            ],
        ),
        "NATIVE-HARDENING-EXEC-STACK": (
            [_corpus_elf(exec_stack=True)],
            [_corpus_elf(exec_stack=False)],
        ),
        "NATIVE-HARDENING-NO-RELRO": (
            [_corpus_elf(has_relro=False)],
            [_corpus_elf(has_relro=True)],
        ),
        "NATIVE-HARDENING-NO-BIND-NOW": (
            [_corpus_elf(has_relro=True, bind_now=False)],
            [_corpus_elf(has_relro=True, bind_now=True)],
        ),
        "NATIVE-HARDENING-NO-CANARY": (
            [_corpus_elf(dynsyms=(("helper", True),))],
            [_corpus_elf(dynsyms=(("__stack_chk_fail", False),))],
        ),
        "NATIVE-HARDENING-NO-FORTIFY": (
            [
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("strcpy", False), ("memcpy", False))),
                # Mixed library: one imported fortified variant does not clear
                # the unfortified import of a different function.
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("sprintf", False), ("__strcpy_chk", False))),
                # A defined/exported *_chk symbol alone proves nothing about
                # imports and must not clear the unfortified call.
                _corpus_elf(
                    dynsyms=(("__stack_chk_fail", False), ("strcpy", False)),
                    symtab_symbols=(("my_custom_chk", True),),
                ),
            ],
            [
                # Fully fortified import set: no unfortified imports at all.
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("__strcpy_chk", False), ("__memcpy_chk", False))),
                # Per-function pairing: each unfortified import ships its own
                # imported fortified counterpart (the toolchain emits both when
                # some call sites cannot be bounded).
                _corpus_elf(dynsyms=(
                    ("__stack_chk_fail", False),
                    ("strcpy", False), ("__strcpy_chk", False),
                    ("memcpy", False), ("__memcpy_chk", False),
                )),
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("helper", True))),
            ],
        ),
        "NATIVE-HARDENING-RPATH": (
            [
                _corpus_elf(rpath="/data/local/tmp/native"),
                _corpus_elf(runpath="/home/builder/out"),
            ],
            [_corpus_elf()],
        ),
        "NATIVE-HARDENING-NOT-STRIPPED": (
            [_corpus_elf(symtab_symbols=(("internal_verify", True),))],
            [_corpus_elf(symtab_symbols=None)],
        ),
        "NATIVE-JNI-EXPORT": (
            [
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("Java_com_example_App_init", True))),
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("JNI_OnLoad", True))),
            ],
            [
                _corpus_elf(dynsyms=(("__stack_chk_fail", False), ("native_internal", True))),
                "Java_com_example_string_blob_only",
            ],
        ),
        "NET-WEAK-CIPHER-SUITE": (
            [
                "TLS_RSA_WITH_RC4_128_MD5",
                "SSL_RC4_MD5",
                "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
                "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
                "ALL:RC4-MD5",
                "DES-CBC3-SHA",
                "EXP-RC4-MD5",
                "NULL-SHA256",
            ],
            [
                "TLS_AES_256_GCM_SHA384",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "AES-256-GCM",
                "NULL-pointer",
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

    def _ids(self, sample: str | bytes) -> set[str]:
        so_path = self.lib_dir / "arm64-v8a" / "libsample.so"
        if isinstance(sample, bytes):
            payload = sample
        else:
            payload = b"\x7fELF\x02\x01\x01\x00\x00" + sample.encode("ascii") + b"\x00"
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
                (
                    'const-string v0, "AES"\n'
                    'invoke-static {v0}, Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;'
                ),
            ],
            [
                'const-string v0, "AES/GCM/NoPadding"',
                'const-string v0, "AES"',
            ],
        ),
        "CRYPTO-LEGACY": (
            [
                'const-string v0, "MD5"',
                'const-string v0, "SHA-1"',
                'const-string v0, "HmacMD5"',
                'const-string v0, "SHA1withRSA"',
            ],
            [
                'const-string v0, "SHA-256"',
                'const-string v0, "SHA-512"',
                'const-string v0, "HmacSHA256"',
                'const-string v0, "SHA256withRSA"',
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
                (
                    'new-instance v0, Lokhttp3/CertificatePinner$Builder;\n'
                    'const-string v1, "api.example.com"\n'
                    'const-string v2, "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="\n'
                    'invoke-virtual {v0, v1, v2}, Lokhttp3/CertificatePinner$Builder;->add(Ljava/lang/String;Ljava/lang/String;)Lokhttp3/CertificatePinner$Builder;'
                ),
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
        "NET-WEAK-CIPHER-SUITE": (
            [
                'const-string v0, "TLS_RSA_WITH_RC4_128_MD5"',
                'const-string v0, "SSL_NULL_WITH_NULL_NULL"',
                'const-string v0, "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA"',
            ],
            [
                'const-string v0, "TLS_AES_256_GCM_SHA384"',
                'const-string v0, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"',
            ],
        ),
        "WEB-SSL-ERROR": (
            [
                '    invoke-virtual {p2}, Landroid/webkit/SslErrorHandler;->proceed()V',
            ],
            [
                '    invoke-virtual {p2}, Landroid/webkit/SslErrorHandler;->cancel()V',
            ],
        ),
        "NET-TRUST-ALL": (
            [
                '.class Lcom/example/app/TrustAll;\n.super Ljava/lang/Object;\n.implements Ljavax/net/ssl/X509TrustManager;\n.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V\n    .locals 0\n    return-void\n.end method',
            ],
            [
                '.class Lcom/example/app/StrictTrust;\n.super Ljava/lang/Object;\n.implements Ljavax/net/ssl/X509TrustManager;\n.method public checkServerTrusted([Ljava/security/cert/X509Certificate;Ljava/lang/String;)V\n    .locals 1\n    new-instance v0, Ljava/security/cert/CertificateException;\n    throw v0\n.end method',
            ],
        ),
        "NET-HOSTNAME": (
            [
                '.class Lcom/example/app/AllowHost;\n.super Ljava/lang/Object;\n.implements Ljavax/net/ssl/HostnameVerifier;\n.method public verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z\n    .locals 1\n    const/4 v0, 0x1\n    return v0\n.end method',
                '    sget-object v0, Lorg/apache/http/conn/ssl/SSLSocketFactory;->ALLOW_ALL_HOSTNAME_VERIFIER:Lorg/apache/http/conn/ssl/X509HostnameVerifier;',
            ],
            [
                '.class Lcom/example/app/StrictHost;\n.super Ljava/lang/Object;\n.implements Ljavax/net/ssl/HostnameVerifier;\n.method public verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z\n    .locals 1\n    const/4 v0, 0x0\n    return v0\n.end method',
            ],
        ),
        "NET-SSLSOCKET-NO-HOSTNAME": (
            [
                '    invoke-virtual {v0, v1, v2}, Ljavax/net/ssl/SSLSocketFactory;->createSocket(Ljava/lang/String;I)Ljava/net/Socket;',
            ],
            [
                '    invoke-virtual {v0, v1, v2}, Ljavax/net/ssl/SSLSocketFactory;->createSocket(Ljava/lang/String;I)Ljava/net/Socket;\n    invoke-interface {v3, v1, v4}, Ljavax/net/ssl/HostnameVerifier;->verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z',
            ],
        ),
        "WEB-JS-BRIDGE": (
            [
                '    invoke-virtual {p1, v0, v1}, Landroid/webkit/WebView;->addJavascriptInterface(Ljava/lang/Object;Ljava/lang/String;)V',
            ],
            [
                '    invoke-virtual {p1, v1}, Landroid/webkit/WebView;->removeJavascriptInterface(Ljava/lang/String;)V',
            ],
        ),
        "WEB-JS-ENABLED": (
            [
                '    const/4 v1, 0x1\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
                # /range register-list form: the flag is the last range member
                '    const/4 v1, 0x1\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v1 .. v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
            ],
            [
                '    const/4 v1, 0x0\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
                '    const/4 v1, 0x0\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
                # the tracked register is NOT the list's last member here
                '    const/4 v1, 0x1\n    invoke-virtual/range {v1 .. v3}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V',
            ],
        ),
        "WEB-FILE-ACCESS": (
            [
                '    const/4 v1, 0x1\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs(Z)V',
            ],
            [
                '    const/4 v1, 0x0\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x0\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v1 .. v4}, Landroid/webkit/WebSettings;->setAllowFileAccessFromFileURLs(Z)V',
            ],
        ),
        "WEB-UNIVERSAL-FILE-ACCESS": (
            [
                '    const/4 v1, 0x1\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
            ],
            [
                '    const/4 v1, 0x0\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x0\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v1 .. v4}, Landroid/webkit/WebSettings;->setAllowUniversalAccessFromFileURLs(Z)V',
            ],
        ),
        "WEB-MIXED-CONTENT": (
            [
                '    const/4 v1, 0x0\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V',
                '    const/4 v1, 0x0\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V',
            ],
            [
                '    const/4 v1, 0x1\n    invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V',
                '    const/4 v1, 0x1\n    invoke-virtual/range {v0 .. v1}, Landroid/webkit/WebSettings;->setMixedContentMode(I)V',
            ],
        ),
        "WEB-HTTPAUTH-PROCEED": (
            [
                '    invoke-virtual {p2, v0, v1}, Landroid/webkit/HttpAuthHandler;->proceed(Ljava/lang/String;Ljava/lang/String;)V',
            ],
            [
                '    invoke-virtual {p2}, Landroid/webkit/HttpAuthHandler;->cancel()V',
            ],
        ),
        "WEB-INTENT-SCHEME": (
            [
                '    invoke-static {p1, v0}, Landroid/content/Intent;->parseUri(Ljava/lang/String;I)Landroid/content/Intent;',
            ],
            [
                '    invoke-static {p1, v0}, Landroid/content/Intent;->parseUri(Ljava/lang/String;I)Landroid/content/Intent;\n    const/4 v1, 0x0\n    invoke-virtual {v0, v1}, Landroid/content/Intent;->setComponent(null)',
            ],
        ),
        "WEB-INTENT-REDIRECT": (
            [
                '.class Lcom/example/app/Wv;\n.super Landroid/webkit/WebViewClient;\n.method public shouldOverrideUrlLoading(Landroid/webkit/WebView;Ljava/lang/String;)Z\n    .locals 1\n    invoke-virtual {p1, v0}, Landroid/content/Context;->startActivity(Landroid/content/Intent;)V\n    const/4 v0, 0x1\n    return v0\n.end method',
            ],
            [
                '.class Lcom/example/app/WvOk;\n.super Landroid/webkit/WebViewClient;\n.method public shouldOverrideUrlLoading(Landroid/webkit/WebView;Ljava/lang/String;)Z\n    .locals 1\n    const/4 v0, 0x0\n    return v0\n.end method',
            ],
        ),
        "WEB-EVALUATE-JS": (
            [
                '    invoke-virtual {v0}, Ljava/lang/StringBuilder;->toString()Ljava/lang/String;\n    move-result-object v0\n    invoke-virtual {p1, v0, v1}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V',
            ],
            [
                '    const-string v0, "window.ready()"\n    invoke-virtual {p1, v0, v1}, Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V',
            ],
        ),
        "CRYPTO-HARDCODED-KEY": (
            [
                '    const-string v2, "SyntheticHardKey"\n    invoke-virtual {v2}, Ljava/lang/String;->getBytes()[B\n    move-result-object v2\n    invoke-direct {v1, v2, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V',
            ],
            [
                '    invoke-direct {v1, p1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V',
            ],
        ),
        "CRYPTO-KEYSTORE": (
            [
                '    invoke-direct {v1, p1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V',
            ],
            [
                '    const-string v0, "AndroidKeyStore"\n    invoke-direct {v1, p1, v3}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V',
            ],
        ),
        "CRYPTO-STATICIV": (
            [
                '    fill-array-data v1, :array_0\n    invoke-direct {v3, v1}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V',
            ],
            [
                '    invoke-virtual {v2, v1}, Ljava/security/SecureRandom;->nextBytes([B)V\n    invoke-direct {v3, v1}, Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V',
            ],
        ),
        "CRYPTO-RSA-PKCS1": (
            [
                '    const-string v0, "RSA/ECB/PKCS1Padding"',
            ],
            [
                '    const-string v0, "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"',
            ],
        ),
        "CRYPTO-WEAK-RSA-KEY": (
            [
                '    const/16 v0, 0x400\n    invoke-virtual {v1, v0}, Ljava/security/KeyPairGenerator;->initialize(I)V',
                '    const/16 v0, 0x400\n    invoke-virtual/range {v1 .. v0}, Ljava/security/KeyPairGenerator;->initialize(I)V',
            ],
            [
                '    const/16 v0, 0x800\n    invoke-virtual {v1, v0}, Ljava/security/KeyPairGenerator;->initialize(I)V',
                # 0x1000 (4096) and 0x2000 (8192) are adequately sized keys
                '    const/16 v0, 0x1000\n    invoke-virtual {v1, v0}, Ljava/security/KeyPairGenerator;->initialize(I)V',
                '    const/16 v0, 0x2000\n    invoke-virtual/range {v1 .. v0}, Ljava/security/KeyPairGenerator;->initialize(I)V',
            ],
        ),
        "CRYPTO-INSECURE-PRNG": (
            [
                '    new-instance v0, Ljava/util/Random;\n    invoke-direct {v0}, Ljava/util/Random;-><init>()V',
            ],
            [
                '    new-instance v0, Ljava/security/SecureRandom;\n    invoke-direct {v0}, Ljava/security/SecureRandom;-><init>()V',
            ],
        ),
        "CRYPTO-PRNG-STATIC-SEED": (
            [
                '    fill-array-data v1, :array_seed\n    invoke-virtual {v0, v1}, Ljava/security/SecureRandom;->setSeed([B)V',
            ],
            [
                '    invoke-virtual {v0, v1}, Ljava/security/SecureRandom;->nextBytes([B)V',
            ],
        ),
        "CRYPTO-SIGNATURE-WEAK": (
            [
                '    invoke-virtual {v0, p1}, Ljava/security/Signature;->verify([B)Z\n    move-result v0',
            ],
            [
                '    invoke-virtual {v0, p1}, Ljava/security/Signature;->verify([B)Z\n    move-result v0\n    if-eqz v0, :cond_fail',
            ],
        ),
        "CRYPTO-GCM-IV-REUSE": (
            [
                '    const-string v0, "AES/GCM/NoPadding"\n    fill-array-data v1, :array_0\n    invoke-direct {v2, v3, v1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V',
            ],
            [
                '    const-string v0, "AES/GCM/NoPadding"\n    invoke-virtual {v4, v1}, Ljava/security/SecureRandom;->nextBytes([B)V\n    invoke-direct {v2, v3, v1}, Ljavax/crypto/spec/GCMParameterSpec;-><init>(I[B)V',
            ],
        ),
        "IPC-DYNAMIC-LOAD": (
            [
                '    new-instance v0, Ldalvik/system/DexClassLoader;',
            ],
            [
                '    const-string v0, "com.example.Worker"',
            ],
        ),
        "IPC-EXPLICIT-INTENT": (
            [
                '    invoke-virtual {v0, v1}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;',
            ],
            [
                '    invoke-virtual {v0}, Landroid/content/Intent;->getAction()Ljava/lang/String;',
            ],
        ),
        "IPC-INTENT-REDIRECT": (
            [
                '    invoke-virtual {p1, v0}, Landroid/content/Intent;->getParcelableExtra(Ljava/lang/String;)Landroid/os/Parcelable;\n    invoke-virtual {p0, v1}, Landroid/app/Activity;->startActivity(Landroid/content/Intent;)V',
            ],
            [
                '    invoke-virtual {p1, v0}, Landroid/content/Intent;->getStringExtra(Ljava/lang/String;)Ljava/lang/String;',
            ],
        ),
        "IPC-IMPLICIT-SERVICE-INTENT": (
            [
                '    invoke-direct {v0, v1}, Landroid/content/Intent;-><init>(Ljava/lang/String;)V\n    invoke-virtual {p0, v0}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;',
            ],
            [
                '    invoke-direct {v0, v1}, Landroid/content/Intent;-><init>(Ljava/lang/String;)V\n    invoke-virtual {v0, v2}, Landroid/content/Intent;->setPackage(Ljava/lang/String;)Landroid/content/Intent;\n    invoke-virtual {p0, v0}, Landroid/content/Context;->startService(Landroid/content/Intent;)Landroid/content/ComponentName;',
            ],
        ),
        "IPC-PENDING-UNSAFE-IMPLICIT": (
            [
                '    const/high16 v0, 0x1000000\n    invoke-static {p0, v1, v2, v0}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
            ],
            [
                '    const/high16 v0, 0x4000000\n    invoke-static {p0, v1, v2, v0}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
            ],
        ),
        "IPC-PENDING-MUTABLE": (
            [
                '    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                '    invoke-virtual {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getActivity(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                # A later reassignment invalidates an earlier immutable constant.
                '    const/high16 v3, 0x4000000\n    sget v3, Landroid/app/PendingIntent;->FLAG_MUTABLE:I\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
            ],
            [
                '    invoke-virtual {p0, v1}, Landroid/app/PendingIntent;->send(Landroid/content/Context;ILandroid/content/Intent;)V',
                '    const/high16 v3, 0x4000000\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                '    sget v3, Landroid/app/PendingIntent;->FLAG_IMMUTABLE:I\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                # Flags flowing through move or bitwise assembly stay immutable.
                '    const/high16 v0, 0x4000000\n    move v3, v0\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                '    const/high16 v3, 0x4000000\n    const/high16 v4, 0x8000000\n    or-int/2addr v3, v4\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
                '    const/4 v3, 0x0\n    const/high16 v4, 0x4000000\n    or-int v3, v3, v4\n    invoke-static {p0, v1, v2, v3}, Landroid/app/PendingIntent;->getBroadcast(Landroid/content/Context;ILandroid/content/Intent;I)Landroid/app/PendingIntent;',
            ],
        ),
        "STORE-MODE": (
            [
                '    const/4 v1, 0x1\n    invoke-virtual {p0, v0, v1}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;',
            ],
            [
                '    const/4 v1, 0x0\n    invoke-virtual {p0, v0, v1}, Landroid/content/Context;->getSharedPreferences(Ljava/lang/String;I)Landroid/content/SharedPreferences;',
            ],
        ),
        "STORE-SQLI": (
            [
                '    const-string v0, "SELECT * FROM users WHERE name="\n    invoke-virtual {v1, p1}, Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;\n    invoke-virtual {p2, v2, v3}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;',
            ],
            [
                '    const-string v0, "SELECT * FROM users WHERE name=?"\n    invoke-virtual {p2, v0, p1}, Landroid/database/sqlite/SQLiteDatabase;->rawQuery(Ljava/lang/String;[Ljava/lang/String;)Landroid/database/Cursor;',
            ],
        ),
        "STORE-PLAINTEXT": (
            [
                '    const-string v0, "auth_token"\n    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;',
                '    const-string v0, "vault_passphrase"\n    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;',
            ],
            [
                '    const-string v0, "theme_name"\n    invoke-interface {p1, v0, p2}, Landroid/content/SharedPreferences$Editor;->putString(Ljava/lang/String;Ljava/lang/String;)Landroid/content/SharedPreferences$Editor;',
            ],
        ),
        "CODE-ZIP-SLIP": (
            [
                '    invoke-virtual {p1}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;\n    move-result-object v0\n    new-instance v1, Ljava/io/File;',
            ],
            [
                '    invoke-virtual {p1}, Ljava/util/zip/ZipEntry;->getName()Ljava/lang/String;\n    invoke-virtual {v1}, Ljava/io/File;->getCanonicalPath()Ljava/lang/String;\n    new-instance v2, Ljava/io/File;',
            ],
        ),
        "LOG-SENSITIVE": (
            [
                '    const-string v0, "password_leak"\n    invoke-static {v1, v0}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I',
            ],
            [
                '    const-string v0, "startup_ok"\n    invoke-static {v1, v0}, Landroid/util/Log;->d(Ljava/lang/String;Ljava/lang/String;)I',
            ],
        ),
        "SECRET-STRIPE-KEY": (
            [
                '    const-string v0, "sk_live_9f2a7c41b6e3d5801abf"',
            ],
            [
                '    const-string v0, "pk_test_placeholder_00000000"',
            ],
        ),
        "SECRET-AWS-KEY": (
            [
                '    const-string v0, "AKIAIOSFODNN7EXAMPLE"',
            ],
            [
                '    const-string v0, "placeholder-id"',
            ],
        ),
        "SECRET-PRIVATEKEY": (
            [
                '    const-string v0, "-----BEGIN RSA PRIVATE KEY-----"',
            ],
            [
                '    const-string v0, "-----BEGIN CERTIFICATE-----"',
            ],
        ),
        "SECRET-JWT-TOKEN": (
            [
                '    const-string v0, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload123.signature"',
            ],
            [
                '    const-string v0, "bearer-header-label"',
            ],
        ),
        "SECRET-SLACK-WEBHOOK": (
            [
                '    const-string v0, "https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX"',
            ],
            [
                '    const-string v0, "https://slack.com/docs/webhooks"',
            ],
        ),
        "SECRET-ASSIGN": (
            [
                '    const-string v0, "api_key"\n    const-string v1, "superSecretExampleValue99"',
                '.class public Lcom/example/app/Cfg;\n.super Ljava/lang/Object;\n.field private static final DB_PASSWORD:Ljava/lang/String; = "Sup3rS3cretDbPwd!"',
            ],
            [
                '    const-string v0, "button_label"\n    const-string v1, "Continue"',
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
        if text.lstrip().startswith(".class "):
            body = text
        else:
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
        "MANIFEST-WEAK-PERM-GUARD": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".SyncService" android:exported="true" '
                            'android:permission="android.permission.INTERNET"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<provider android:name=".SplitProvider" '
                            'android:authorities="com.example.test.split" android:exported="true" '
                            'android:readPermission="android.permission.WRITE_SECURE_SETTINGS" '
                            'android:writePermission="android.permission.INTERNET"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<permission android:name="com.example.test.SIG" '
                            'android:protectionLevel="signature"/>'
                        ),
                        app_body=(
                            '<service android:name=".SyncService" android:exported="true" '
                            'android:permission="com.example.test.SIG"/>'
                        ),
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".SyncService" android:exported="true" '
                            'android:permission="android.permission.CAMERA"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body='<service android:name=".SyncService" android:exported="true"/>'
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
                        "class Net { CertificatePinner p = new CertificatePinner.Builder()\n"
                        "    .add(\"api.example.com\", \"sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\")\n"
                        "    .build(); }"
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
        "MANIFEST-PRIVILEGED-SERVICE": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".NotificationService" '
                            'android:permission="android.permission.BIND_NOTIFICATION_LISTENER_SERVICE" '
                            'android:exported="true"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".AdminService" '
                            'android:permission="android.permission.BIND_DEVICE_ADMIN" '
                            'android:exported="true"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".Vpn" '
                            'android:permission="android.permission.BIND_VPN_SERVICE"/>'
                            '<service android:name=".Keys" '
                            'android:permission="android.permission.BIND_INPUT_METHOD"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".AccessibilityService" '
                            'android:permission="android.permission.BIND_ACCESSIBILITY_SERVICE" '
                            'android:exported="true"/>'
                        )
                    )
                },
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
        "PLAT-MEDIA-PROJECTION": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<uses-permission android:name="android.permission.INTERNET"/>'
                            '<uses-permission android:name="android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".CaptureService" '
                            'android:foregroundServiceType="mediaProjection" '
                            'android:exported="false"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<service android:name=".UploadService" '
                            'android:foregroundServiceType="dataSync" '
                            'android:exported="false"/>'
                        )
                    )
                },
            ],
        ),
        "PRIV-USAGE-STATS": (
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<uses-permission android:name="android.permission.PACKAGE_USAGE_STATS"/>'
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<uses-permission android:name="android.permission.GET_TASKS"/>'
                        )
                    )
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body=(
                            '<uses-permission android:name="android.permission.INTERNET"/>'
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
                {
                    "manifest": _manifest_xml(),
                    "files": {
                        "res/xml/network_security_config.xml": (
                            "<network-security-config>"
                            "<domain-config>"
                            "<domain>api.example.com</domain>"
                            '<pin-set expiration="2020-01-01">'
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
        "CHAIN-EXPORTED-PROVIDER-TRAVERSAL": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<provider android:name=".DocProvider" '
                            'android:authorities="com.example.test.docs" '
                            'android:exported="true" '
                            'android:grantUriPermissions="true">'
                            '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" '
                            'android:value="@xml/file_paths"/>'
                            "</provider>"
                        )
                    ),
                    "files": {
                        "res/xml/file_paths.xml": '<paths><root-path name="root" path="."/></paths>'
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        manifest_body='<permission android:name="com.example.test.SIG" android:protectionLevel="signature"/>',
                        app_body=(
                            '<provider android:name=".DocProvider" '
                            'android:authorities="com.example.test.docs" '
                            'android:exported="true" '
                            'android:permission="com.example.test.SIG">'
                            '<meta-data android:name="android.support.FILE_PROVIDER_PATHS" '
                            'android:value="@xml/file_paths"/>'
                            "</provider>"
                        ),
                    ),
                    "files": {
                        "res/xml/file_paths.xml": '<paths><root-path name="root" path="."/></paths>'
                    },
                },
            ],
        ),
        "MANIFEST-APPLINK-MISMATCH": (
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".WebLink" android:exported="true">'
                            '<intent-filter android:autoVerify="true">'
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.DEFAULT"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="http" android:host="app.example.com"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    )
                },
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".Deep" android:exported="true">'
                            '<intent-filter android:autoVerify="true">'
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.DEFAULT"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="https" android:host="app.example.com"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    ),
                    "files": {
                        "assets/.well-known/assetlinks.json": (
                            '[{"relation":["delegate_permission/common.get_login_creds"],'
                            '"target":{"namespace":"android_app","package_name":"com.example.test"}}]'
                        )
                    },
                },
            ],
            [
                {
                    "manifest": _manifest_xml(
                        app_body=(
                            '<activity android:name=".Deep" android:exported="true">'
                            '<intent-filter android:autoVerify="true">'
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.DEFAULT"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="https" android:host="app.example.com"/>'
                            "</intent-filter>"
                            "</activity>"
                        )
                    ),
                    "files": {
                        "assets/.well-known/assetlinks.json": (
                            '[{"relation":["delegate_permission/common.handle_all_urls"],'
                            '"target":{"namespace":"android_app","package_name":"com.example.test"}}]'
                        )
                    },
                },
            ],
        ),
        "MANIFEST-USER-CA-LEGACY-SDK": (
            [
                {
                    "manifest": _manifest_xml(min_sdk=21, target_sdk=23),
                },
            ],
            [
                {
                    "manifest": _manifest_xml(min_sdk=24, target_sdk=34),
                },
            ],
        ),
        "CHAIN-PENDINGINTENT-HIJACK": (
            [
                {
                    "manifest": _manifest_xml(),
                    "java": (
                        "package com.example.test;\n"
                        "import android.app.PendingIntent;\n"
                        "import android.content.Intent;\n"
                        "class Sender { void send(Object ctx) {\n"
                        "  Intent base = new Intent();\n"
                        "  PendingIntent.getActivity(ctx, 0, base, PendingIntent.FLAG_MUTABLE);\n"
                        "} }\n"
                    ),
                },
            ],
            [
                {
                    "manifest": _manifest_xml(),
                    "java": (
                        "package com.example.test;\n"
                        "import android.app.PendingIntent;\n"
                        "import android.content.Intent;\n"
                        "class Sender { void send(Object ctx) {\n"
                        "  Intent base = new Intent(ctx, TargetActivity.class);\n"
                        "  PendingIntent.getActivity(ctx, 0, base, PendingIntent.FLAG_IMMUTABLE);\n"
                        "} }\n"
                    ),
                },
            ],
        ),
        "CHAIN-EXPORTED-INPUT-SINK": (
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.database.sqlite.SQLiteDatabase;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(SQLiteDatabase db) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            "    db.rawQuery(\"SELECT * FROM t WHERE u='\" + u + \"'\", null);\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
                {
                    # Same-class helper: the read is passed to a helper in
                    # the component class whose parameter reaches the sink.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.webkit.WebView;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(WebView wv) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            "    loadHelper(wv, u);\n"
                            "  }\n"
                            "  void loadHelper(WebView wv, String url) {\n"
                            "    wv.loadUrl(url);\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
            ],
            [
                {
                    # Parameterized query: the tainted value is bound via
                    # selectionArgs, not concatenated into the query text.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.database.sqlite.SQLiteDatabase;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(SQLiteDatabase db) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            "    db.rawQuery(\"SELECT * FROM t WHERE u = ?\", new String[]{u});\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
                {
                    # Not externally reachable: an internal component's input
                    # is not untrusted flow evidence.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=('<activity android:name=".FlowActivity" android:exported="false"/>'),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.webkit.WebView;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(WebView wv) {\n"
                            "    wv.loadUrl(getIntent().getStringExtra(\"url\"));\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
                {
                    # Scheme validation between the read and the sink.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.net.Uri;\n"
                            "import android.webkit.WebView;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(WebView wv) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            '    if (!"https".equals(Uri.parse(u).getScheme())) { return; }\n'
                            "    wv.loadUrl(u);\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
                {
                    # Sanitized same-class handoff: the helper validates
                    # the scheme before loading, so the summary suppresses.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.net.Uri;\n"
                            "import android.webkit.WebView;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(WebView wv) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            "    loadHelper(wv, u);\n"
                            "  }\n"
                            "  void loadHelper(WebView wv, String url) {\n"
                            "    if (!\"https\".equals(Uri.parse(url).getScheme())) { return; }\n"
                            "    wv.loadUrl(url);\n"
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
                {
                    # Cross-class handoff: summaries never cross classes.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=(
                            '<activity android:name=".FlowActivity" android:exported="true">'
                            "<intent-filter>"
                            '<action android:name="android.intent.action.VIEW"/>'
                            '<category android:name="android.intent.category.BROWSABLE"/>'
                            '<data android:scheme="app" android:host="go"/>'
                            "</intent-filter>"
                            "</activity>"
                        ),
                    ),
                    "java": {
                        "com/example/test/FlowActivity.java": (
                            "package com.example.test;\n"
                            "import android.app.Activity;\n"
                            "import android.webkit.WebView;\n"
                            "public class FlowActivity extends Activity {\n"
                            "  void open(WebView wv, Helper h) {\n"
                            "    String u = getIntent().getStringExtra(\"url\");\n"
                            "    h.loadHelper(wv, u);\n"
                            "  }\n"
                            "}\n"
                        ),
                        "com/example/test/Helper.java": (
                            "package com.example.test;\n"
                            "import android.webkit.WebView;\n"
                            "public class Helper {\n"
                            "  void loadHelper(WebView wv, String url) { wv.loadUrl(url); }\n"
                            "}\n"
                        ),
                    },
                },
            ],
        ),
        "CHAIN-UNTRUSTED-KEY-MATERIAL": (
            [
                {
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=('<service android:name=".KeyService" android:exported="true"/>'),
                    ),
                    "java": {
                        "com/example/test/KeyService.java": (
                            "package com.example.test;\n"
                            "import android.app.Service;\n"
                            "import android.content.Intent;\n"
                            "import javax.crypto.spec.SecretKeySpec;\n"
                            "public class KeyService extends Service {\n"
                            "  void handle(Intent i) {\n"
                            '    String k = i.getStringExtra("k");\n'
                            '    new SecretKeySpec(k.getBytes(), "AES");\n'
                            "  }\n"
                            "}\n"
                        ),
                    },
                },
            ],
            [
                {
                    # Hardcoded key material is not attacker-influenced.
                    "manifest": _manifest_xml(
                        target_sdk=34,
                        app_body=('<service android:name=".KeyService" android:exported="true"/>'),
                    ),
                    "java": {
                        "com/example/test/KeyService.java": (
                            "package com.example.test;\n"
                            "import android.app.Service;\n"
                            "import javax.crypto.spec.SecretKeySpec;\n"
                            "public class KeyService extends Service {\n"
                            "  void handle() {\n"
                            '    new SecretKeySpec("0123456789abcdef".getBytes(), "AES");\n'
                            "  }\n"
                            "}\n"
                        ),
                    },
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


class TestCipherSuiteRuleSurface(unittest.TestCase):
    """Pin the surface placement of the weak TLS cipher-suite rule.

    Cipher suites are runtime code configuration: the manifest and the network
    security config have no element or attribute that can declare them, so the
    rule must stay on the code/native/smali surfaces and out of the manifest
    rule set.
    """

    def test_weak_cipher_suite_rule_is_code_surface_only(self):
        rule_id = "NET-WEAK-CIPHER-SUITE"
        self.assertNotIn(rule_id, RM.MANIFEST_RULES)
        for rules in (RC.RULES, RC.NATIVE_RULES, RC.SMALI_RULES):
            self.assertIn(rule_id, {r["id"] for r in rules})
