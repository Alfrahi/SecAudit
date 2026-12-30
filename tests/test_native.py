"""Unit and integration tests for bounded pure-Python ELF parsing and native rules."""
from __future__ import annotations

import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "audit"))

from lib import common as C  # noqa: E402
from lib import native as NAT  # noqa: E402
from lib import rules_code as RC  # noqa: E402
from lib import schema as SC  # noqa: E402
from lib import static as S  # noqa: E402


def _build_synthetic_elf(
    *,
    bits: int = 64,
    endian: str = "<",
    e_type: int = NAT.ET_DYN,
    e_machine: int = 183,
    has_pt_interp: bool = False,
    has_gnu_stack: bool = True,
    exec_stack: bool = False,
    has_gnu_relro: bool = True,
    has_dynamic: bool = True,
    bind_now: bool = True,
    df_1_pie: bool = False,
    has_textrel: bool = False,
    rpath: str = "",
    runpath: str = "",
    dyn_symbols: tuple[tuple[str, bool], ...] = (("__stack_chk_fail", False),),
    symtab_symbols: tuple[tuple[str, bool], ...] | None = None,
    debug_sections: bool = False,
    omit_sections: bool = False,
) -> bytes:
    """Construct a valid ELF32 or ELF64 (LE/BE) binary with configurable hardening flags."""
    ehsize = 64 if bits == 64 else 52
    phent = 56 if bits == 64 else 32
    shent = 64 if bits == 64 else 40
    dynent = 16 if bits == 64 else 8
    syment = 24 if bits == 64 else 16

    sec_names = [b"", b".shstrtab"]
    if has_dynamic:
        sec_names.extend([b".dynstr", b".dynsym", b".hash", b".dynamic"])
    elif dyn_symbols:
        sec_names.extend([b".dynstr", b".dynsym"])
    if symtab_symbols is not None:
        sec_names.extend([b".strtab", b".symtab"])
    if debug_sections:
        sec_names.append(b".debug_info")

    shstrtab = bytearray()
    shstr_offs: dict[bytes, int] = {}
    for nm in sec_names:
        shstr_offs[nm] = len(shstrtab)
        shstrtab.extend(nm + b"\x00")

    dynstr = bytearray(b"\x00")
    dyn_ents: list[tuple[int, str, bool]] = [(0, "", False)]
    for sym_name, exported in dyn_symbols:
        off = len(dynstr)
        dynstr.extend(sym_name.encode("utf-8") + b"\x00")
        dyn_ents.append((off, sym_name, exported))

    def _add_dynstr(val: str) -> int:
        off = len(dynstr)
        dynstr.extend(val.encode("utf-8") + b"\x00")
        return off

    rpath_off = _add_dynstr(rpath) if rpath else 0
    runpath_off = _add_dynstr(runpath) if runpath else 0

    def _pack_sym(off: int, exp: bool) -> bytes:
        info = ((1 << 4) | 2) if off else 0
        shndx = 1 if (off and exp) else 0
        val = 0x1000 if shndx else 0
        sz = 16 if shndx else 0
        if bits == 64:
            return struct.pack(f"{endian}IBBHQQ", off, info, 0, shndx, val, sz)
        return struct.pack(f"{endian}IIIBBH", off, val, sz, info, 0, shndx)

    dynsym_bytes = b"".join(_pack_sym(off, exp) for off, _nm, exp in dyn_ents)
    hash_bytes = struct.pack(f"{endian}3I", 1, len(dyn_ents), 0)
    hash_bytes += struct.pack(f"{endian}{len(dyn_ents)}I", *([0] * len(dyn_ents)))

    symtab_bytes = bytearray()
    strtab_bytes = bytearray(b"\x00")
    if symtab_symbols is not None:
        symtab_bytes.extend(_pack_sym(0, False))
        for sym_name, exp in symtab_symbols:
            off = len(strtab_bytes)
            strtab_bytes.extend(sym_name.encode("utf-8") + b"\x00")
            symtab_bytes.extend(_pack_sym(off, exp))

    phnum = 1 + int(has_dynamic) + int(has_gnu_stack) + int(has_gnu_relro) + int(has_pt_interp)
    cursor = ehsize + phnum * phent

    shstr_off = cursor
    cursor += len(shstrtab)

    dynstr_off = dynsym_off = hash_off = dyn_off = 0
    dyn_bytes = b""
    if has_dynamic or dyn_symbols:
        dynstr_off = cursor
        cursor += len(dynstr)
        dynsym_off = cursor
        cursor += len(dynsym_bytes)
    if has_dynamic:
        hash_off = cursor
        cursor += len(hash_bytes)
        dyn_items: list[tuple[int, int]] = [
            (NAT.DT_STRTAB, dynstr_off),
            (NAT.DT_STRSZ, len(dynstr)),
            (NAT.DT_SYMTAB, dynsym_off),
            (NAT.DT_SYMENT, syment),
            (NAT.DT_HASH, hash_off),
        ]
        if rpath:
            dyn_items.append((NAT.DT_RPATH, rpath_off))
        if runpath:
            dyn_items.append((NAT.DT_RUNPATH, runpath_off))
        if has_textrel:
            dyn_items.append((NAT.DT_TEXTREL, 0))
        flags = (NAT.DF_BIND_NOW if bind_now else 0) | (NAT.DF_TEXTREL if has_textrel else 0)
        if flags:
            dyn_items.append((NAT.DT_FLAGS, flags))
        flags_1 = (NAT.DF_1_NOW if bind_now else 0) | (NAT.DF_1_PIE if df_1_pie else 0)
        if flags_1:
            dyn_items.append((NAT.DT_FLAGS_1, flags_1))
        if bind_now:
            dyn_items.append((NAT.DT_BIND_NOW, 0))
        dyn_items.append((NAT.DT_NULL, 0))
        dyn_fmt = f"{endian}2Q" if bits == 64 else f"{endian}2I"
        dyn_bytes = b"".join(struct.pack(dyn_fmt, t, v) for t, v in dyn_items)
        dyn_off = cursor
        cursor += len(dyn_bytes)

    strtab_off = symtab_off = 0
    if symtab_symbols is not None:
        strtab_off = cursor
        cursor += len(strtab_bytes)
        symtab_off = cursor
        cursor += len(symtab_bytes)

    debug_off = 0
    debug_bytes = b"\x01\x00\x00\x00" if debug_sections else b""
    if debug_sections:
        debug_off = cursor
        cursor += len(debug_bytes)

    def _pack_shdr(nm_off: int, stype: int, flags: int, addr: int, off: int, sz: int, link: int, info: int, esz: int) -> bytes:
        if bits == 64:
            return struct.pack(f"{endian}2I4Q2I2Q", nm_off, stype, flags, addr, off, sz, link, info, 8, esz)
        return struct.pack(f"{endian}10I", nm_off, stype, flags, addr, off, sz, link, info, 4, esz)

    sections: list[bytes] = []
    if not omit_sections:
        sections.append(_pack_shdr(0, 0, 0, 0, 0, 0, 0, 0, 0))
        sections.append(_pack_shdr(shstr_offs[b".shstrtab"], 3, 0, shstr_off, shstr_off, len(shstrtab), 0, 0, 0))
        if has_dynamic or dyn_symbols:
            sections.append(_pack_shdr(shstr_offs[b".dynstr"], 3, 2, dynstr_off, dynstr_off, len(dynstr), 0, 0, 0))
            dynstr_idx = len(sections) - 1
            sections.append(_pack_shdr(shstr_offs[b".dynsym"], NAT.SHT_DYNSYM, 2, dynsym_off, dynsym_off, len(dynsym_bytes), dynstr_idx, 1, syment))
        if has_dynamic:
            sections.append(_pack_shdr(shstr_offs[b".hash"], 5, 2, hash_off, hash_off, len(hash_bytes), 3, 0, 4))
            sections.append(_pack_shdr(shstr_offs[b".dynamic"], NAT.SHT_DYNAMIC, 3, dyn_off, dyn_off, len(dyn_bytes), 2, 0, dynent))
        if symtab_symbols is not None:
            str_idx = len(sections)
            sections.append(_pack_shdr(shstr_offs[b".strtab"], 3, 0, strtab_off, strtab_off, len(strtab_bytes), 0, 0, 0))
            sections.append(_pack_shdr(shstr_offs[b".symtab"], NAT.SHT_SYMTAB, 0, symtab_off, symtab_off, len(symtab_bytes), str_idx, 1, syment))
        if debug_sections:
            sections.append(_pack_shdr(shstr_offs[b".debug_info"], 1, 0, debug_off, debug_off, len(debug_bytes), 0, 0, 0))

    shoff = cursor if not omit_sections else 0
    total_size = cursor + len(sections) * shent

    ei_class = NAT.ELFCLASS64 if bits == 64 else NAT.ELFCLASS32
    ei_data = NAT.ELFDATA2LSB if endian == "<" else NAT.ELFDATA2MSB
    e_ident = b"\x7fELF" + bytes([ei_class, ei_data, 1]) + b"\x00" * 9
    shnum = len(sections)
    shstrndx = 1 if shnum > 1 else 0
    if bits == 64:
        ehdr = e_ident + struct.pack(f"{endian}2HI3QI6H", e_type, e_machine, 1, 0, ehsize, shoff, 0, ehsize, phent, phnum, shent, shnum, shstrndx)
    else:
        ehdr = e_ident + struct.pack(f"{endian}2H5I6H", e_type, e_machine, 1, 0, ehsize, shoff, 0, ehsize, phent, phnum, shent, shnum, shstrndx)

    def _pack_phdr(ptype: int, pflags: int, off: int, vaddr: int, filesz: int, align: int = 8) -> bytes:
        if bits == 64:
            return struct.pack(f"{endian}2I6Q", ptype, pflags, off, vaddr, vaddr, filesz, filesz, align)
        return struct.pack(f"{endian}8I", ptype, off, vaddr, vaddr, filesz, filesz, pflags, align)

    phdrs = [_pack_phdr(NAT.PT_LOAD, 5, 0, 0, total_size, 0x1000)]
    if has_dynamic:
        phdrs.append(_pack_phdr(NAT.PT_DYNAMIC, 6, dyn_off, dyn_off, len(dyn_bytes)))
    if has_gnu_stack:
        phdrs.append(_pack_phdr(NAT.PT_GNU_STACK, 7 if exec_stack else 6, 0, 0, 0, 16))
    if has_gnu_relro:
        rel_off = dyn_off if has_dynamic else 0
        rel_sz = len(dyn_bytes) if has_dynamic else 1
        phdrs.append(_pack_phdr(NAT.PT_GNU_RELRO, 4, rel_off, rel_off, rel_sz, 1))
    if has_pt_interp:
        phdrs.append(_pack_phdr(NAT.PT_INTERP, 4, 0, 0, 1, 1))

    out = bytearray(ehdr)
    for p in phdrs:
        out.extend(p)
    out.extend(shstrtab)
    if has_dynamic or dyn_symbols:
        out.extend(dynstr)
        out.extend(dynsym_bytes)
    if has_dynamic:
        out.extend(hash_bytes)
        out.extend(dyn_bytes)
    if symtab_symbols is not None:
        out.extend(strtab_bytes)
        out.extend(symtab_bytes)
    if debug_sections:
        out.extend(debug_bytes)
    for s in sections:
        out.extend(s)
    return bytes(out)


class TestNativeElfAnalysis(unittest.TestCase):
    """Comprehensive tests for bounded ELF parsing, ABI detection, rules, and guards."""

    def setUp(self):
        self.old_config = C.CONFIG
        C.load_config()
        self.td = tempfile.TemporaryDirectory()
        self.root = Path(self.td.name)
        self.lib_dir = self.root / "apktool" / "lib"

    def tearDown(self):
        C.CONFIG = self.old_config
        self.td.cleanup()

    def _write_lib(self, abi: str, name: str, data: bytes) -> Path:
        p = self.lib_dir / abi / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        return p

    def test_string_blob_and_corrupted_headers_yield_zero_elf_findings(self):
        # Checked-in fixture string-blob .so must trigger zero ELF rules while keeping string rules working.
        fixture_so = ROOT / "audit" / "fixtures" / "jni" / "libnative-test.so"
        self.assertTrue(fixture_so.is_file())
        self.assertIsNone(NAT.parse_elf(fixture_so))

        blob_findings = S.scan_native(fixture_so.parent)
        elf_rule_ids = {r["id"] for r in RC.NATIVE_RULES if r.get("kind") == "elf"}
        self.assertEqual({f.rule_id for f in blob_findings} & elf_rule_ids, set())

        # Corrupted headers / giant section offsets / oversized e_phnum must fail closed without large reads.
        bad1 = bytearray(_build_synthetic_elf())
        struct.pack_into("<H", bad1, 56, 5000)  # e_phnum > _MAX_PHNUM
        self._write_lib("arm64-v8a", "libbad_phnum.so", bytes(bad1))

        bad2 = bytearray(_build_synthetic_elf())
        struct.pack_into("<Q", bad2, 40, 0x7FFFFFFF00000000)  # huge e_shoff past EOF
        self._write_lib("arm64-v8a", "libbad_shoff.so", bytes(bad2))

        self._write_lib("arm64-v8a", "libtiny.so", b"\x7fELF\x02\x01\x01\x00short")

        for fname in ("libbad_phnum.so", "libbad_shoff.so", "libtiny.so"):
            self.assertIsNone(NAT.parse_elf(self.lib_dir / "arm64-v8a" / fname))
        self.assertEqual(S.scan_native(self.lib_dir), [])

    def test_hardened_stripped_elf_across_abis_is_clean(self):
        for abi, bits, mach in (
            ("arm64-v8a", 64, 183),
            ("armeabi-v7a", 32, 40),
            ("x86", 32, 3),
            ("x86_64", 64, 62),
        ):
            with self.subTest(abi=abi):
                raw = _build_synthetic_elf(
                    bits=bits,
                    e_machine=mach,
                    dyn_symbols=(("__stack_chk_fail", False), ("__memcpy_chk", False), ("helper", True)),
                )
                so_path = self._write_lib(abi, "libclean.so", raw)
                info = NAT.parse_elf(so_path, root_dir=self.lib_dir)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(info.abi, abi)
                self.assertEqual(NAT.evaluate_elf(info), [])

        findings = S.scan_native(self.lib_dir)
        self.assertEqual(findings, [])

    def test_big_endian_and_no_section_header_fallback(self):
        # Program-header-only ELF (e_shnum=0) using big-endian 32-bit layout.
        raw = _build_synthetic_elf(
            bits=32,
            endian=">",
            e_machine=8,
            omit_sections=True,
            exec_stack=True,
            bind_now=False,
            has_gnu_relro=False,
            rpath="/data/local/tmp/be",
            dyn_symbols=(("strcpy", False), ("Java_com_example_Native_run", True)),
        )
        so_path = self._write_lib("mips", "libbe.so", raw)
        info = NAT.parse_elf(so_path, root_dir=self.lib_dir)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertEqual(info.abi, "mips")
        self.assertEqual(info.endian, ">")
        ids = {h["rule_id"] for h in NAT.evaluate_elf(info)}
        self.assertEqual(
            ids,
            {
                "NATIVE-HARDENING-EXEC-STACK",
                "NATIVE-HARDENING-NO-RELRO",
                "NATIVE-HARDENING-NO-BIND-NOW",
                "NATIVE-HARDENING-NO-CANARY",
                "NATIVE-HARDENING-NO-FORTIFY",
                "NATIVE-HARDENING-RPATH",
                "NATIVE-JNI-EXPORT",
            },
        )

    def test_every_elf_rule_has_positive_negative_and_schema_validity(self):
        cases = {
            "NATIVE-HARDENING-NO-PIE": (
                _build_synthetic_elf(e_type=NAT.ET_EXEC, has_pt_interp=True),
                _build_synthetic_elf(e_type=NAT.ET_DYN, has_pt_interp=True, df_1_pie=True),
            ),
            "NATIVE-HARDENING-EXEC-STACK": (
                _build_synthetic_elf(exec_stack=True),
                _build_synthetic_elf(exec_stack=False),
            ),
            "NATIVE-HARDENING-NO-RELRO": (
                _build_synthetic_elf(has_gnu_relro=False),
                _build_synthetic_elf(has_gnu_relro=True),
            ),
            "NATIVE-HARDENING-NO-BIND-NOW": (
                _build_synthetic_elf(has_gnu_relro=True, bind_now=False),
                _build_synthetic_elf(has_gnu_relro=True, bind_now=True),
            ),
            "NATIVE-HARDENING-NO-CANARY": (
                _build_synthetic_elf(dyn_symbols=(("native_op", True),)),
                _build_synthetic_elf(dyn_symbols=(("__stack_chk_fail_local", False),)),
            ),
            "NATIVE-HARDENING-NO-FORTIFY": (
                _build_synthetic_elf(dyn_symbols=(("__stack_chk_fail", False), ("sprintf", False))),
                _build_synthetic_elf(dyn_symbols=(("__stack_chk_fail", False), ("__sprintf_chk", False))),
            ),
            "NATIVE-HARDENING-RPATH": (
                _build_synthetic_elf(runpath="/tmp/unsafe/libs"),
                _build_synthetic_elf(),
            ),
            "NATIVE-HARDENING-NOT-STRIPPED": (
                _build_synthetic_elf(symtab_symbols=(("secret_sym", True),)),
                _build_synthetic_elf(symtab_symbols=None, debug_sections=False),
            ),
            "NATIVE-JNI-EXPORT": (
                _build_synthetic_elf(dyn_symbols=(("__stack_chk_fail", False), ("Java_pkg_Cls_fn", True), ("JNI_OnLoad", True))),
                _build_synthetic_elf(dyn_symbols=(("__stack_chk_fail", False), ("regular_export", True))),
            ),
        }

        for rid, (pos_bytes, neg_bytes) in cases.items():
            with self.subTest(rule_id=rid):
                pos_dir = self.root / f"pos_{rid}" / "lib" / "armeabi-v7a"
                neg_dir = self.root / f"neg_{rid}" / "lib" / "armeabi-v7a"
                pos_dir.mkdir(parents=True)
                neg_dir.mkdir(parents=True)
                (pos_dir / "libtest.so").write_bytes(pos_bytes)
                (neg_dir / "libtest.so").write_bytes(neg_bytes)

                pos_findings = S.scan_native(pos_dir.parent)
                neg_findings = S.scan_native(neg_dir.parent)
                pos_map = {f.rule_id: f for f in pos_findings}
                self.assertIn(rid, pos_map)
                self.assertNotIn(rid, {f.rule_id for f in neg_findings})

                f = pos_map[rid]
                self.assertIn("armeabi-v7a", f.evidence)
                self.assertIn("armeabi-v7a", f.extra.get("abis", []))
                self.assertTrue(f.extra.get("elf_facts"))
                self.assertTrue(f.remediation)
                self.assertTrue(f.verify)

                # Adapted canonical schema round-trip must succeed cleanly.
                raw_dict = f.as_dict()
                raw_dict.update(raw_dict.pop("extra", {}) or {})
                canonical = SC.adapt_finding(raw_dict, engine="static")
                self.assertEqual(canonical.rule_id, rid)

    def test_rpath_secret_redaction_and_rollback_flag(self):
        # Secrets embedded in DT_RPATH / DT_RUNPATH must always be redacted across snippet, evidence, and facts.
        raw = _build_synthetic_elf(
            rpath="/tmp/ghp_1234567890abcdef1234567890abcdef1234/libs",
            dyn_symbols=(("__stack_chk_fail", False), ("Java_com_test_App_api_key", True)),
        )
        self._write_lib("arm64-v8a", "libsecret.so", raw)

        findings = S.scan_native(self.lib_dir, cfg=C.CONFIG)
        rpath_finding = next(f for f in findings if f.rule_id == "NATIVE-HARDENING-RPATH")
        self.assertNotIn("1234567890abcdef1234567890abcdef1234", rpath_finding.snippet)
        self.assertNotIn("1234567890abcdef1234567890abcdef1234", rpath_finding.evidence)
        self.assertIn("[REDACTED]", rpath_finding.snippet)

        # Rollback toggle: native.enabled=False disables ELF checks while preserving string scan.
        cov: dict = {"notes": []}
        disabled_cfg = C.Config({**C.CONFIG, "native": {"enabled": False}})
        disabled_findings = S.scan_native(self.lib_dir, cfg=disabled_cfg, coverage=cov)
        elf_rule_ids = {r["id"] for r in RC.NATIVE_RULES if r.get("kind") == "elf"}
        self.assertEqual({f.rule_id for f in disabled_findings} & elf_rule_ids, set())
        self.assertFalse(cov["native_scan"]["elf_enabled"])
        self.assertEqual(cov["native_scan"]["elf_parsed"], 0)

    def test_bounded_read_does_not_call_read_bytes_for_elf_parser(self):
        so_path = self._write_lib("x86_64", "libbounded.so", _build_synthetic_elf(e_machine=62))
        with mock.patch.object(Path, "read_bytes", side_effect=AssertionError("whole-file read forbidden in parse_elf")):
            info = NAT.parse_elf(so_path, root_dir=self.lib_dir)
        self.assertIsNotNone(info)

    def test_native_cleartext_shares_java_and_smali_denylist(self):
        java_rule = next(r for r in RC.RULES if r["id"] == "NET-CLEARTEXT")
        native_rule = next(r for r in RC.NATIVE_RULES if r["id"] == "NATIVE-CLEARTEXT")
        smali_rule = next(r for r in RC.SMALI_RULES if r["id"] == "NET-CLEARTEXT")
        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, java_rule["regex"])
        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, native_rule["regex"])
        self.assertIn(RC._NET_CLEARTEXT_LOOKAHEAD, smali_rule["regex"])

    def test_multiple_matches_in_one_string_preserve_occurrences(self):
        """Distinct matches inside one printable string run each count toward
        the finding's occurrences and carry their own evidence fragment."""
        one_run = (
            b"\x7fELF\x02\x01\x01\x00\x00"
            b"get http://a.example.org/v1/login then http://b.example.net/stream end"
            b"\x00"
        )
        self._write_lib("arm64-v8a", "libmultimatch.so", one_run)
        findings = [f for f in S.scan_native(self.lib_dir) if f.rule_id == "NATIVE-CLEARTEXT"]
        self.assertEqual(len(findings), 1)
        f = findings[0]
        self.assertEqual(f.extra["occurrences"], 2)
        snippets = {loc["snippet"] for loc in f.extra["locations"]}
        self.assertEqual(len(snippets), 2)
        self.assertTrue(any("a.example.org" in s for s in snippets))
        self.assertTrue(any("b.example.net" in s for s in snippets))

        # A second, separate string run adds its own occurrence.
        self._write_lib(
            "arm64-v8a", "libmultimatch.so",
            one_run + b"see http://c.example.org/x too\x00",
        )
        findings = [f for f in S.scan_native(self.lib_dir) if f.rule_id == "NATIVE-CLEARTEXT"]
        self.assertEqual(findings[0].extra["occurrences"], 3)

    @unittest.skipUnless(shutil.which("gcc") and shutil.which("readelf"), "gcc/readelf unavailable")
    def test_real_gcc_compiled_shared_libraries_crosscheck(self):
        src = self.root / "jni_sample.c"
        src.write_text(
            "#include <string.h>\n"
            "int Java_com_example_Demo_copy(char *dst, const char *src, int n) {\n"
            "    char buf[64];\n"
            "    memcpy(buf, src, (size_t)n);\n"
            "    strcpy(dst, buf);\n"
            "    return (int)buf[0];\n"
            "}\n",
            encoding="utf-8",
        )
        unhardened = self.lib_dir / "x86_64" / "libunhardened.so"
        hardened = self.lib_dir / "x86_64" / "libhardened.so"
        unhardened.parent.mkdir(parents=True, exist_ok=True)

        subprocess.run(
            [
                "gcc", "-shared", "-fPIC", "-Wl,-z,norelro", "-Wl,-z,execstack",
                "-fno-stack-protector", "-O0", "-Wl,-rpath,/tmp/custom_rpath",
                str(src), "-o", str(unhardened),
            ],
            check=True,
        )
        subprocess.run(
            [
                "gcc", "-shared", "-fPIC", "-Wl,-z,relro,-z,now", "-Wl,-z,noexecstack",
                "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-O2", "-s",
                str(src), "-o", str(hardened),
            ],
            check=True,
        )

        unhard_info = NAT.parse_elf(unhardened, root_dir=self.lib_dir)
        hard_info = NAT.parse_elf(hardened, root_dir=self.lib_dir)
        self.assertIsNotNone(unhard_info)
        self.assertIsNotNone(hard_info)
        assert unhard_info is not None and hard_info is not None

        unhard_ids = {h["rule_id"] for h in NAT.evaluate_elf(unhard_info)}
        hard_hits = NAT.evaluate_elf(hard_info)
        hard_ids = {h["rule_id"] for h in hard_hits}

        self.assertTrue({
            "NATIVE-HARDENING-EXEC-STACK",
            "NATIVE-HARDENING-NO-RELRO",
            "NATIVE-HARDENING-NO-BIND-NOW",
            "NATIVE-HARDENING-NO-CANARY",
            "NATIVE-HARDENING-NO-FORTIFY",
            "NATIVE-HARDENING-RPATH",
            "NATIVE-HARDENING-NOT-STRIPPED",
            "NATIVE-JNI-EXPORT",
        }.issubset(unhard_ids))

        self.assertNotIn("NATIVE-HARDENING-NO-PIE", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-EXEC-STACK", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-NO-RELRO", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-NO-BIND-NOW", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-RPATH", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-NOT-STRIPPED", hard_ids)
        self.assertNotIn("NATIVE-HARDENING-NO-CANARY", hard_ids)
        self.assertIn("NATIVE-JNI-EXPORT", hard_ids)

        # The hardened build does emit __memcpy_chk for the bounded stack
        # buffer, but the strcpy destination (a plain function parameter) has
        # no knowable bound, so gcc still emits a plain strcpy call and the
        # import table records it.  Fortify pairing therefore reports that one
        # residual unfortified import instead of letting the __memcpy_chk
        # symbol silence every unfortified import in the binary.
        self.assertIn("__memcpy_chk", hard_info.imported_base_symbols)
        self.assertIn("strcpy", hard_info.imported_base_symbols)
        self.assertNotIn("__strcpy_chk", hard_info.imported_base_symbols)
        fort_hit = next(h for h in hard_hits if h["rule_id"] == "NATIVE-HARDENING-NO-FORTIFY")
        self.assertIn("without imported fortified counterpart (strcpy)", fort_hit["detail"])

    def test_mismatched_root_dir_and_non_dynamic_pie_edge_cases(self):
        # Mismatched root_dir must not raise ValueError; old-toolchain PIE (ET_DYN + PT_INTERP without DF_1_PIE)
        # and ET_DYN without PT_DYNAMIC must not false-positive NO-PIE / NO-RELRO / NO-BIND-NOW.
        pie_no_df1 = _build_synthetic_elf(
            e_type=NAT.ET_DYN,
            has_pt_interp=True,
            df_1_pie=False,
            has_textrel=False,
            dyn_symbols=(("__stack_chk_fail", False),),
        )
        p1 = self._write_lib("arm64-v8a", "libpie_compat.so", pie_no_df1)
        info1 = NAT.parse_elf(p1, root_dir=Path("/nonexistent/unrelated/root"))
        self.assertIsNotNone(info1)
        assert info1 is not None
        self.assertEqual(info1.abi, "arm64-v8a")
        self.assertNotIn("NATIVE-HARDENING-NO-PIE", {h["rule_id"] for h in NAT.evaluate_elf(info1)})

        no_dyn = _build_synthetic_elf(
            has_dynamic=False,
            has_gnu_relro=False,
            dyn_symbols=(("__stack_chk_fail", False),),
        )
        p2 = self._write_lib("arm64-v8a", "libstatic_stub.so", no_dyn)
        info2 = NAT.parse_elf(p2, root_dir=self.lib_dir)
        self.assertIsNotNone(info2)
        assert info2 is not None
        self.assertEqual(NAT.evaluate_elf(info2), [])

    def test_fortify_ignores_defined_symbols_and_non_fortifiable_imports(self):
        # Locally defined memcpy (symtab) + imported read/recv without fortifiable calls must stay silent.
        clean_raw = _build_synthetic_elf(
            dyn_symbols=(("__stack_chk_fail", False), ("read", False), ("recv", False), ("memcpy", True)),
            symtab_symbols=(("memcpy", True),),
        )
        p = self._write_lib("arm64-v8a", "liblocalmem.so", clean_raw)
        info = NAT.parse_elf(p, root_dir=self.lib_dir)
        self.assertIsNotNone(info)
        assert info is not None
        ids = {h["rule_id"] for h in NAT.evaluate_elf(info)}
        self.assertNotIn("NATIVE-HARDENING-NO-FORTIFY", ids)

    def _fortify_hits(self, info: NAT.ElfInfo) -> list[dict]:
        return [h for h in NAT.evaluate_elf(info) if h["rule_id"] == "NATIVE-HARDENING-NO-FORTIFY"]

    def test_fortify_pairing_is_per_function_against_imported_symbols(self):
        # Fortify evidence is paired per function from the import table only:
        # one imported fortified variant must never globally clear unfortified
        # imports of other functions, and a *_chk symbol that is only defined or
        # exported locally never proves fortification at all.
        # Mixed library: __strcpy_chk is imported while sprintf has no imported
        # __sprintf_chk counterpart, so the unfortified sprintf import survives.
        mixed = _build_synthetic_elf(
            dyn_symbols=(("__stack_chk_fail", False), ("sprintf", False), ("__strcpy_chk", False)),
        )
        p_mixed = self._write_lib("arm64-v8a", "libmixed.so", mixed)
        info_mixed = NAT.parse_elf(p_mixed, root_dir=self.lib_dir)
        self.assertIsNotNone(info_mixed)
        assert info_mixed is not None
        hits = self._fortify_hits(info_mixed)
        self.assertEqual(len(hits), 1)
        self.assertIn("without imported fortified counterpart (sprintf)", hits[0]["detail"])
        self.assertIn("no imported __sprintf_chk counterpart", hits[0]["snippet"])
        self.assertNotIn("strcpy", hits[0]["detail"])

        # A foreign fortified import (for a different function) clears nothing.
        foreign = _build_synthetic_elf(
            dyn_symbols=(("__stack_chk_fail", False), ("strcpy", False), ("__memcpy_chk", False)),
        )
        p_foreign = self._write_lib("arm64-v8a", "libforeign.so", foreign)
        info_foreign = NAT.parse_elf(p_foreign, root_dir=self.lib_dir)
        self.assertIsNotNone(info_foreign)
        assert info_foreign is not None
        hits = self._fortify_hits(info_foreign)
        self.assertEqual(len(hits), 1)
        self.assertIn("(strcpy)", hits[0]["detail"])

        # A defined/exported *_chk symbol alone (symtab, never imported) also
        # leaves the unfortified import reported.
        local = _build_synthetic_elf(
            dyn_symbols=(("__stack_chk_fail", False), ("strcpy", False)),
            symtab_symbols=(("my_custom_chk", True),),
        )
        p_local = self._write_lib("arm64-v8a", "liblocalchk.so", local)
        info_local = NAT.parse_elf(p_local, root_dir=self.lib_dir)
        self.assertIsNotNone(info_local)
        assert info_local is not None
        self.assertIn("my_custom_chk", info_local.all_base_symbols)
        hits = self._fortify_hits(info_local)
        self.assertEqual(len(hits), 1)
        self.assertIn("(strcpy)", hits[0]["detail"])

        # Quiet negatives: a fully fortified import set, and an unfortified
        # import whose own fortified counterpart is imported with it (the
        # toolchain emits both when some call sites cannot be bounded).
        for name, syms in (
            ("libfullyfortified.so", (
                ("__stack_chk_fail", False), ("__memcpy_chk", False), ("__strcpy_chk", False), ("__sprintf_chk", False),
            )),
            ("libpaired.so", (
                ("__stack_chk_fail", False), ("strcpy", False), ("__strcpy_chk", False),
                ("memcpy", False), ("__memcpy_chk", False),
            )),
        ):
            with self.subTest(lib=name):
                raw = _build_synthetic_elf(dyn_symbols=syms)
                p = self._write_lib("arm64-v8a", name, raw)
                info = NAT.parse_elf(p, root_dir=self.lib_dir)
                self.assertIsNotNone(info)
                assert info is not None
                self.assertEqual(self._fortify_hits(info), [])

        # When an unfortified import is reported alongside a paired sibling,
        # the finding discloses the pairing instead of silently dropping it.
        disclosed = _build_synthetic_elf(
            dyn_symbols=(
                ("__stack_chk_fail", False), ("sprintf", False),
                ("strcpy", False), ("__strcpy_chk", False),
            ),
        )
        p_disc = self._write_lib("arm64-v8a", "libdisclosed.so", disclosed)
        info_disc = NAT.parse_elf(p_disc, root_dir=self.lib_dir)
        self.assertIsNotNone(info_disc)
        assert info_disc is not None
        hits = self._fortify_hits(info_disc)
        self.assertEqual(len(hits), 1)
        self.assertIn("(sprintf)", hits[0]["detail"])
        self.assertIn("paired with their imported __*_chk variant: strcpy", hits[0]["detail"])

    def test_crafted_sh_link_and_unresolved_dynsym_guards(self):
        # Pointing SHT_SYMTAB.sh_link at a non-SHT_STRTAB section (.dynamic) must not forge Java_* names.
        forged = bytearray(_build_synthetic_elf(symtab_symbols=(("Java_forged_Exploit_run", True),)))
        e_shoff = struct.unpack_from("<Q", forged, 40)[0]
        e_shnum = struct.unpack_from("<H", forged, 60)[0]
        # Overwrite SHT_SYMTAB's sh_link (offset 40 inside 64-byte Shdr) to point to section index 5 (.dynamic, type=6).
        symtab_sh_off = e_shoff + (e_shnum - 1) * 64
        struct.pack_into("<I", forged, symtab_sh_off + 40, 5)
        p_forged = self._write_lib("arm64-v8a", "libforged.so", bytes(forged))
        info_forged = NAT.parse_elf(p_forged, root_dir=self.lib_dir)
        self.assertIsNotNone(info_forged)
        assert info_forged is not None
        self.assertEqual(info_forged.jni_exports, ())

        # Corrupt .dynstr sh_type from SHT_STRTAB (3) to SHT_PROGBITS (1) and strip DT_STRTAB -> unresolved symbols.
        broken_dyn = bytearray(_build_synthetic_elf(omit_sections=False, dyn_symbols=(("helper", True),)))
        shoff = struct.unpack_from("<Q", broken_dyn, 40)[0]
        # Section 2 is .dynstr; set sh_type (offset +4) to SHT_PROGBITS (1) and wipe DT_STRTAB/DT_STRSZ tags in .dynamic.
        struct.pack_into("<I", broken_dyn, shoff + 2 * 64 + 4, 1)
        dyn_ph_off = 64 + 56  # second Phdr (PT_DYNAMIC)
        d_off, d_sz = struct.unpack_from("<QQ", broken_dyn, dyn_ph_off + 8), struct.unpack_from("<Q", broken_dyn, dyn_ph_off + 32)[0]
        dyn_file_off = d_off[0]
        for off in range(dyn_file_off, dyn_file_off + d_sz, 16):
            tag = struct.unpack_from("<Q", broken_dyn, off)[0]
            if tag in (NAT.DT_STRTAB, NAT.DT_STRSZ):
                struct.pack_into("<Q", broken_dyn, off, 0x12345678)
        p_broken = self._write_lib("arm64-v8a", "libbroken_sym.so", bytes(broken_dyn))
        info_broken = NAT.parse_elf(p_broken, root_dir=self.lib_dir)
        self.assertIsNotNone(info_broken)
        assert info_broken is not None
        self.assertFalse(info_broken.symbols_resolved)
        self.assertNotIn("NATIVE-HARDENING-NO-CANARY", {h["rule_id"] for h in NAT.evaluate_elf(info_broken)})

        cov: dict = {"notes": []}
        S.scan_native(self.lib_dir, coverage=cov)
        self.assertEqual(cov["native_scan"]["elf_unresolved_symbols"], 1)
        self.assertTrue(any("could not resolve symbols" in n for n in cov["notes"]))

    def test_extended_elf_numbering_and_unknown_hit_resilience(self):
        # Set e_phnum=PN_XNUM (0xFFFF) and e_shnum=0 in ELF header while storing real counts in section header 0.
        raw = bytearray(_build_synthetic_elf(exec_stack=True))
        e_shoff = struct.unpack_from("<Q", raw, 40)[0]
        real_phnum = struct.unpack_from("<H", raw, 56)[0]
        real_shnum = struct.unpack_from("<H", raw, 60)[0]
        struct.pack_into("<H", raw, 56, NAT.PN_XNUM)
        struct.pack_into("<H", raw, 60, 0)
        # Write sh_size (offset 32) and sh_info (offset 44) in section header 0.
        struct.pack_into("<Q", raw, e_shoff + 32, real_shnum)
        struct.pack_into("<I", raw, e_shoff + 44, real_phnum)

        so_path = self._write_lib("arm64-v8a", "libxnum.so", bytes(raw))
        info = NAT.parse_elf(so_path, root_dir=self.lib_dir)
        self.assertIsNotNone(info)
        assert info is not None
        self.assertIn("NATIVE-HARDENING-EXEC-STACK", {h["rule_id"] for h in NAT.evaluate_elf(info)})

        # Unknown rule_id from evaluate_elf must not raise StopIteration in scan_native.
        with mock.patch.object(NAT, "evaluate_elf", return_value=[{"rule_id": "NATIVE-NONEXISTENT", "abi": "arm64-v8a", "detail": "d", "snippet": "s", "facts": {}}]):
            res = S.scan_native(self.lib_dir)
        self.assertEqual([f for f in res if f.rule_id == "NATIVE-NONEXISTENT"], [])

    def test_corrupted_gnu_hash_without_stop_bit_terminates_safely(self):
        # Craft minimal DT_GNU_HASH without stop bit extending to EOF and confirm bounded walk returns 0 without crashing.
        raw = bytearray(256)
        raw[0:4] = b"\x7fELF"
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "gh.so"
            # Minimal header + buckets (1 bucket -> symoffset=1) + 4 chains without LSB stop bit.
            gnu_hash = struct.pack("<4I", 1, 1, 1, 5) + struct.pack("<Q", 0) + struct.pack("<I", 1) + struct.pack("<4I", 0x10, 0x20, 0x30, 0x40)
            p.write_bytes(b"\x00" * 64 + gnu_hash)
            with p.open("rb") as fp:
                cnt = NAT._estimate_dynsym_count_from_hash(
                    fp, None, 64, [(0, 64 + len(gnu_hash), 0)], "<", NAT.ELFCLASS64, 64 + len(gnu_hash)
                )
            self.assertEqual(cnt, 0)

    def test_known_thirdparty_runtime_so_partitioned_as_sdk_origin(self):
        unhardened = _build_synthetic_elf(has_gnu_relro=False, bind_now=False)
        self._write_lib("arm64-v8a", "libflutter.so", unhardened)
        self._write_lib("arm64-v8a", "libapp_jni.so", unhardened)
        findings = S.scan_native(self.lib_dir)
        by_key = {(f.rule_id, f.origin, f.sdk_package) for f in findings}
        self.assertIn(("NATIVE-HARDENING-NO-RELRO", "app", ""), by_key)
        self.assertIn(("NATIVE-HARDENING-NO-RELRO", "sdk", "flutter"), by_key)

    def test_libmain_and_custom_suffixes_require_unity_and_delimiters(self):
        unhardened = _build_synthetic_elf(has_gnu_relro=False, bind_now=False)
        self._write_lib("arm64-v8a", "libmain.so", unhardened)
        self._write_lib("arm64-v8a", "libsqlite_app.so", unhardened)
        self._write_lib("arm64-v8a", "libv8_custom.so", unhardened)
        findings_no_unity = S.scan_native(self.lib_dir)
        by_key_no_unity = {(f.rule_id, f.origin, f.sdk_package) for f in findings_no_unity}
        self.assertIn(("NATIVE-HARDENING-NO-RELRO", "app", ""), by_key_no_unity)
        self.assertNotIn(("NATIVE-HARDENING-NO-RELRO", "sdk", "unity"), by_key_no_unity)
        self.assertNotIn(("NATIVE-HARDENING-NO-RELRO", "sdk", "sqlite"), by_key_no_unity)
        self.assertNotIn(("NATIVE-HARDENING-NO-RELRO", "sdk", "v8-runtime"), by_key_no_unity)

        self._write_lib("arm64-v8a", "libunity.so", unhardened)
        self._write_lib("arm64-v8a", "libsqlite3.so", unhardened)
        findings_unity = S.scan_native(self.lib_dir)
        relro_unity = [f for f in findings_unity if f.rule_id == "NATIVE-HARDENING-NO-RELRO"]
        unity_libs = next(f.extra["libraries"] for f in relro_unity if f.origin == "sdk" and f.sdk_package == "unity")
        self.assertIn("lib/arm64-v8a/libmain.so", unity_libs)
        self.assertIn("lib/arm64-v8a/libunity.so", unity_libs)
        sql_libs = next(f.extra["libraries"] for f in relro_unity if f.origin == "sdk" and f.sdk_package == "sqlite")
        self.assertIn("lib/arm64-v8a/libsqlite3.so", sql_libs)

    def test_openssl_host_and_runtime_libraries_classified(self):
        nat_clear = next(r["regex_c"] for r in RC.NATIVE_COMPILED if r["id"] == "NATIVE-CLEARTEXT")
        self.assertIsNone(nat_clear.search("http://www.openssl.org/"))
        self.assertIsNotNone(nat_clear.search("http://www.openssl.org.evil.test/"))

        unhardened = _build_synthetic_elf(has_gnu_relro=False, bind_now=False)
        self._write_lib("arm64-v8a", "libcrypto.so", unhardened)
        self._write_lib("arm64-v8a", "libssl.so", unhardened)
        findings = S.scan_native(self.lib_dir)
        relro_openssl = [
            f for f in findings
            if f.rule_id == "NATIVE-HARDENING-NO-RELRO"
            and f.origin == "sdk"
            and f.sdk_package == "openssl"
        ]
        self.assertEqual(len(relro_openssl), 1)
        libs = set(relro_openssl[0].extra["libraries"])
        self.assertEqual(libs, {"lib/arm64-v8a/libcrypto.so", "lib/arm64-v8a/libssl.so"})


if __name__ == "__main__":
    unittest.main()
