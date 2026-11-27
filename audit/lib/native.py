"""Bounded pure-Python ELF parser for Android native library hardening and JNI analysis.

Inspects ``lib/<abi>/*.so`` binaries without spawning external tools such as
``readelf``, ``objdump``, or third-party ELF dependencies. Reads only the ELF
header, program headers, section headers, dynamic entries, and symbol/string
tables using explicit size caps and offset bounds checks. Non-ELF files (such
as plain string blobs lacking valid ELF headers and table bounds) are ignored
so string-only fixtures never trigger structural ELF findings.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import struct
from typing import BinaryIO

from . import common as C

# Bounded-read cap for native libraries, defined once here so the ELF parser
# and the .so scanner can never disagree about what is readable.
NATIVE_MAX_BYTES = 96 * 1024 * 1024

# Compatibility alias for the pre-consolidation name.
DEFAULT_MAX_BYTES = NATIVE_MAX_BYTES
_MAX_PHNUM = 512
_MAX_SHNUM = 4096
_MAX_TABLE_BYTES = 16 * 1024 * 1024
_MAX_SYMBOLS = 200_000
_MAX_JNI_SAMPLE = 25

ELFCLASS32 = 1
ELFCLASS64 = 2
ELFDATA2LSB = 1
ELFDATA2MSB = 2
EV_CURRENT = 1

ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

PF_X = 0x1

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_DYNSYM = 11

SHN_UNDEF = 0

DT_NULL = 0
DT_HASH = 4
DT_STRTAB = 5
DT_SYMTAB = 6
DT_STRSZ = 10
DT_SYMENT = 11
DT_RPATH = 15
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB
DT_GNU_HASH = 0x6FFFFEF5

DF_TEXTREL = 0x4
DF_BIND_NOW = 0x8

DF_1_NOW = 0x1
DF_1_PIE = 0x08000000

STB_GLOBAL = 1
STB_WEAK = 2

ANDROID_ABIS = frozenset({
    "arm64-v8a",
    "armeabi-v7a",
    "armeabi",
    "x86",
    "x86_64",
    "mips",
    "mips64",
    "riscv64",
})

_MACHINE_TO_ABI = {
    3: "x86",
    8: "mips",
    40: "armeabi-v7a",
    62: "x86_64",
    183: "arm64-v8a",
    243: "riscv64",
}

_ELF_TYPE_NAMES = {
    ET_REL: "ET_REL",
    ET_EXEC: "ET_EXEC",
    ET_DYN: "ET_DYN",
    ET_CORE: "ET_CORE",
}

PN_XNUM = 0xFFFF
SHN_XINDEX = 0xFFFF

_CANARY_SYMBOLS = frozenset({
    "__stack_chk_fail",
    "__stack_chk_fail_local",
    "__stack_protector",
})

# Core memory/string/stdio functions that have direct *_chk fortified variants across glibc and Bionic.
_UNFORTIFIED_LIBC_FUNCS = frozenset({
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "stpcpy",
    "stpncpy",
    "strlcpy",
    "strlcat",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "gets",
})


@dataclass(frozen=True)
class ElfInfo:
    """Structured security metadata extracted from one native ELF binary."""

    path: Path
    file_size: int
    abi: str
    elf_class: int
    endian: str
    e_type: int
    e_machine: int
    has_pt_interp: bool
    has_gnu_stack: bool
    exec_stack: bool
    has_gnu_relro: bool
    has_dynamic: bool
    has_bind_now: bool
    has_textrel: bool
    has_df_1_pie: bool
    is_pie: bool
    has_symtab: bool
    has_debug_sections: bool
    stripped: bool
    symbols_resolved: bool = True
    rpath: tuple[str, ...] = ()
    runpath: tuple[str, ...] = ()
    dynsym_names: tuple[str, ...] = ()
    symtab_names: tuple[str, ...] = ()
    exported_symbols: tuple[str, ...] = ()
    jni_exports: tuple[str, ...] = ()
    all_base_symbols: frozenset[str] = field(default_factory=frozenset)
    imported_base_symbols: frozenset[str] = field(default_factory=frozenset)

    def header_facts(self) -> dict[str, object]:
        """Return compact JSON-serializable header/hardening facts for reporting."""
        return {
            "abi": self.abi,
            "bits": 64 if self.elf_class == ELFCLASS64 else 32,
            "endian": "little" if self.endian == "<" else "big",
            "type": _ELF_TYPE_NAMES.get(self.e_type, f"0x{self.e_type:x}"),
            "machine": self.e_machine,
            "pt_interp": self.has_pt_interp,
            "pie": self.is_pie,
            "df_1_pie": self.has_df_1_pie,
            "textrel": self.has_textrel,
            "gnu_stack": self.has_gnu_stack,
            "exec_stack": self.exec_stack,
            "relro": self.has_gnu_relro,
            "bind_now": self.has_bind_now,
            "dynamic": self.has_dynamic,
            "stripped": self.stripped,
            "symbols_resolved": self.symbols_resolved,
            "symtab": self.has_symtab,
            "debug_sections": self.has_debug_sections,
            "rpath_entries": len(self.rpath),
            "runpath_entries": len(self.runpath),
            "jni_export_count": len(self.jni_exports),
        }


def _read_slice(
    fp: BinaryIO,
    offset: int,
    size: int,
    file_size: int,
    *,
    max_bytes: int = _MAX_TABLE_BYTES,
) -> bytes | None:
    """Read a strictly bounds-checked slice from an open ELF file."""
    if offset < 0 or size <= 0 or size > max_bytes or offset > file_size or offset + size > file_size:
        return None
    fp.seek(offset)
    data = fp.read(size)
    if len(data) != size:
        return None
    return data


def _read_cstr(blob: bytes, offset: int) -> str:
    """Decode a NUL-terminated string from a string table buffer."""
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = min(len(blob), offset + 4096)
    return blob[offset:end].decode("utf-8", errors="replace")


def _base_symbol(name: str) -> str:
    """Strip ELF symbol version suffix (e.g. ``memcpy@LIBC`` -> ``memcpy``)."""
    return name.split("@", 1)[0]


def _resolve_abi(path: Path, elf_class: int, e_machine: int, root_dir: Path | None = None) -> str:
    """Determine Android ABI from directory layout, falling back to ``e_machine``."""
    try:
        parts = path.relative_to(root_dir).parts if root_dir and path != root_dir else path.parts
    except ValueError:
        parts = path.parts
    for part in reversed(parts[:-1]):
        if part in ANDROID_ABIS:
            return part
    if e_machine == 8 and elf_class == ELFCLASS64:
        return "mips64"
    return _MACHINE_TO_ABI.get(e_machine, f"machine-{e_machine}")


def _vaddr_to_offset(vaddr: int, load_segments: list[tuple[int, int, int]]) -> int | None:
    """Translate a virtual address via ``PT_LOAD`` segments."""
    for p_vaddr, p_filesz, p_offset in load_segments:
        if p_vaddr <= vaddr < p_vaddr + p_filesz:
            return p_offset + (vaddr - p_vaddr)
    return None


def _parse_symbols(
    fp: BinaryIO,
    table_offset: int,
    table_size: int,
    entsize: int,
    strtab: bytes,
    elf_class: int,
    endian: str,
    file_size: int,
) -> tuple[list[str], list[str], list[str]]:
    """Parse ``.symtab`` or ``.dynsym`` and return ``(all_names, exported_names, imported_names)``."""
    min_ent = 16 if elf_class == ELFCLASS32 else 24
    if entsize < min_ent or table_size < entsize:
        return [], [], []
    count = min(table_size // entsize, _MAX_SYMBOLS)
    raw = _read_slice(fp, table_offset, count * entsize, file_size)
    if raw is None:
        return [], [], []

    fmt = f"{endian}3I2BH" if elf_class == ELFCLASS32 else f"{endian}I2BH2Q"
    names: list[str] = []
    exported: list[str] = []
    imported: list[str] = []
    for idx in range(count):
        chunk = raw[idx * entsize : idx * entsize + min_ent]
        if elf_class == ELFCLASS32:
            st_name, _st_val, _st_size, st_info, _st_other, st_shndx = struct.unpack(fmt, chunk)
        else:
            st_name, st_info, _st_other, st_shndx, _st_val, _st_size = struct.unpack(fmt, chunk)
        if st_name == 0:
            continue
        sym_name = _read_cstr(strtab, st_name)
        if not sym_name:
            continue
        names.append(sym_name)
        st_bind = (st_info >> 4) & 0xF
        if st_shndx == SHN_UNDEF:
            if st_bind in (STB_GLOBAL, STB_WEAK):
                imported.append(sym_name)
        elif st_bind in (STB_GLOBAL, STB_WEAK):
            exported.append(sym_name)
    return names, exported, imported


def _estimate_dynsym_count_from_hash(
    fp: BinaryIO,
    hash_vaddr: int | None,
    gnu_hash_vaddr: int | None,
    load_segments: list[tuple[int, int, int]],
    endian: str,
    elf_class: int,
    file_size: int,
) -> int:
    """Recover `.dynsym` entry count from ``DT_HASH`` or ``DT_GNU_HASH`` when no section headers exist."""
    if hash_vaddr is not None:
        off = _vaddr_to_offset(hash_vaddr, load_segments)
        hdr = _read_slice(fp, off, 8, file_size) if off is not None else None
        if hdr is not None:
            _nbucket, nchain = struct.unpack(f"{endian}2I", hdr)
            if 0 < nchain <= _MAX_SYMBOLS:
                return nchain

    if gnu_hash_vaddr is not None:
        off = _vaddr_to_offset(gnu_hash_vaddr, load_segments)
        hdr = _read_slice(fp, off, 16, file_size) if off is not None else None
        if hdr is not None:
            nbuckets, symoffset, bloom_size, _bloom_shift = struct.unpack(f"{endian}4I", hdr)
            if 0 < nbuckets <= 65536 and bloom_size <= 65536:
                word_sz = 8 if elf_class == ELFCLASS64 else 4
                buckets_off = off + 16 + bloom_size * word_sz
                buckets_raw = _read_slice(fp, buckets_off, nbuckets * 4, file_size)
                if buckets_raw is not None:
                    buckets = struct.unpack(f"{endian}{nbuckets}I", buckets_raw)
                    max_sym = max((b for b in buckets if b >= symoffset), default=0)
                    if max_sym > 0 and max_sym < _MAX_SYMBOLS:
                        chains_off = buckets_off + nbuckets * 4
                        chain_idx = max_sym - symoffset
                        # Walk the final bucket chain until its stop bit (LSB == 1).
                        for step in range(4096):
                            entry_off = chains_off + (chain_idx + step) * 4
                            if entry_off + 4 > file_size:
                                break
                            word_raw = _read_slice(fp, entry_off, 4, file_size)
                            if word_raw is None:
                                break
                            (val,) = struct.unpack(f"{endian}I", word_raw)
                            max_sym = max(max_sym, symoffset + chain_idx + step + 1)
                            if val & 1:
                                return min(max_sym, _MAX_SYMBOLS)
    return 0


def parse_elf(
    path: Path,
    *,
    max_bytes: int = NATIVE_MAX_BYTES,
    root_dir: Path | None = None,
) -> ElfInfo | None:
    """Parse an ELF binary using bounded reads. Return ``None`` if invalid or non-ELF."""
    try:
        st = path.stat()
    except OSError:
        return None
    if not path.is_file() or st.st_size < 52 or st.st_size > max_bytes:
        return None
    file_size = st.st_size

    try:
        with path.open("rb") as fp:
            hdr = fp.read(64)
            if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
                return None

            elf_class = hdr[4]
            ei_data = hdr[5]
            ei_version = hdr[6]
            if elf_class not in (ELFCLASS32, ELFCLASS64):
                return None
            if ei_data not in (ELFDATA2LSB, ELFDATA2MSB) or ei_version != EV_CURRENT:
                return None

            endian = "<" if ei_data == ELFDATA2LSB else ">"
            if elf_class == ELFCLASS64:
                if len(hdr) < 64:
                    return None
                (
                    e_type,
                    e_machine,
                    e_version,
                    _e_entry,
                    e_phoff,
                    e_shoff,
                    _e_flags,
                    e_ehsize,
                    e_phentsize,
                    e_phnum,
                    e_shentsize,
                    e_shnum,
                    e_shstrndx,
                ) = struct.unpack(f"{endian}2HI3QI6H", hdr[16:64])
                expected_ehsize = 64
                expected_phent = 56
                expected_shent = 64
            else:
                (
                    e_type,
                    e_machine,
                    e_version,
                    _e_entry,
                    e_phoff,
                    e_shoff,
                    _e_flags,
                    e_ehsize,
                    e_phentsize,
                    e_phnum,
                    e_shentsize,
                    e_shnum,
                    e_shstrndx,
                ) = struct.unpack(f"{endian}2H5I6H", hdr[16:52])
                expected_ehsize = 52
                expected_phent = 32
                expected_shent = 40

            if e_version != EV_CURRENT or e_type not in _ELF_TYPE_NAMES:
                return None
            if e_ehsize != expected_ehsize:
                return None

            # Resolve extended ELF numbering stored in section header 0 when present.
            sh_fmt = f"{endian}2I4Q2I2Q" if elf_class == ELFCLASS64 else f"{endian}10I"
            if (
                (e_shnum == 0 or e_phnum == PN_XNUM or e_shstrndx == SHN_XINDEX)
                and e_shoff >= expected_ehsize
                and e_shentsize == expected_shent
            ):
                sec0_raw = _read_slice(fp, e_shoff, expected_shent, file_size)
                if sec0_raw is not None:
                    _s0_n, _s0_t, _s0_f, _s0_a, _s0_o, s0_sz, s0_lnk, s0_inf, _s0_al, _s0_es = struct.unpack(sh_fmt, sec0_raw)
                    if e_shnum == 0 and s0_sz > 0:
                        e_shnum = s0_sz
                    if e_phnum == PN_XNUM and s0_inf > 0:
                        e_phnum = s0_inf
                    if e_shstrndx == SHN_XINDEX:
                        e_shstrndx = s0_lnk

            if e_phnum == PN_XNUM or e_phnum > _MAX_PHNUM or e_shnum > _MAX_SHNUM:
                return None
            if e_phnum == 0 and e_shnum == 0:
                return None

            load_segments: list[tuple[int, int, int]] = []
            has_pt_interp = False
            has_gnu_stack = False
            exec_stack = False
            has_gnu_relro = False
            pt_dynamic: tuple[int, int] | None = None

            if e_phnum > 0:
                if e_phentsize != expected_phent or e_phoff < e_ehsize:
                    return None
                ph_raw = _read_slice(fp, e_phoff, e_phnum * e_phentsize, file_size)
                if ph_raw is None:
                    return None
                ph_fmt = f"{endian}2I6Q" if elf_class == ELFCLASS64 else f"{endian}8I"
                for i in range(e_phnum):
                    chunk = ph_raw[i * e_phentsize : (i + 1) * e_phentsize]
                    if elf_class == ELFCLASS64:
                        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, _p_align = struct.unpack(ph_fmt, chunk)
                    else:
                        p_type, p_offset, p_vaddr, _p_paddr, p_filesz, _p_memsz, p_flags, _p_align = struct.unpack(ph_fmt, chunk)
                    if p_type == PT_LOAD and p_filesz > 0:
                        load_segments.append((p_vaddr, p_filesz, p_offset))
                    elif p_type == PT_DYNAMIC and p_filesz > 0:
                        pt_dynamic = (p_offset, p_filesz)
                    elif p_type == PT_INTERP:
                        has_pt_interp = True
                    elif p_type == PT_GNU_STACK:
                        has_gnu_stack = True
                        if p_flags & PF_X:
                            exec_stack = True
                    elif p_type == PT_GNU_RELRO:
                        has_gnu_relro = True

            sections: list[dict[str, int | str]] = []
            if e_shnum > 0:
                if e_shentsize != expected_shent or e_shoff < e_ehsize:
                    return None
                sh_raw = _read_slice(fp, e_shoff, e_shnum * e_shentsize, file_size)
                if sh_raw is None:
                    return None
                sh_fmt = f"{endian}2I4Q2I2Q" if elf_class == ELFCLASS64 else f"{endian}10I"
                for i in range(e_shnum):
                    chunk = sh_raw[i * e_shentsize : (i + 1) * e_shentsize]
                    (
                        sh_name,
                        sh_type,
                        sh_flags,
                        sh_addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        sh_info,
                        sh_addralign,
                        sh_entsize,
                    ) = struct.unpack(sh_fmt, chunk)
                    sections.append({
                        "name_idx": sh_name,
                        "type": sh_type,
                        "flags": sh_flags,
                        "addr": sh_addr,
                        "offset": sh_offset,
                        "size": sh_size,
                        "link": sh_link,
                        "info": sh_info,
                        "align": sh_addralign,
                        "entsize": sh_entsize,
                        "name": "",
                    })
                if 0 <= e_shstrndx < len(sections):
                    shstr = sections[e_shstrndx]
                    shstr_bytes = _read_slice(fp, int(shstr["offset"]), int(shstr["size"]), file_size) or b""
                    for sec in sections:
                        sec["name"] = _read_cstr(shstr_bytes, int(sec["name_idx"]))

            sec_dynamic = next((s for s in sections if int(s["type"]) == SHT_DYNAMIC and int(s["size"]) > 0), None)
            dyn_range = pt_dynamic or (
                (int(sec_dynamic["offset"]), int(sec_dynamic["size"])) if sec_dynamic else None
            )

            has_dynamic = dyn_range is not None
            has_bind_now = False
            has_textrel = False
            has_df_1_pie = False
            rpath_offsets: list[int] = []
            runpath_offsets: list[int] = []
            dt_strtab_vaddr: int | None = None
            dt_strsz = 0
            dt_syment = 16 if elf_class == ELFCLASS32 else 24
            dt_symtab_vaddr: int | None = None
            dt_hash_vaddr: int | None = None
            dt_gnu_hash_vaddr: int | None = None

            if dyn_range is not None:
                dyn_off, dyn_sz = dyn_range
                dyn_ent_sz = 16 if elf_class == ELFCLASS64 else 8
                dyn_fmt = f"{endian}2Q" if elf_class == ELFCLASS64 else f"{endian}2I"
                dyn_raw = _read_slice(fp, dyn_off, dyn_sz, file_size)
                if dyn_raw is not None:
                    ent_count = len(dyn_raw) // dyn_ent_sz
                    for idx in range(ent_count):
                        d_tag, d_val = struct.unpack(dyn_fmt, dyn_raw[idx * dyn_ent_sz : (idx + 1) * dyn_ent_sz])
                        if d_tag == DT_NULL:
                            break
                        if d_tag == DT_STRTAB:
                            dt_strtab_vaddr = d_val
                        elif d_tag == DT_SYMTAB:
                            dt_symtab_vaddr = d_val
                        elif d_tag == DT_STRSZ:
                            dt_strsz = d_val
                        elif d_tag == DT_SYMENT:
                            dt_syment = d_val
                        elif d_tag == DT_HASH:
                            dt_hash_vaddr = d_val
                        elif d_tag == DT_GNU_HASH:
                            dt_gnu_hash_vaddr = d_val
                        elif d_tag == DT_RPATH:
                            rpath_offsets.append(d_val)
                        elif d_tag == DT_RUNPATH:
                            runpath_offsets.append(d_val)
                        elif d_tag == DT_BIND_NOW:
                            has_bind_now = True
                        elif d_tag == DT_TEXTREL:
                            has_textrel = True
                        elif d_tag == DT_FLAGS:
                            if d_val & DF_BIND_NOW:
                                has_bind_now = True
                            if d_val & DF_TEXTREL:
                                has_textrel = True
                        elif d_tag == DT_FLAGS_1:
                            if d_val & DF_1_NOW:
                                has_bind_now = True
                            if d_val & DF_1_PIE:
                                has_df_1_pie = True

            # Resolve .dynstr either via SHT_DYNSYM's sh_link or PT_DYNAMIC + PT_LOAD.
            dynsym_names: list[str] = []
            dynsym_exported: list[str] = []
            dynsym_imported: list[str] = []
            dynstr_bytes = b""

            sec_dynsym = next((s for s in sections if int(s["type"]) == SHT_DYNSYM), None)
            if sec_dynsym is not None:
                link_idx = int(sec_dynsym["link"])
                if 0 <= link_idx < len(sections) and int(sections[link_idx]["type"]) == SHT_STRTAB:
                    str_sec = sections[link_idx]
                    dynstr_bytes = _read_slice(fp, int(str_sec["offset"]), int(str_sec["size"]), file_size) or b""

            if not dynstr_bytes and sec_dynamic is not None:
                link_idx = int(sec_dynamic["link"])
                if 0 <= link_idx < len(sections) and int(sections[link_idx]["type"]) == SHT_STRTAB:
                    str_sec = sections[link_idx]
                    dynstr_bytes = _read_slice(fp, int(str_sec["offset"]), int(str_sec["size"]), file_size) or b""

            if not dynstr_bytes and dt_strtab_vaddr is not None and dt_strsz > 0:
                str_off = _vaddr_to_offset(dt_strtab_vaddr, load_segments)
                if str_off is not None:
                    dynstr_bytes = _read_slice(fp, str_off, dt_strsz, file_size) or b""

            if sec_dynsym is not None and int(sec_dynsym["size"]) > 0:
                dynsym_names, dynsym_exported, dynsym_imported = _parse_symbols(
                    fp,
                    int(sec_dynsym["offset"]),
                    int(sec_dynsym["size"]),
                    int(sec_dynsym["entsize"]) or (16 if elf_class == ELFCLASS32 else 24),
                    dynstr_bytes,
                    elf_class,
                    endian,
                    file_size,
                )
            elif dt_symtab_vaddr is not None and dynstr_bytes:
                sym_off = _vaddr_to_offset(dt_symtab_vaddr, load_segments)
                sym_count = _estimate_dynsym_count_from_hash(
                    fp, dt_hash_vaddr, dt_gnu_hash_vaddr, load_segments, endian, elf_class, file_size
                )
                if sym_off is not None and sym_count > 0:
                    dynsym_names, dynsym_exported, dynsym_imported = _parse_symbols(
                        fp,
                        sym_off,
                        sym_count * dt_syment,
                        dt_syment,
                        dynstr_bytes,
                        elf_class,
                        endian,
                        file_size,
                    )

            rpaths = tuple(
                s for s in (_read_cstr(dynstr_bytes, off) for off in rpath_offsets) if s
            )
            runpaths = tuple(
                s for s in (_read_cstr(dynstr_bytes, off) for off in runpath_offsets) if s
            )

            # Parse static .symtab when present (absent in stripped binaries).
            symtab_names: list[str] = []
            symtab_exported: list[str] = []
            symtab_imported: list[str] = []
            has_symtab = False
            for sec in sections:
                if int(sec["type"]) == SHT_SYMTAB and int(sec["size"]) > 0:
                    link_idx = int(sec["link"])
                    str_bytes = b""
                    if 0 <= link_idx < len(sections) and int(sections[link_idx]["type"]) == SHT_STRTAB:
                        str_sec = sections[link_idx]
                        str_bytes = _read_slice(fp, int(str_sec["offset"]), int(str_sec["size"]), file_size) or b""
                    parsed_names, parsed_exp, parsed_imp = _parse_symbols(
                        fp,
                        int(sec["offset"]),
                        int(sec["size"]),
                        int(sec["entsize"]) or (16 if elf_class == ELFCLASS32 else 24),
                        str_bytes,
                        elf_class,
                        endian,
                        file_size,
                    )
                    if parsed_names:
                        has_symtab = True
                        symtab_names.extend(parsed_names)
                        symtab_exported.extend(parsed_exp)
                        symtab_imported.extend(parsed_imp)
                    elif int(sec["size"]) > (16 if elf_class == ELFCLASS32 else 24):
                        has_symtab = True

            has_debug_sections = any(
                str(s["name"]).startswith((".debug_", ".zdebug_")) for s in sections
            )
            stripped = not has_symtab and not has_debug_sections
            symbols_resolved = bool(dynsym_names or symtab_names)

            # ET_EXEC is fixed-address (no PIE); ET_DYN supports ASLR unless DT_TEXTREL forces writable code
            # or non-PIC relocations. Older toolchains emitted ET_DYN + PT_INTERP without DF_1_PIE.
            is_pie = (e_type == ET_DYN) and not has_textrel

            seen_exp: dict[str, None] = {}
            for sym in dynsym_exported or symtab_exported:
                seen_exp.setdefault(sym, None)
            exported_symbols = tuple(seen_exp.keys())
            jni_exports = tuple(
                sym for sym in exported_symbols
                if sym == "JNI_OnLoad" or sym.startswith("Java_")
            )
            base_syms = frozenset(_base_symbol(s) for s in dynsym_names + symtab_names)
            imp_syms = frozenset(_base_symbol(s) for s in dynsym_imported + symtab_imported)

            return ElfInfo(
                path=path,
                file_size=file_size,
                abi=_resolve_abi(path, elf_class, e_machine, root_dir=root_dir),
                elf_class=elf_class,
                endian=endian,
                e_type=e_type,
                e_machine=e_machine,
                has_pt_interp=has_pt_interp,
                has_gnu_stack=has_gnu_stack,
                exec_stack=exec_stack,
                has_gnu_relro=has_gnu_relro,
                has_dynamic=has_dynamic,
                has_bind_now=has_bind_now,
                has_textrel=has_textrel,
                has_df_1_pie=has_df_1_pie,
                is_pie=is_pie,
                has_symtab=has_symtab,
                has_debug_sections=has_debug_sections,
                stripped=stripped,
                symbols_resolved=symbols_resolved,
                rpath=rpaths,
                runpath=runpaths,
                dynsym_names=tuple(dynsym_names),
                symtab_names=tuple(symtab_names),
                exported_symbols=exported_symbols,
                jni_exports=jni_exports,
                all_base_symbols=base_syms,
                imported_base_symbols=imp_syms,
            )
    except OSError:
        return None


def evaluate_elf(info: ElfInfo) -> list[dict]:
    """Evaluate all native ELF hardening and JNI export rules against ``ElfInfo``."""
    facts = info.header_facts()
    bits = facts["bits"]
    elf_type = facts["type"]
    hdr_ctx = f"abi={info.abi}, {bits}-bit {elf_type}"
    hits: list[dict] = []

    def _add(rule_id: str, detail: str, snippet: str) -> None:
        hits.append({
            "rule_id": rule_id,
            "abi": info.abi,
            "detail": C.redact(detail),
            "snippet": C.redact(snippet)[:300],
            "facts": facts,
        })

    if not info.is_pie:
        if info.e_type != ET_DYN:
            reason = f"e_type={elf_type} (non-PIE binary)"
        else:
            reason = "DT_TEXTREL/DF_TEXTREL present in ET_DYN object"
        _add("NATIVE-HARDENING-NO-PIE", f"{hdr_ctx}; {reason}", f"[{info.abi}] {reason}")

    if info.exec_stack:
        _add(
            "NATIVE-HARDENING-EXEC-STACK",
            f"{hdr_ctx}; PT_GNU_STACK has PF_X executable stack flag",
            f"[{info.abi}] PT_GNU_STACK flags include PF_X",
        )

    if info.has_dynamic and not info.has_gnu_relro:
        _add(
            "NATIVE-HARDENING-NO-RELRO",
            f"{hdr_ctx}; PT_GNU_RELRO segment absent",
            f"[{info.abi}] PT_GNU_RELRO absent",
        )

    if info.has_dynamic and not info.has_bind_now:
        _add(
            "NATIVE-HARDENING-NO-BIND-NOW",
            f"{hdr_ctx}; DT_BIND_NOW / DF_BIND_NOW / DF_1_NOW absent",
            f"[{info.abi}] DT_BIND_NOW/DF_BIND_NOW/DF_1_NOW absent (lazy PLT binding)",
        )

    if info.symbols_resolved and not (_CANARY_SYMBOLS & info.all_base_symbols):
        _add(
            "NATIVE-HARDENING-NO-CANARY",
            f"{hdr_ctx}; __stack_chk_fail symbol absent",
            f"[{info.abi}] stack protector canary symbol (__stack_chk_fail) not referenced",
        )

    unfortified = sorted(s for s in info.imported_base_symbols if s in _UNFORTIFIED_LIBC_FUNCS)
    fortified = sorted(
        s for s in info.all_base_symbols if s.endswith("_chk") and not s.startswith("__stack_chk")
    )
    if info.symbols_resolved and unfortified and not fortified:
        sample = ", ".join(unfortified[:10])
        _add(
            "NATIVE-HARDENING-NO-FORTIFY",
            f"{hdr_ctx}; unfortified imports ({sample}) without *_chk",
            f"[{info.abi}] unfortified libc imports: {sample}; *_chk symbols absent",
        )

    if info.rpath or info.runpath:
        entries = [*(f"DT_RPATH={p}" for p in info.rpath), *(f"DT_RUNPATH={p}" for p in info.runpath)]
        joined = "; ".join(entries)
        _add(
            "NATIVE-HARDENING-RPATH",
            f"{hdr_ctx}; dynamic library search path set ({joined})",
            f"[{info.abi}] {joined}",
        )

    if not info.stripped:
        reasons = []
        if info.has_symtab:
            reasons.append(f".symtab ({len(info.symtab_names)} symbols)")
        if info.has_debug_sections:
            reasons.append(".debug_* sections")
        reason_str = ", ".join(reasons) or "unstripped symbol table"
        _add(
            "NATIVE-HARDENING-NOT-STRIPPED",
            f"{hdr_ctx}; unstripped ({reason_str})",
            f"[{info.abi}] unstripped native symbols: {reason_str}",
        )

    if info.jni_exports:
        sample = ", ".join(info.jni_exports[:_MAX_JNI_SAMPLE])
        if len(info.jni_exports) > _MAX_JNI_SAMPLE:
            sample += f" (+{len(info.jni_exports) - _MAX_JNI_SAMPLE} more)"
        _add(
            "NATIVE-JNI-EXPORT",
            f"{hdr_ctx}; {len(info.jni_exports)} JNI export(s): {sample}",
            f"[{info.abi}] JNI exports ({len(info.jni_exports)}): {sample}",
        )

    return hits
