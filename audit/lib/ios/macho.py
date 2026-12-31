"""Pure-Python bounded Mach-O binary & code-signature entitlement parser for iOS.

Never executes analysed binaries; mirrors ``audit/lib/native.py``'s bounded
slicing guarantees and provides optional offline subprocess helpers for external
``rizin`` / ``ipsw`` analyzers.
"""
from __future__ import annotations

import re
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import common as C
from .. import secrets as SEC
from ..plist_safe import safe_plist_loads
from .. import static_crossplatform as SX
from .rules_ios import IOS_RULE_META

MACHO_MAX_BYTES = 128 * 1024 * 1024
_MAX_LOAD_COMMANDS = 4096
_MAX_SEGMENT_COMMANDS = 128
_MAX_FAT_ARCHES = 32
# Kept >= ipa.IPA_MAX_BINARY_BYTES: a main binary accepted by the bounded IPA
# reader must never fall into a size dead zone where it is read from the
# archive but silently refused by this parser.
_MAX_SYMTAB_BYTES = 16 * 1024 * 1024
_MAX_CODESIG_BYTES = 8 * 1024 * 1024
_MAX_SECTION_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_SECTION_BYTES = 48 * 1024 * 1024
_MAX_DYLD_BLOB_BYTES = 16 * 1024 * 1024
_MAX_TRIE_NODES = 25000
_MAX_TRIE_DEPTH = 256
_MAX_STRINGS = 50000
# Total bytes of prefix strings materialised while walking an export
# trie.  A trie is normally a tree, but crafted offsets can re-enter one
# shared subtree under many prefixes: each visit copies the accumulated
# prefix, so node/string counts alone do not bound the allocation work.
_MAX_EXPORT_BYTES = 4 * 1024 * 1024
# Total ancestor-membership steps while walking an export trie.  The
# ancestor chain is a parent-linked structure shared between stack
# entries (never copied per entry), and each membership check charges
# its walk length here, so empty-edge tries whose prefixes cost nothing
# to copy still have bounded traversal work and stack retention.
_MAX_TRIE_PATH_STEPS = 2_000_000
_MAX_IMPORTS_COUNT = 50000

_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBECAFE

_MH_DYLIB = 0x6

_CPU_TYPE_ARM64 = 0x0100000C
_CPU_NAMES = {
    0x0100000C: "arm64",
    12: "arm",
    0x01000007: "x86_64",
    7: "x86",
}

_MH_PIE = 0x200000
_LC_SEGMENT = 0x1
_LC_SYMTAB = 0x2
_LC_SEGMENT_64 = 0x19
_LC_CODE_SIGNATURE = 0x1D
_LC_ENCRYPTION_INFO = 0x21
_LC_DYLD_INFO = 0x22
_LC_ENCRYPTION_INFO_64 = 0x2C
_LC_DYLD_INFO_ONLY = 0x80000022
_LC_DYLD_EXPORTS_TRIE = 0x80000033
_LC_DYLD_CHAINED_FIXUPS = 0x80000034

# nlist n_type: debug stabs occupy the high bits; the symbol kind lives in
# the N_TYPE bits (undefined/prebound-undefined record true imports).
_N_TYPE_MASK = 0x0E
_N_STAB_MASK = 0xE0
_N_TYPE_UNDF = 0x00
_N_TYPE_PBUD = 0x0C

_DYLD_CHAINED_IMPORT = 1
_DYLD_CHAINED_IMPORT_ADDEND = 2
_DYLD_CHAINED_IMPORT_ADDEND64 = 3

_CSMAGIC_EMBEDDED_SIGNATURE = 0xFADE0CC0
_CSMAGIC_EMBEDDED_ENTITLEMENTS = 0xFADE7171
_CSSLOT_ENTITLEMENTS = 5

_UNSAFE_IMPORT_RULES: dict[str, tuple[str, ...]] = {
    "IOS-MACHO-BANNED-STRING-IMPORT": ("_strcpy", "strcpy", "_strcat", "strcat", "_sprintf", "sprintf", "_vsprintf", "vsprintf", "_gets", "gets"),
    "IOS-MACHO-COMMAND-EXEC-IMPORT": ("_system", "system", "_popen", "popen"),
    "IOS-MACHO-WEAK-CRYPTO-IMPORT": ("_CC_MD5", "CC_MD5", "_CC_SHA1", "CC_SHA1"),
    "IOS-MACHO-DYNAMIC-LOADER-IMPORT": ("_dlopen", "dlopen", "_dlsym", "dlsym"),
}
_CANARY_SYMS = frozenset({"___stack_chk_guard", "__stack_chk_guard", "___stack_chk_fail", "__stack_chk_fail"})
_ARC_SYMS = frozenset({
    "_objc_release",
    "objc_release",
    "_objc_retain",
    "objc_retain",
    "_objc_autoreleaseReturnValue",
    "_swift_retain",
    "swift_retain",
    "_swift_release",
    "swift_release",
    "_swift_unknownObjectRetain",
    "swift_unknownObjectRetain",
    "_swift_bridgeObjectRetain",
    "swift_bridgeObjectRetain",
})
_OBJC_INDICATOR_SYMS = frozenset({"_objc_msgSend", "objc_msgSend", "_objc_alloc", "objc_alloc", "_objc_release", "_objc_retain"})

_CCRYPT_SYMS = frozenset({
    "_CCCrypt", "CCCrypt", "_CCCryptorCreate", "CCCryptorCreate",
    "_CCCryptorCreateWithMode", "CCCryptorCreateWithMode",
})
_ECB_LITERALS = ("kCCOptionECBMode", "AES/ECB", "DES/ECB", "3DES/ECB", "kCCModeECB", "CCModeECB")
_SQL_FORMAT_RE = re.compile(
    r"\b(?:SELECT\b.{1,80}\bFROM|INSERT\s+INTO|UPDATE\b.{1,60}\bSET|DELETE\s+FROM)\b.{0,120}(?:%@|%s|%d|%lld|%ld|%u|%f)",
    re.IGNORECASE,
)
_WS_URL_RE = re.compile(r"ws://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,220}")
_BENIGN_URL_HOSTS = frozenset({
    "www.apple.com",
    "apple.com",
    "ns.apple.com",
    "developer.apple.com",
    "schemas.apple.com",
    "schemas.xmlsoap.org",
    "www.w3.org",
    "w3.org",
    "purl.org",
    "opensource.org",
})


@dataclass
class MachoInfo:
    """Structured security facts parsed from a Mach-O slice."""

    arch: str
    is_64bit: bool
    flags: int
    has_pie: bool
    has_encryption_info: bool
    cryptid: int | None
    symbols_resolved: bool
    has_canary: bool | None
    has_arc: bool | None
    is_objc: bool
    unsafe_imports: dict[str, list[str]] = field(default_factory=dict)
    entitlements: dict[str, Any] = field(default_factory=dict)
    slice_offset: int = 0
    slice_size: int = 0
    filetype: int = 2
    exports: list[str] = field(default_factory=list)
    imports_resolved: bool = False
    exports_resolved: bool = False
    objc_selectors: list[str] = field(default_factory=list)
    objc_classes: list[str] = field(default_factory=list)
    string_findings: list[dict[str, Any]] = field(default_factory=list)


def _select_macho_slice(blob: bytes) -> tuple[bytes, int]:
    """Return ``(slice_bytes, slice_offset)``, handling Universal/FAT headers safely."""
    if len(blob) < 8:
        return b"", 0
    be_magic = struct.unpack_from(">I", blob, 0)[0]
    if be_magic in (_FAT_MAGIC, _FAT_MAGIC_64):
        is_fat64 = be_magic == _FAT_MAGIC_64
        nfat = struct.unpack_from(">I", blob, 4)[0]
        if nfat == 0 or nfat > _MAX_FAT_ARCHES:
            return b"", 0
        entry_sz = 32 if is_fat64 else 20
        if len(blob) < 8 + nfat * entry_sz:
            return b"", 0
        candidates: list[tuple[int, int, int, int]] = []
        for idx in range(nfat):
            pos = 8 + idx * entry_sz
            if is_fat64:
                cputype, _sub, offset, size, _align, _res = struct.unpack_from(">IIQQII", blob, pos)
            else:
                cputype, _sub, offset, size, _align = struct.unpack_from(">IIIII", blob, pos)
            if offset < len(blob) and size >= 28 and offset + size <= len(blob):
                candidates.append((cputype, offset, size, idx))
        if not candidates:
            return b"", 0
        # Prefer arm64 slice when present in Universal binaries
        chosen = next((c for c in candidates if c[0] == _CPU_TYPE_ARM64), candidates[0])
        _, offset, size, _ = chosen
        return blob[offset : offset + size], offset
    return blob, 0


def _parse_entitlements_codesig(slice_blob: bytes, dataoff: int, datasize: int) -> dict[str, Any]:
    """Parse ``CSSLOT_ENTITLEMENTS`` XML plist from Mach-O ``LC_CODE_SIGNATURE`` blob."""
    if dataoff < 0 or datasize <= 12 or datasize > _MAX_CODESIG_BYTES:
        return {}
    if dataoff + datasize > len(slice_blob):
        return {}
    cs = slice_blob[dataoff : dataoff + datasize]
    magic, length, count = struct.unpack_from(">III", cs, 0)
    if magic != _CSMAGIC_EMBEDDED_SIGNATURE or length > len(cs) or count > 64:
        return {}
    for idx in range(count):
        idx_off = 12 + idx * 8
        if idx_off + 8 > len(cs):
            break
        slot_type, blob_off = struct.unpack_from(">II", cs, idx_off)
        if slot_type != _CSSLOT_ENTITLEMENTS:
            continue
        if blob_off + 8 > len(cs):
            break
        b_magic, b_len = struct.unpack_from(">II", cs, blob_off)
        if b_magic != _CSMAGIC_EMBEDDED_ENTITLEMENTS or b_len <= 8 or blob_off + b_len > len(cs):
            continue
        xml_bytes = cs[blob_off + 8 : blob_off + b_len]
        try:
            parsed = safe_plist_loads(xml_bytes)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return {}


def _read_uleb128(buf: bytes, pos: int, end: int) -> tuple[int, int]:
    """Decode an unsigned LEB128 integer capped to 64 bits (10 bytes)."""
    val = 0
    shift = 0
    for _ in range(10):
        if pos >= end:
            return val, pos
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return val, pos


def _read_sleb128(buf: bytes, pos: int, end: int) -> tuple[int, int]:
    """Decode a signed LEB128 integer capped to 64 bits (10 bytes)."""
    val = 0
    shift = 0
    b = 0
    for _ in range(10):
        if pos >= end:
            break
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            break
    if shift < 64 and (b & 0x40):
        val |= -(1 << shift)
    return val, pos


def _read_cstrings(blob: bytes, *, max_strings: int = _MAX_STRINGS, min_len: int = 1, max_len: int = 1024) -> list[str]:
    """Split a bounded section byte buffer into printable ASCII/UTF-8 strings."""
    out: list[str] = []
    for item in blob.split(b"\x00"):
        if len(item) < min_len:
            continue
        s = item[:max_len].decode("utf-8", errors="ignore").strip()
        if len(s) >= min_len:
            out.append(s)
            if len(out) >= max_strings:
                break
    return out


def _parse_dyld_export_trie(trie: bytes) -> set[str]:
    """Iteratively extract exported symbol names from a bounded dyld export trie.

    Each stack entry carries its ancestor offsets as a parent-linked
    chain ``(offset, parent)`` shared with its parent entry, plus the
    chain length.  Entries therefore never copy an ancestor set, and a
    child whose offset already appears on the chain (a cycle back to an
    ancestor) is not followed.
    """
    if not trie or len(trie) > _MAX_DYLD_BLOB_BYTES:
        return set()
    exports: set[str] = set()
    root_chain: Any = (0, None)
    stack: list[tuple[int, str, Any, int]] = [(0, "", root_chain, 1)]
    nodes_visited = 0
    emitted_bytes = 0
    path_steps = 0
    total_len = len(trie)
    while stack and nodes_visited < _MAX_TRIE_NODES and len(exports) < _MAX_STRINGS:
        node_off, prefix, path_chain, path_depth = stack.pop()
        if node_off < 0 or node_off >= total_len:
            continue
        nodes_visited += 1
        term_size, cursor = _read_uleb128(trie, node_off, total_len)
        if term_size > 0 and prefix:
            exports.add(prefix)
        child_cursor = cursor + term_size
        if child_cursor >= total_len:
            continue
        child_count = trie[child_cursor]
        child_cursor += 1
        children_to_push: list[tuple[int, str, Any, int]] = []
        over_budget = False
        for _ in range(min(child_count, 512)):
            if child_cursor >= total_len:
                break
            nul = trie.find(b"\x00", child_cursor)
            if nul < 0 or nul - child_cursor > 512:
                break
            edge = trie[child_cursor:nul].decode("ascii", errors="ignore")
            child_cursor = nul + 1
            next_off, child_cursor = _read_uleb128(trie, child_cursor, total_len)
            if not (0 < next_off < total_len) or path_depth >= _MAX_TRIE_DEPTH:
                continue
            # Ancestor membership: walk the shared chain, charging each
            # step so repeated deep walks stay bounded overall.
            cursor_chain = path_chain
            on_path = False
            while cursor_chain is not None:
                path_steps += 1
                if path_steps > _MAX_TRIE_PATH_STEPS:
                    over_budget = True
                    break
                if cursor_chain[0] == next_off:
                    on_path = True
                    break
                cursor_chain = cursor_chain[1]
            if over_budget:
                break
            if on_path:
                continue
            # Charge the child prefix before materialising it: every
            # retained or exported string is a prefix built here, so
            # the running total bounds both the export set's bytes and
            # the copying work when shared offsets re-enter a subtree
            # under many prefixes.
            child_len = len(prefix) + len(edge)
            if emitted_bytes + child_len > _MAX_EXPORT_BYTES:
                over_budget = True
                break
            emitted_bytes += child_len
            children_to_push.append(
                (next_off, prefix + edge, (next_off, path_chain), path_depth + 1))
        if over_budget:
            break
        for item in reversed(children_to_push):
            stack.append(item)
    return exports


def _read_uleb128_checked(buf: bytes, pos: int, end: int) -> tuple[int, int, bool]:
    """Decode a bounded unsigned LEB128 integer plus a completeness flag."""
    if pos >= end:
        return 0, pos, False
    val = 0
    shift = 0
    for _ in range(10):
        if pos >= end:
            return val, pos, False
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos, True
        shift += 7
    return val, pos, False


def _read_sleb128_checked(buf: bytes, pos: int, end: int) -> tuple[int, int, bool]:
    """Decode a bounded signed LEB128 integer plus a completeness flag."""
    if pos >= end:
        return 0, pos, False
    val = 0
    shift = 0
    b = 0
    terminated = False
    for _ in range(10):
        if pos >= end:
            break
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            terminated = True
            break
    if shift < 64 and (b & 0x40):
        val |= -(1 << shift)
    return val, pos, terminated


def _parse_dyld_bind_symbols_checked(bind_blob: bytes) -> tuple[set[str], bool]:
    """Extract dyld bind/weak/lazy bind symbols plus a completeness flag.

    Returns ``(symbols, ok)`` where ``ok`` is ``False`` when the stream is
    empty/oversized, truncated mid-operand or mid-symbol, encounters an
    unhandled opcode, hits the step or symbol cap, or never terminates with
    ``BIND_OPCODE_DONE``.
    """
    if not bind_blob or len(bind_blob) > _MAX_DYLD_BLOB_BYTES:
        return set(), False
    syms: set[str] = set()
    pos = 0
    end = len(bind_blob)
    steps = 0
    max_steps = end + 16
    seen_done = False
    ok = True
    while pos < end and steps < max_steps and len(syms) < _MAX_STRINGS:
        steps += 1
        op = bind_blob[pos]
        pos += 1
        opcode = op & 0xF0
        imm = op & 0x0F
        if opcode == 0x00:  # BIND_OPCODE_DONE
            seen_done = True
            continue
        if opcode in (0x10, 0x30, 0x50, 0x90, 0xB0):
            continue
        if opcode in (0x20, 0x70, 0x80, 0xA0):
            _, pos, u_ok = _read_uleb128_checked(bind_blob, pos, end)
            if not u_ok:
                ok = False
                break
            continue
        if opcode == 0x60:
            _, pos, s_ok = _read_sleb128_checked(bind_blob, pos, end)
            if not s_ok:
                ok = False
                break
            continue
        if opcode == 0xC0:
            _, pos, u1_ok = _read_uleb128_checked(bind_blob, pos, end)
            if not u1_ok:
                ok = False
                break
            _, pos, u2_ok = _read_uleb128_checked(bind_blob, pos, end)
            if not u2_ok:
                ok = False
                break
            continue
        if opcode == 0xD0:  # BIND_OPCODE_THREADED
            if imm == 0:
                _, pos, u_ok = _read_uleb128_checked(bind_blob, pos, end)
                if not u_ok:
                    ok = False
                    break
            elif imm != 1:
                ok = False
                break
            continue
        if opcode == 0x40:  # BIND_OPCODE_SET_SYMBOL_TRAILING_FLAGS_IMM
            nul = bind_blob.find(b"\x00", pos)
            if nul < 0:
                ok = False
                break
            sym = bind_blob[pos:nul].decode("ascii", errors="ignore")
            pos = nul + 1
            if sym:
                syms.add(sym)
            continue
        # Undefined/reserved opcode (e.g. 0xE0 / 0xF0): treat stream as unreadable.
        ok = False
        break
    if not seen_done or pos < end or steps >= max_steps:
        ok = False
    return syms, ok


def _parse_dyld_bind_symbols(bind_blob: bytes) -> set[str]:
    """Extract imported symbol names from dyld bind/weak/lazy bind opcode streams."""
    syms, _ok = _parse_dyld_bind_symbols_checked(bind_blob)
    return syms


def _parse_chained_fixups_checked(
    fixup_blob: bytes, endian: str,
) -> tuple[set[str], bool]:
    """Extract ``LC_DYLD_CHAINED_FIXUPS`` imports plus a completeness flag.

    Returns ``(symbols, ok)`` where ``ok`` is ``False`` when the payload is
    truncated, exceeds the size/count cap, or uses an unsupported format so
    callers never treat an unreadable table as proof that imports are absent.
    """
    if len(fixup_blob) < 28 or len(fixup_blob) > _MAX_DYLD_BLOB_BYTES:
        return set(), False
    (
        _version,
        _starts_off,
        imports_off,
        symbols_off,
        imports_count,
        imports_fmt,
        symbols_fmt,
    ) = struct.unpack_from(f"{endian}7I", fixup_blob, 0)
    if symbols_fmt != 0 or imports_count > _MAX_IMPORTS_COUNT:
        return set(), False
    if imports_count == 0:
        return set(), True
    if symbols_off >= len(fixup_blob) or imports_off >= len(fixup_blob):
        return set(), False
    syms: set[str] = set()
    if imports_fmt == _DYLD_CHAINED_IMPORT:
        stride = 4
    elif imports_fmt == _DYLD_CHAINED_IMPORT_ADDEND:
        stride = 8
    elif imports_fmt == _DYLD_CHAINED_IMPORT_ADDEND64:
        stride = 16
    else:
        return set(), False
    ok = True
    for idx in range(imports_count):
        pos = imports_off + idx * stride
        if pos + stride > len(fixup_blob):
            ok = False
            break
        if imports_fmt == _DYLD_CHAINED_IMPORT_ADDEND64:
            raw_val = struct.unpack_from(f"{endian}Q", fixup_blob, pos)[0]
            name_off = (raw_val >> 32) & 0xFFFFFFFF
        else:
            raw_val = struct.unpack_from(f"{endian}I", fixup_blob, pos)[0]
            name_off = (raw_val >> 9) & 0x7FFFFF
        s_pos = symbols_off + name_off
        if s_pos >= len(fixup_blob):
            ok = False
            continue
        nul = fixup_blob.find(b"\x00", s_pos)
        end_s = nul if nul >= 0 else min(len(fixup_blob), s_pos + 512)
        sym = fixup_blob[s_pos:end_s].decode("ascii", errors="ignore")
        if sym:
            syms.add(sym)
    return syms, ok


def _parse_chained_fixups_symbols(fixup_blob: bytes, endian: str) -> set[str]:
    """Extract imported symbol names from ``LC_DYLD_CHAINED_FIXUPS`` payload."""
    syms, _ok = _parse_chained_fixups_checked(fixup_blob, endian)
    return syms


def _parse_segment_sections(
    slice_blob: bytes,
    cmd: int,
    cmd_off: int,
    cmdsize: int,
    endian: str,
    wanted: dict[tuple[bytes, bytes], bytearray | None],
    budget_left: list[int],
) -> set[tuple[bytes, bytes]]:
    """Read bounded target Mach-O section payloads from ``LC_SEGMENT`` / ``LC_SEGMENT_64``."""
    found_keys: set[tuple[bytes, bytes]] = set()
    if cmd == _LC_SEGMENT_64:
        if cmdsize < 72:
            return found_keys
        nsects = min(struct.unpack_from(f"{endian}I", slice_blob, cmd_off + 64)[0], 256)
        sect_cursor = cmd_off + 72
        sect_sz = 80
        off_fmt = f"{endian}Q"
        off_delta = 32  # addr(8)+size(8) followed by offset(I)
    else:
        if cmdsize < 56:
            return found_keys
        nsects = min(struct.unpack_from(f"{endian}I", slice_blob, cmd_off + 48)[0], 256)
        sect_cursor = cmd_off + 56
        sect_sz = 68
        off_fmt = f"{endian}I"
        off_delta = 32  # sectname(16)+segname(16)+addr(4)+size(4)+offset(4)

    for _ in range(nsects):
        if sect_cursor + sect_sz > cmd_off + cmdsize or sect_cursor + sect_sz > len(slice_blob):
            break
        sectname = slice_blob[sect_cursor : sect_cursor + 16].split(b"\x00", 1)[0]
        segname = slice_blob[sect_cursor + 16 : sect_cursor + 32].split(b"\x00", 1)[0]
        if cmd == _LC_SEGMENT_64:
            size = struct.unpack_from(f"{endian}Q", slice_blob, sect_cursor + 40)[0]
            offset = struct.unpack_from(f"{endian}I", slice_blob, sect_cursor + 48)[0]
        else:
            size = struct.unpack_from(f"{endian}I", slice_blob, sect_cursor + 36)[0]
            offset = struct.unpack_from(f"{endian}I", slice_blob, sect_cursor + 40)[0]
        key = (segname, sectname)
        if key in wanted:
            found_keys.add(key)
            buf = wanted[key]
            if (
                buf is not None
                and 0 < size <= _MAX_SECTION_BYTES
                and offset < len(slice_blob)
                and offset + size <= len(slice_blob)
            ):
                take = min(size, max(0, budget_left[0]))
                if take > 0:
                    buf.extend(slice_blob[offset : offset + take])
                    budget_left[0] -= take
        sect_cursor += sect_sz
    del off_fmt, off_delta
    return found_keys


def _scan_macho_cstrings(
    cstrings: list[str],
    all_symbols: set[str],
    objc_selectors: set[str],
    objc_classes: set[str],
    rel_path: str,
) -> list[dict[str, Any]]:
    """Scan bounded Mach-O strings and ObjC metadata into safe redacted finding dicts."""
    hits: list[dict[str, Any]] = []

    # 1. Cleartext HTTP / WS endpoints in __TEXT,__cstring
    cleartext_urls: list[str] = []
    seen_urls: set[str] = set()
    for s in cstrings:
        for m in _WS_URL_RE.finditer(s):
            url = m.group(0)
            host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
            if host in _BENIGN_URL_HOSTS or "PropertyList" in url:
                continue
            if SX._valid_cleartext_url("http://" + url[5:]) and url not in seen_urls:
                seen_urls.add(url)
                cleartext_urls.append(C.redact(url))
                if len(cleartext_urls) >= 15:
                    break
        if len(cleartext_urls) < 15:
            for m in SX._HTTP_URL_RE.finditer(s):
                url = m.group(0)
                host = url.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0].lower()
                if host in _BENIGN_URL_HOSTS or "PropertyList" in url:
                    continue
                if SX._valid_cleartext_url(url) and url not in seen_urls:
                    seen_urls.add(url)
                    cleartext_urls.append(C.redact(url))
                    if len(cleartext_urls) >= 15:
                        break
        if len(cleartext_urls) >= 15:
            break
    if cleartext_urls:
        hits.append({
            "rule_id": "IOS-MACHO-CLEARTEXT",
            "confidence": "likely",
            "evidence": f"{rel_path} __cstring cleartext URL(s): {', '.join(cleartext_urls[:5])}",
            "extra": {"urls": cleartext_urls, "count": len(cleartext_urls)},
        })

    # 2. Hardcoded tokens & high-entropy secret assignments (always masked immediately)
    secret_previews: list[str] = []
    secret_kinds: list[str] = []
    seen_previews: set[str] = set()
    for s in cstrings:
        if any(ph in s for ph in ("%@", "%s", "EXAMPLE", "example", "placeholder", "xxxx")):
            continue
        matched_tok = False
        for tok_kind, tok_re in SX._KNOWN_TOKEN_RES:
            m = tok_re.search(s)
            if m:
                masked = SX._redact_secret_literal(m.group(0), "credential")
                if masked not in seen_previews:
                    seen_previews.add(masked)
                    secret_previews.append(f"{tok_kind}:{masked}")
                    secret_kinds.append(tok_kind)
                matched_tok = True
                break
        if not matched_tok:
            m_kv = SX._BINARY_KV_SECRET_RE.search(s)
            if m_kv:
                key_name, cand = m_kv.group(1), m_kv.group(2)
                if len(cand) >= 12 and "%" not in cand:
                    cls_kind, _cls_sev, _cls_conf, _cls_reason = SEC.classify(
                        cand, key_hint=key_name, min_length=12
                    )
                    if cls_kind == "credential":
                        masked = SX._redact_secret_literal(cand, cls_kind)
                        preview = f"{key_name}={masked}"
                        if preview not in seen_previews:
                            seen_previews.add(preview)
                            secret_previews.append(preview)
                            secret_kinds.append(key_name)
        if len(secret_previews) >= 10:
            break
    if secret_previews:
        hits.append({
            "rule_id": "IOS-MACHO-SECRET",
            "confidence": "likely",
            "evidence": f"{rel_path} __cstring credential pattern(s): {', '.join(secret_previews[:4])}",
            "extra": {"secret_previews": secret_previews, "kinds": sorted(set(secret_kinds))},
        })

    # 3. Unparameterized SQL format strings
    sql_hits: list[str] = []
    for s in cstrings:
        if _SQL_FORMAT_RE.search(s):
            sql_hits.append(C.redact(s[:140]))
            if len(sql_hits) >= 5:
                break
    if sql_hits:
        hits.append({
            "rule_id": "IOS-MACHO-SQL-INJECTION",
            "confidence": "potential",
            "evidence": f"{rel_path} __cstring SQL format string(s): {sql_hits[0]}",
            "extra": {"sql_samples": sql_hits},
        })

    # 4. ECB mode & CommonCrypto APIs
    ccrypt_syms = sorted({sym.lstrip("_") for sym in all_symbols if sym in _CCRYPT_SYMS})
    if ccrypt_syms:
        hits.append({
            "rule_id": "IOS-MACHO-CRYPTO-CCRYPT",
            "confidence": "potential",
            "evidence": f"{rel_path} references CommonCrypto API(s): {', '.join(ccrypt_syms[:6])}",
            "extra": {"symbols": ccrypt_syms},
        })
    ecb_hits: list[str] = []
    if "_kCCOptionECBMode" in all_symbols or "kCCOptionECBMode" in all_symbols:
        ecb_hits.append("kCCOptionECBMode (symbol)")
    for s in cstrings:
        for tok in _ECB_LITERALS:
            if tok in s and tok not in ecb_hits:
                ecb_hits.append(tok)
    if ecb_hits:
        hits.append({
            "rule_id": "IOS-MACHO-CRYPTO-ECB",
            "confidence": "likely" if ccrypt_syms else "potential",
            "evidence": f"{rel_path} ECB cipher indicator(s): {', '.join(ecb_hits[:5])}",
            "extra": {"indicators": ecb_hits, "paired_cccrypt": bool(ccrypt_syms)},
        })

    # 5. Deprecated UIWebView
    uiwv_refs: list[str] = []
    if any("UIWebView" in sym for sym in all_symbols) or "UIWebView" in objc_classes:
        uiwv_refs.append("UIWebView class/symbol")
    if "stringByEvaluatingJavaScriptFromString:" in objc_selectors:
        uiwv_refs.append("stringByEvaluatingJavaScriptFromString:")
    if not uiwv_refs and any("UIWebView" in s for s in cstrings):
        uiwv_refs.append("UIWebView string")
    if uiwv_refs:
        strong_wv = any("class/symbol" in x or "stringByEvaluatingJavaScript" in x for x in uiwv_refs)
        hits.append({
            "rule_id": "IOS-MACHO-UIWEBVIEW",
            "confidence": "likely" if strong_wv else "potential",
            "evidence": f"{rel_path} UIWebView reference(s): {', '.join(uiwv_refs[:4])}",
            "extra": {"references": uiwv_refs},
        })

    # 6. Deprecated NSURLRequest allowsAnyHTTPSCertificateForHost:
    allow_any_refs = sorted(
        {
            sel for sel in (objc_selectors | all_symbols)
            if "allowsAnyHTTPSCertificate" in sel
        }
        | {s[:80] for s in cstrings if "allowsAnyHTTPSCertificateForHost" in s}
    )
    if allow_any_refs:
        hits.append({
            "rule_id": "IOS-MACHO-ALLOW-ANY-HTTPS",
            "confidence": "likely",
            "evidence": f"{rel_path} dangerous TLS bypass selector: {', '.join(allow_any_refs[:4])}",
            "extra": {"selectors": allow_any_refs[:10]},
        })

    # 7. Custom SecTrust / URLSession auth challenge surface
    tls_refs = sorted(
        {
            sym.lstrip("_") for sym in all_symbols
            if sym.lstrip("_").startswith(("SecTrustEvaluate", "SecTrustSetAnchorCertificates", "SecTrustCopyPublicKey"))
        }
        | {
            sel for sel in objc_selectors
            if sel in {
                "URLSession:didReceiveChallenge:completionHandler:",
                "URLSession:task:didReceiveChallenge:completionHandler:",
                "connection:willSendRequestForAuthenticationChallenge:",
                "connection:didReceiveAuthenticationChallenge:",
            }
        }
    )
    if tls_refs:
        hits.append({
            "rule_id": "IOS-MACHO-TLS-VALIDATION",
            "confidence": "potential",
            "evidence": f"{rel_path} custom TLS validation / challenge handler(s): {', '.join(tls_refs[:6])}",
            "extra": {"apis": tls_refs[:16]},
        })

    # 8. UIPasteboard / NSUserDefaults / UIDocumentPickerViewController / Custom Keyboard APIs
    pb_refs = sorted(
        {c for c in objc_classes if c == "UIPasteboard"}
        | {s for s in objc_selectors if s in {"generalPasteboard", "pasteboardWithName:create:", "setItems:options:"}}
        | {sym for sym in all_symbols if "UIPasteboard" in sym}
    )
    if pb_refs:
        hits.append({
            "rule_id": "IOS-MACHO-PASTEBOARD",
            "confidence": "potential",
            "evidence": f"{rel_path} clipboard API reference(s): {', '.join(pb_refs[:5])}",
            "extra": {"apis": pb_refs[:10]},
        })

    ud_refs = sorted(
        {c for c in objc_classes if c == "NSUserDefaults"}
        | {s for s in objc_selectors if s in {"standardUserDefaults", "initWithSuiteName:"}}
        | {sym for sym in all_symbols if "NSUserDefaults" in sym}
    )
    if ud_refs:
        hits.append({
            "rule_id": "IOS-MACHO-NSUSERDEFAULTS",
            "confidence": "potential",
            "evidence": f"{rel_path} NSUserDefaults reference(s): {', '.join(ud_refs[:5])}",
            "extra": {"apis": ud_refs[:10]},
        })

    dp_refs = sorted(
        {c for c in objc_classes if c == "UIDocumentPickerViewController"}
        | {
            s for s in objc_selectors
            if s in {
                "documentPicker:didPickDocumentsAtURLs:",
                "documentPicker:didPickDocumentAtURL:",
                "initForOpeningContentTypes:",
                "initWithDocumentTypes:inMode:",
            }
        }
        | {sym for sym in all_symbols if "UIDocumentPickerViewController" in sym}
    )
    if dp_refs:
        hits.append({
            "rule_id": "IOS-MACHO-DOCUMENT-PICKER",
            "confidence": "potential",
            "evidence": f"{rel_path} UIDocumentPickerViewController reference(s): {', '.join(dp_refs[:5])}",
            "extra": {"apis": dp_refs[:10]},
        })

    kb_refs = sorted(
        {c for c in objc_classes if c == "UIInputViewController"}
        | {
            s for s in objc_selectors
            if s in {
                "application:shouldAllowExtensionPointIdentifier:",
                "requestSupplementaryLexiconWithCompletion:",
            }
        }
        | {sym for sym in all_symbols if "UIInputViewController" in sym}
    )
    if kb_refs:
        hits.append({
            "rule_id": "IOS-MACHO-CUSTOM-KEYBOARD",
            "confidence": "potential",
            "evidence": f"{rel_path} custom keyboard/extension API reference(s): {', '.join(kb_refs[:5])}",
            "extra": {"apis": kb_refs[:10]},
        })

    # 9. Anti-debug symbols & indicators (strong vs sysctl-only nuance)
    strong_ad = sorted(
        {sym.lstrip("_") for sym in all_symbols if sym in {"_ptrace", "ptrace", "_task_get_exception_ports", "task_get_exception_ports"}}
        | {s for s in cstrings if any(tok in s for tok in ("PT_DENY_ATTACH", "P_TRACED", "KERN_PROC"))}
    )
    sysctl_ad = sorted(
        {sym.lstrip("_") for sym in all_symbols if sym in {"_sysctl", "sysctl", "_sysctlbyname", "sysctlbyname"}}
    )
    if strong_ad:
        hits.append({
            "rule_id": "IOS-MACHO-ANTIDEBUG",
            "confidence": "likely",
            "evidence": f"{rel_path} strong anti-debug indicator(s): {', '.join((strong_ad + sysctl_ad)[:6])}",
            "extra": {
                "apis": (strong_ad + sysctl_ad)[:10],
                "antidebug_strength": "strong",
                "positive": True,
            },
        })
    elif sysctl_ad:
        hits.append({
            "rule_id": "IOS-MACHO-ANTIDEBUG",
            "confidence": "potential",
            "evidence": f"{rel_path} imports sysctl ({', '.join(sysctl_ad[:4])}); verify whether P_TRACED check is present",
            "extra": {
                "apis": sysctl_ad[:10],
                "antidebug_strength": "sysctl_only",
                "positive": False,
            },
        })

    return hits


def _parse_symtab(
    slice_blob: bytes,
    symoff: int,
    nsyms: int,
    stroff: int,
    strsize: int,
    *,
    is_64: bool,
    endian: str,
) -> tuple[set[str], set[str]]:
    """Parse ``LC_SYMTAB`` nlist/nlist_64 records into undefined vs defined names.

    Returns ``(undefined_names, defined_names)``.  Undefined symbols
    (``N_TYPE`` ``N_UNDF``/``N_PBUD``) are the binary's true imports; every
    other non-stab record (external or local, absolute or section-based) is a
    defined symbol that must never count as an import.  Debug stabs records
    (high ``n_type`` bits) never carry symbol references and are skipped.
    Every read is bounded by the slice and string-table sizes.
    """
    undefined: set[str] = set()
    defined: set[str] = set()
    entry_sz = 16 if is_64 else 12
    max_recs = _MAX_SYMTAB_BYTES // entry_sz
    n_recs = min(nsyms, max_recs)
    if nsyms <= 0:
        return undefined, defined
    if symoff <= 0 or symoff + n_recs * entry_sz > len(slice_blob):
        return undefined, defined
    strtab_ok = (
        0 < strsize <= _MAX_SYMTAB_BYTES
        and 0 < stroff
        and stroff + strsize <= len(slice_blob)
    )
    strtab = slice_blob[stroff : stroff + strsize] if strtab_ok else b""
    val_fmt = "Q" if is_64 else "I"
    for idx in range(n_recs):
        rec_off = symoff + idx * entry_sz
        try:
            n_strx, n_type, _n_sect, _n_desc, n_value = struct.unpack_from(
                f"{endian}IBBH{val_fmt}", slice_blob, rec_off,
            )
        except struct.error:
            break
        if n_type & _N_STAB_MASK:
            continue
        if n_strx <= 0 or n_strx >= len(strtab):
            continue
        # Bound every name read so a pathological record cannot scan the table.
        nul = strtab.find(b"\x00", n_strx, min(len(strtab), n_strx + 512))
        end = nul if nul >= 0 else min(len(strtab), n_strx + 512)
        name = strtab[n_strx:end].decode("ascii", errors="ignore").strip()
        if not name:
            continue
        ntype = n_type & _N_TYPE_MASK
        # In Mach-O nlist records, N_UNDF with non-zero n_value denotes a
        # common symbol (tentative definition), not an undefined import.
        if ntype == _N_TYPE_PBUD or (ntype == _N_TYPE_UNDF and n_value == 0):
            if len(undefined) < _MAX_STRINGS:
                undefined.add(name)
        else:
            if len(defined) < _MAX_STRINGS:
                defined.add(name)
    return undefined, defined


def parse_macho(
    source: Path | str | bytes,
    *,
    max_bytes: int = MACHO_MAX_BYTES,
) -> MachoInfo | None:
    """Parse a bounded Mach-O binary from ``Path`` or ``bytes`` without execution."""
    if isinstance(source, (bytes, bytearray)):
        if len(source) > max_bytes:
            return None
        raw = bytes(source)
    else:
        p = Path(source)
        if not p.is_file() or p.is_symlink():
            return None
        try:
            if p.stat().st_size > max_bytes:
                return None
            with open(p, "rb") as fh:
                raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                return None
        except OSError:
            return None

    slice_blob, slice_offset = _select_macho_slice(raw)
    if len(slice_blob) < 28:
        return None
    magic_le = struct.unpack_from("<I", slice_blob, 0)[0]
    magic_be = struct.unpack_from(">I", slice_blob, 0)[0]
    if magic_le in (_MH_MAGIC, _MH_MAGIC_64):
        endian = "<"
        is_64 = magic_le == _MH_MAGIC_64
    elif magic_be in (_MH_MAGIC, _MH_MAGIC_64):
        endian = ">"
        is_64 = magic_be == _MH_MAGIC_64
    else:
        return None

    hdr_fmt = f"{endian}IIIIIIII" if is_64 else f"{endian}IIIIIII"
    hdr_sz = struct.calcsize(hdr_fmt)
    if len(slice_blob) < hdr_sz:
        return None
    hdr = struct.unpack_from(hdr_fmt, slice_blob, 0)
    cputype = hdr[1]
    filetype = hdr[3]
    ncmds = min(hdr[4], _MAX_LOAD_COMMANDS)
    sizeofcmds = hdr[5]
    flags = hdr[6]
    arch = _CPU_NAMES.get(cputype, f"0x{cputype:x}")

    cmd_cursor = hdr_sz
    cmds_end = min(len(slice_blob), hdr_sz + sizeofcmds)
    has_enc = False
    cryptid: int | None = None
    symtab_imports: set[str] = set()
    symtab_defined: set[str] = set()
    bind_symbols: set[str] = set()
    export_symbols: set[str] = set()
    symtab_resolved = False
    dyld_imports_resolved = False
    dyld_failed = False
    exports_resolved = False
    entitlements: dict[str, Any] = {}

    section_bufs: dict[tuple[bytes, bytes], bytearray] = {
        (b"__TEXT", b"__cstring"): bytearray(),
        (b"__TEXT", b"__objc_methnames"): bytearray(),
        (b"__TEXT", b"__objc_classname"): bytearray(),
    }
    section_budget = [_MAX_TOTAL_SECTION_BYTES]
    seen_objc_classlist = False
    seg_cmds = 0

    for _ in range(ncmds):
        if cmd_cursor + 8 > cmds_end:
            break
        cmd, cmdsize = struct.unpack_from(f"{endian}II", slice_blob, cmd_cursor)
        if cmdsize < 8 or cmd_cursor + cmdsize > cmds_end:
            break
        if cmd in (_LC_ENCRYPTION_INFO, _LC_ENCRYPTION_INFO_64) and cmdsize >= 20:
            has_enc = True
            _cryptoff, _cryptsize, cryptid = struct.unpack_from(f"{endian}III", slice_blob, cmd_cursor + 8)
        elif cmd == _LC_CODE_SIGNATURE and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(f"{endian}II", slice_blob, cmd_cursor + 8)
            ent = _parse_entitlements_codesig(slice_blob, dataoff, datasize) if dataoff > 0 else {}
            if ent:
                entitlements = ent
        elif cmd == _LC_SYMTAB and cmdsize >= 24:
            symoff, nsyms, stroff, strsize = struct.unpack_from(f"{endian}IIII", slice_blob, cmd_cursor + 8)
            entry_sz = 16 if is_64 else 12
            max_recs = _MAX_SYMTAB_BYTES // entry_sz
            # An empty symtab (nsyms == 0) is a readable empty table unless a
            # dyld bind/chained-fixups command failed; non-empty tables count
            # only when they fit within the bounded entry cap and both the
            # nlist array and its string table are readable in bounds.
            if nsyms == 0:
                symtab_resolved = True
            elif nsyms <= max_recs:
                table_readable = (
                    0 < symoff and symoff + nsyms * entry_sz <= len(slice_blob)
                )
                strtab_readable = (
                    0 < strsize <= _MAX_SYMTAB_BYTES
                    and 0 < stroff
                    and stroff + strsize <= len(slice_blob)
                )
                if table_readable and strtab_readable:
                    symtab_imports, symtab_defined = _parse_symtab(
                        slice_blob, symoff, nsyms, stroff, strsize, is_64=is_64, endian=endian,
                    )
                    symtab_resolved = True
        elif cmd in (_LC_DYLD_INFO, _LC_DYLD_INFO_ONLY) and cmdsize >= 48:
            # dyld_info_command: rebase_off/size, bind_off/size, weak_bind_off/size,
            # lazy_bind_off/size, export_off/size (10 uint32 fields after cmd/cmdsize)
            vals = struct.unpack_from(f"{endian}10I", slice_blob, cmd_cursor + 8)
            for off_idx in (2, 4, 6):  # bind, weak_bind, lazy_bind
                b_off, b_sz = vals[off_idx], vals[off_idx + 1]
                if b_sz == 0:
                    continue
                if 0 < b_off and b_sz <= _MAX_DYLD_BLOB_BYTES and b_off + b_sz <= len(slice_blob):
                    parsed_b, bind_ok = _parse_dyld_bind_symbols_checked(
                        slice_blob[b_off : b_off + b_sz]
                    )
                    if parsed_b:
                        bind_symbols.update(parsed_b)
                    if bind_ok and parsed_b:
                        dyld_imports_resolved = True
                    elif not bind_ok:
                        dyld_failed = True
                else:
                    dyld_failed = True
            exp_off, exp_sz = vals[8], vals[9]
            if 0 < exp_off and 0 < exp_sz <= _MAX_DYLD_BLOB_BYTES and exp_off + exp_sz <= len(slice_blob):
                parsed_e = _parse_dyld_export_trie(slice_blob[exp_off : exp_off + exp_sz])
                export_symbols.update(parsed_e)
                exports_resolved = True
        elif cmd == _LC_DYLD_EXPORTS_TRIE and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(f"{endian}II", slice_blob, cmd_cursor + 8)
            if 0 < dataoff and 0 < datasize <= _MAX_DYLD_BLOB_BYTES and dataoff + datasize <= len(slice_blob):
                export_symbols.update(_parse_dyld_export_trie(slice_blob[dataoff : dataoff + datasize]))
                exports_resolved = True
        elif cmd == _LC_DYLD_CHAINED_FIXUPS and cmdsize >= 16:
            dataoff, datasize = struct.unpack_from(f"{endian}II", slice_blob, cmd_cursor + 8)
            if 0 < dataoff and 0 < datasize <= _MAX_DYLD_BLOB_BYTES and dataoff + datasize <= len(slice_blob):
                cf_syms, cf_ok = _parse_chained_fixups_checked(
                    slice_blob[dataoff : dataoff + datasize], endian,
                )
                if cf_ok and cf_syms:
                    bind_symbols.update(cf_syms)
                    dyld_imports_resolved = True
                elif not cf_ok:
                    dyld_failed = True
            elif datasize > 0:
                dyld_failed = True
        elif cmd in (_LC_SEGMENT, _LC_SEGMENT_64) and seg_cmds < _MAX_SEGMENT_COMMANDS:
            seg_cmds += 1
            # Value None marks presence-only sections so we do not allocate or burn section_budget
            presence_only: dict[tuple[bytes, bytes], bytearray | None] = {
                (b"__DATA", b"__objc_classlist"): None,
                (b"__DATA_CONST", b"__objc_classlist"): None,
                (b"__AUTH_CONST", b"__objc_classlist"): None,
            }
            all_wanted: dict[tuple[bytes, bytes], bytearray | None] = {**section_bufs, **presence_only}
            found = _parse_segment_sections(slice_blob, cmd, cmd_cursor, cmdsize, endian, all_wanted, section_budget)
            if found & set(presence_only):
                seen_objc_classlist = True
        cmd_cursor += cmdsize

    imports_resolved = (not dyld_failed) and (symtab_resolved or dyld_imports_resolved)
    import_symbols = symtab_imports | bind_symbols
    # Reference scans (CommonCrypto/UIWebView/anti-debug indicators) look at
    # every visible symbol, but only undefined imports may satisfy the
    # unsafe-import rules: an exported or locally defined name is not an import.
    all_symbols = import_symbols | symtab_defined | export_symbols
    symbols_resolved = bool(imports_resolved or exports_resolved)

    # Skip encrypted __TEXT section scanning when FairPlay cryptid != 0
    is_encrypted = has_enc and cryptid not in (None, 0)
    cstrings: list[str] = []
    objc_sels: list[str] = []
    objc_cls: list[str] = []
    if not is_encrypted:
        if section_bufs[(b"__TEXT", b"__cstring")]:
            cstrings = _read_cstrings(bytes(section_bufs[(b"__TEXT", b"__cstring")]), min_len=3)
        if section_bufs[(b"__TEXT", b"__objc_methnames")]:
            objc_sels = _read_cstrings(bytes(section_bufs[(b"__TEXT", b"__objc_methnames")]), min_len=2)
        if section_bufs[(b"__TEXT", b"__objc_classname")]:
            objc_cls = _read_cstrings(bytes(section_bufs[(b"__TEXT", b"__objc_classname")]), min_len=2)

    is_objc = (
        any(sym in import_symbols for sym in _OBJC_INDICATOR_SYMS)
        or seen_objc_classlist
        or bool(objc_sels)
        or bool(objc_cls)
    )
    # Only claim stack canary / ARC absence when runtime imports were actually resolved
    has_canary = any(sym in import_symbols for sym in _CANARY_SYMS) if imports_resolved else None
    has_arc = (any(sym in import_symbols for sym in _ARC_SYMS) if is_objc else None) if imports_resolved else None

    unsafe_imports: dict[str, list[str]] = {}
    if import_symbols:
        for rule_id, names in _UNSAFE_IMPORT_RULES.items():
            matched = sorted({n.lstrip("_") for n in names if n in import_symbols})
            if matched:
                unsafe_imports[rule_id] = matched

    str_hits = _scan_macho_cstrings(
        cstrings,
        all_symbols,
        set(objc_sels),
        set(objc_cls),
        rel_path="Mach-O",
    )

    return MachoInfo(
        arch=arch,
        is_64bit=is_64,
        flags=flags,
        has_pie=bool(flags & _MH_PIE),
        has_encryption_info=has_enc,
        cryptid=cryptid,
        symbols_resolved=symbols_resolved,
        has_canary=has_canary,
        has_arc=has_arc,
        is_objc=is_objc,
        unsafe_imports=unsafe_imports,
        entitlements=entitlements,
        slice_offset=slice_offset,
        slice_size=len(slice_blob),
        filetype=filetype,
        exports=sorted(export_symbols)[:512],
        imports_resolved=imports_resolved,
        exports_resolved=exports_resolved,
        objc_selectors=objc_sels[:2048],
        objc_classes=objc_cls[:512],
        string_findings=str_hits,
    )


def _mk_ios(rule_id: str, confidence: str, evidence: str, *, location: str, extra: dict[str, Any] | None = None) -> dict[str, Any]:
    meta = IOS_RULE_META[rule_id]
    return {
        "rule_id": rule_id,
        "title": meta["title"],
        "severity": meta["severity"],
        "confidence": confidence,
        "masvs": meta["masvs"],
        "cwe": meta.get("cwe", ""),
        "evidence": C.redact(str(evidence)),
        "location": location,
        "snippet": "",
        "source": "static",
        "description": meta["description"],
        "impact": meta["impact"],
        "remediation": meta["remediation"],
        "verify": meta["verify"],
        "extra": dict(extra or {}),
    }


def evaluate_macho(
    info: MachoInfo,
    rel_path: str = "Mach-O",
    *,
    bundle_role: str = "app",
) -> list[dict[str, Any]]:
    """Convert ``MachoInfo`` hardening, symbol, ObjC metadata, and string observations into findings."""
    findings: list[dict[str, Any]] = []
    if not info.has_pie and info.filetype != _MH_DYLIB:
        findings.append(
            _mk_ios(
                "IOS-MACHO-NO-PIE",
                "confirmed",
                f"{rel_path} ({info.arch}) header flags=0x{info.flags:x} lack MH_PIE",
                location=rel_path,
                extra={"arch": info.arch, "flags": info.flags},
            )
        )
    if info.imports_resolved and info.has_canary is False:
        findings.append(
            _mk_ios(
                "IOS-MACHO-NO-CANARY",
                "potential",
                f"{rel_path} ({info.arch}) symbol table lacks ___stack_chk_guard/___stack_chk_fail",
                location=rel_path,
                extra={"arch": info.arch},
            )
        )
    if info.imports_resolved and info.has_arc is False:
        findings.append(
            _mk_ios(
                "IOS-MACHO-NO-ARC",
                "potential",
                f"{rel_path} ({info.arch}) Objective-C symbols present without _objc_release/_objc_retain",
                location=rel_path,
                extra={"arch": info.arch},
            )
        )
    if info.has_encryption_info and info.cryptid not in (None, 0):
        findings.append(
            _mk_ios(
                "IOS-MACHO-ENCRYPTED",
                "confirmed",
                f"{rel_path} ({info.arch}) has FairPlay cryptid={info.cryptid}",
                location=rel_path,
                extra={"arch": info.arch, "cryptid": info.cryptid},
            )
        )
    elif bundle_role == "app":
        findings.append(
            _mk_ios(
                "IOS-MACHO-UNENCRYPTED",
                "confirmed",
                f"{rel_path} ({info.arch}) cryptid={info.cryptid if info.cryptid is not None else 'none'} (unencrypted Mach-O)",
                location=rel_path,
                extra={"arch": info.arch, "cryptid": info.cryptid},
            )
        )

    for rule_id, syms in sorted(info.unsafe_imports.items()):
        findings.append(
            _mk_ios(
                rule_id,
                "likely" if rule_id != "IOS-MACHO-DYNAMIC-LOADER-IMPORT" else "potential",
                f"{rel_path} imports: {', '.join(syms[:8])}",
                location=rel_path,
                extra={"arch": info.arch, "symbols": syms},
            )
        )

    for hit in info.string_findings:
        ev = str(hit.get("evidence") or "")
        if ev.startswith("Mach-O "):
            ev = f"{rel_path} {ev[len('Mach-O '):]}"
        extra = dict(hit.get("extra") or {})
        extra["arch"] = info.arch
        findings.append(
            _mk_ios(
                str(hit["rule_id"]),
                str(hit["confidence"]),
                ev,
                location=rel_path,
                extra=extra,
            )
        )
    return findings


def run_rizin_macho(binary_path: Path, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Optional offline ``rizin`` Mach-O header/import check (subprocess-isolated, unavailable-safe)."""
    import os
    import secrets
    import subprocess

    c = C.as_config(cfg)
    rz_bin = str(c.get("analyzers.rizin.binary") or "rizin")
    resolved = C.which(rz_bin)
    container_identity: dict[str, str] | None = None
    container_img = None
    if not resolved and rz_bin == "rizin":
        # The sidecar's digest pin is enforced inside this resolution; the
        # captured identity is recorded on the result so the static artefact
        # names the exact image that inspected the Mach-O binary.
        container_identity = C.analyzer_container_identity(c)
        container_img = str(container_identity.get("analyzer_container")) if container_identity else None
    if not resolved and not container_img:
        return {"available": False, "status": "unavailable", "reason": f"{rz_bin} binary not installed"}
    if not binary_path.is_file() or binary_path.is_symlink():
        return {"available": True, "status": "error", "reason": f"invalid binary path: {binary_path}"}
    container_name = ""
    if container_img:
        container_name = f"secaudit-rzm-{os.getpid()}-{secrets.token_hex(4)}"
        cmd = C.docker_analyzer_run_cmd(
            container_img,
            ["rizin", "-q", "-2", "-c", "iIj;iij", "/in/target.bin"],
            mounts=((binary_path, "/in/target.bin"),),
            container_name=container_name,
        )
    else:
        cmd = [resolved, "-q", "-2", "-c", "iIj;iij", str(binary_path)]
    try:
        # The raw tool listing is stored as evidence and masked at the point
        # of consumption, so the capture must stay byte-exact (masking
        # opt-out).
        res = C.run(
            cmd,
            env=C.child_env(c),
            timeout=min(120, int(c.get("analyzers.rizin.timeout_sec", 120) or 120)),
            redact_output=False,
        )
    except subprocess.TimeoutExpired as exc:
        if container_name:
            C.docker_rm_force(container_name)
        return {"available": True, "status": "error", "reason": C.redact(str(exc)[:200])}
    except (OSError, ValueError) as exc:
        return {"available": True, "status": "error", "reason": C.redact(str(exc)[:200])}
    if res.returncode == 124 and container_name:
        C.docker_rm_force(container_name)
    if res.returncode != 0:
        return {"available": True, "status": "error", "reason": C.redact(res.stderr[:200] or "rizin failed")}
    out: dict[str, Any] = {
        "available": True,
        "status": "ok",
        "stdout": C.redact(res.stdout[:65536]),
    }
    if container_identity:
        out["container"] = C.redact_data(dict(container_identity))
    return out


def run_ipsw_info(ipa_path: Path, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Optional offline ``ipsw`` Mach-O/entitlement helper (subprocess-isolated, unavailable-safe)."""
    c = C.as_config(cfg)
    ipsw_bin = str(c.get("analyzers.ipsw.binary", "") or "ipsw")
    resolved = C.which(ipsw_bin)
    if not resolved:
        return {"available": False, "status": "unavailable", "reason": f"{ipsw_bin} binary not installed"}
    if not ipa_path.is_file():
        return {"available": True, "status": "error", "reason": f"IPA not found: {ipa_path}"}
    try:
        # Stored as evidence and masked at the point of consumption: keep the
        # capture byte-exact (masking opt-out).
        res = C.run(
            [resolved, "macho", "info", str(ipa_path)],
            env=C.child_env(c),
            timeout=120,
            redact_output=False,
        )
    except (OSError, ValueError) as exc:
        return {"available": True, "status": "error", "reason": C.redact(str(exc)[:200])}
    if res.returncode != 0:
        return {"available": True, "status": "error", "reason": C.redact(res.stderr[:200] or "ipsw failed")}
    return {"available": True, "status": "ok", "stdout": C.redact(res.stdout[:65536])}
