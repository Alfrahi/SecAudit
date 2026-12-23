"""Bounded offline ECMA-335 (.NET) managed metadata and IL method recovery.

Optional semantic extractor behind the cross-platform static stage
(``static_crossplatform``) for Xamarin/.NET MAUI managed assemblies.  This is
a pure-Python stdlib-only leaf module: it implements the documented
ECMA-335 (ISO/IEC 23271) on-disk formats from the public specification and
bundles no external code, tool, or network dependency.

What is recovered (never full decompilation):

* bounded PE32/PE32+ header and section-table parsing (RVA -> file offset);
* the CLR (COM) header and ``BSJB`` metadata streams;
* the ``#~``/``#-`` table-stream row layout for the tables required to
  enumerate ``Module``, ``TypeRef``, ``TypeDef``, ``MethodDef``, and
  ``MemberRef`` rows (tables 0x00..0x0A);
* bounded IL instruction-stream decoding over the full ECMA-335
  operand-size table, tracking ``ldstr``, ``call``/``callvirt``/``newobj``,
  and ``ldftn``/``ldvirtftn`` instructions with their IL offsets.

Two evidence-backed signals are derived, both carrying instruction/source
provenance (assembly, declaring type, method, IL offset, metadata token):

* TLS validation override — a method installs a certificate-validation
  callback delegate whose referenced method body is provably constant-true
  (``ldc.i4.1; ret``), the IL shape of a trust-all validator;
* cleartext transfer — the same method body loads a cleartext ``http``/``ws``
  string literal and calls a known network-send member.

Every failure mode degrades to an explicit ``unsupported``/``interrupted``
state with a reason instead of an exception or a silent partial claim, and
resource use is bounded by the caps below (mirrored in ``static_crossplatform``
coverage as ``semantic_recovery``).  Strings/config extraction is never
replaced: a failed or disabled semantic pass simply leaves the pre-existing
string-level findings in place.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field, replace as _dc_replace
from typing import Any, Callable

# Resource caps.  All limits are on already-bounded in-memory blobs; the
# caps bound CPU work (rows enumerated, IL bytes decoded) so a hostile
# assembly cannot multiply the intended scan profile.
DOTNET_SEMANTIC_MAX_PE_SECTIONS = 96
DOTNET_SEMANTIC_MAX_TABLE_ROWS_TOTAL = 1_000_000
DOTNET_SEMANTIC_MAX_METHOD_ROWS = 8192
DOTNET_SEMANTIC_MAX_METHODREF_ROWS = 65_536
DOTNET_SEMANTIC_MAX_TYPEDEF_ROWS = 16_384
DOTNET_SEMANTIC_MAX_METHOD_IL_BYTES = 256 * 1024
DOTNET_SEMANTIC_MAX_METHOD_DECODE_BYTES = 64 * 1024
DOTNET_SEMANTIC_MAX_TOTAL_IL_BYTES = 1024 * 1024
DOTNET_SEMANTIC_MAX_STRINGS_READ = 4096
DOTNET_SEMANTIC_MAX_NAME_CHARS = 1024
DOTNET_SEMANTIC_MAX_SIGNALS = 32
DOTNET_SEMANTIC_MAX_SETTER_SITES = 256

# Metadata-table row counts at or above these widths widen the corresponding
# indexes (ECMA-335 II.24.2.6); counts are read from the ``#~`` Valid mask
# regardless of whether the table itself is traversed.
_WIDE = 0x10000

# Coded-index groups touched by the traversed tables.  Tag width is
# ceil(log2(len(tables))) bits; the index is 4 bytes when any member table
# can hold >= 2**(16 - tag_bits) rows.
_TYPEDEF_OR_REF_TABLES = (0x02, 0x01, 0x1B)  # TypeDef, TypeRef, TypeSpec
_RESOLUTION_SCOPE_TABLES = (0x00, 0x1A, 0x23, 0x01)  # Module, ModuleRef, AssemblyRef, TypeRef
_CODING_BITS = 2  # both groups above tag 4 tables with 2 bits

# --- IL operand sizes (ECMA-335 Partition III) ------------------------------
# Single-byte opcode -> operand size in bytes.  Opcodes absent from this map
# are unassigned in the specification; decoding a body that reaches one stops
# there and the body is counted as undecoded (never guessed through).


def _il_operand_sizes() -> tuple[dict[int, int], dict[int, int]]:
    """Build the single-byte and ``0xFE``-prefixed IL operand-size tables."""
    one: dict[int, int] = {}
    for op in range(0x00, 0x0E):  # nop .. stloc.3
        one[op] = 0
    one.update({0x0E: 1, 0x0F: 1, 0x10: 1, 0x11: 1, 0x12: 1, 0x13: 1})
    for op in range(0x14, 0x1F):  # ldnull .. ldc.i4.8
        one[op] = 0
    one.update({0x1F: 1, 0x20: 4, 0x21: 8, 0x22: 4, 0x23: 8})
    for op in (0x25, 0x26):  # dup, pop
        one[op] = 0
    one.update({0x27: 4, 0x28: 4, 0x29: 4})
    one[0x2A] = 0  # ret
    for op in range(0x2B, 0x38):  # * .s branch family
        one[op] = 1
    for op in range(0x38, 0x45):  # branch family
        one[op] = 4
    one[0x45] = -1  # switch: variable (uint32 count + count targets)
    for op in range(0x46, 0x6F):  # ldind/stind/arith/conv.i1..conv.u8
        one[op] = 0
    one.update({0x6F: 4, 0x70: 4, 0x71: 4, 0x72: 4, 0x73: 4, 0x74: 4, 0x75: 4})
    one[0x76] = 0
    one.update({0x79: 4, 0x7A: 0, 0x7B: 4, 0x7C: 4, 0x7D: 4, 0x7E: 4, 0x7F: 4, 0x80: 4, 0x81: 4})
    for op in range(0x82, 0x8C):  # conv.ovf.*
        one[op] = 0
    one.update({0x8C: 4, 0x8D: 4, 0x8E: 0, 0x8F: 4})
    for op in range(0x90, 0xA3):  # ldelem.*/stelem.*
        one[op] = 0
    one.update({0xA3: 4, 0xA4: 4, 0xA5: 4})
    for op in range(0xB3, 0xBB):  # conv.ovf.i1 .. conv.ovf.u8
        one[op] = 0
    one[0xC2] = 4  # refanyval
    one[0xC3] = 0  # ckfinite
    one[0xC6] = 4  # mkrefany
    one[0xD0] = 4  # ldtoken
    for op in range(0xD1, 0xDD):  # conv.u2 .. endfinally
        one[op] = 0
    one[0xDD] = 4  # leave
    one[0xDE] = 1  # leave.s
    one[0xDF] = 0  # stind.i
    one[0xE0] = 0  # conv.u

    two: dict[int, int] = {
        0xFE00 | 0x00: 0, 0xFE00 | 0x01: 0, 0xFE00 | 0x02: 0,
        0xFE00 | 0x03: 0, 0xFE00 | 0x04: 0, 0xFE00 | 0x05: 0,
        0xFE00 | 0x06: 4, 0xFE00 | 0x07: 4,  # ldftn, ldvirtftn
        0xFE00 | 0x09: 2, 0xFE00 | 0x0A: 2, 0xFE00 | 0x0B: 2,
        0xFE00 | 0x0C: 2, 0xFE00 | 0x0D: 2, 0xFE00 | 0x0E: 2,
        0xFE00 | 0x0F: 0,  # localloc
        0xFE00 | 0x11: 0,  # endfilter
        0xFE00 | 0x12: 1, 0xFE00 | 0x13: 0, 0xFE00 | 0x14: 0,  # unaligned., volatile., tail.
        0xFE00 | 0x15: 4, 0xFE00 | 0x16: 4,  # initobj, constrained.
        0xFE00 | 0x17: 0, 0xFE00 | 0x18: 0,  # cpblk, initblk
        0xFE00 | 0x19: 1, 0xFE00 | 0x1A: 0,  # no., rethrow
        0xFE00 | 0x1C: 4, 0xFE00 | 0x1D: 0, 0xFE00 | 0x1E: 0,  # sizeof, refanytype, readonly.
    }
    return one, two


_IL_OPERAND_SIZES, _IL2_OPERAND_SIZES = _il_operand_sizes()

# Opcodes the signal detectors observe, by operand kind.
_OP_LDSTR = 0x72
_OP_CALLS = frozenset({0x28, 0x6F, 0x73})  # call, callvirt, newobj
_OP_LDFLTN = frozenset({0xFE06, 0xFE07})  # ldftn, ldvirtftn
_OP_LDC_I4_1 = 0x17
_OP_RET = 0x2A
_OP_NOP = 0x00

# --- metadata table row schemas ---------------------------------------------
# Column kinds: fixed ints ("u1"/"u2"/"u4"), heap indexes ("str"/"guid"/
# "blob"), simple table indexes ("idx:<table>"), and coded indexes
# ("cidx:<group>").  Only tables 0x00..0x0A are declared: they are exactly the
# tables that precede MemberRef, so the byte offset of every traversed table
# is computable without schemas for later tables (their row counts still feed
# coded-index width selection via the Valid mask).
_TABLE_COLUMNS: dict[int, tuple[str, ...]] = {
    0x00: ("u2", "str", "guid", "guid", "guid"),  # Module
    0x01: ("cidx:rs", "str", "str"),  # TypeRef
    0x02: ("u4", "str", "str", "cidx:tdr", "idx:0x04", "idx:0x06"),  # TypeDef
    0x03: ("idx:0x04",),  # FieldPtr
    0x04: ("u2", "str", "blob"),  # Field
    0x05: ("idx:0x06",),  # MethodPtr
    0x06: ("u4", "u2", "u2", "str", "blob", "idx:0x08"),  # MethodDef
    0x07: ("idx:0x08",),  # ParamPtr
    0x08: ("u2", "u2", "str"),  # Param
    0x09: ("idx:0x02", "cidx:tdr"),  # InterfaceImpl
    0x0A: ("cidx:tdr", "str"),  # MemberRef
}

# Managed members that install a certificate-validation callback.  A call
# site must also reference the delegate method via ldftn/ldvirtftn with a
# provably constant-true body for a finding to fire (a callback whose body is
# unknown is never claimed).
_TLS_CALLBACK_SETTERS: frozenset[tuple[str, str, str]] = frozenset({
    ("system.net", "servicepointmanager", "set_servercertificatevalidationcallback"),
    ("system.net.http", "httpclienthandler", "set_servercertificatecustomvalidationcallback"),
    ("system.net.http", "webrequesthandler", "set_servercertificatevalidationcallback"),
})

# Managed members that send network traffic.  Matched on (namespace, type,
# member) so a mere string mention of a URL cannot produce a finding.
_NET_CALL_MEMBERS: dict[tuple[str, str], frozenset[str]] = {
    ("system.net.http", "httpclient"): frozenset({
        "deleteasync", "getasync", "getbytearrayasync", "getstreamasync",
        "getstringasync", "patchasync", "postasync", "putasync", "sendasync",
    }),
    ("system.net", "httpwebrequest"): frozenset({
        "begingetrequeststream", "begingetresponse", "create", "createhttp",
        "getrequeststream", "getresponse", "getresponseasync",
    }),
    ("system.net", "webclient"): frozenset({
        "downloaddata", "downloaddataasync", "downloadfile", "downloadfileasync",
        "downloadstring", "downloadstringasync", "uploaddata", "uploaddataasync",
        "uploadfile", "uploadfileasync", "uploadstring", "uploadstringasync",
    }),
    ("system.net", "ftpwebrequest"): frozenset({"getrequeststream", "getresponse"}),
}
# Constructors (newobj) that build a network client: any member reference to
# one of these types counts when paired with a cleartext literal.
_NET_CALL_CTOR_TYPES: frozenset[tuple[str, str]] = frozenset({
    ("system.net.http", "httpclient"),
    ("system.net.http", "httpclienthandler"),
    ("system.net", "webclient"),
})


class UnsupportedMetadata(Exception):
    """Internal: the assembly carries managed metadata this extractor refuses.

    Never escapes the public entry point; it becomes an explicit
    ``unsupported`` state with the exception text as the recorded reason.
    """


@dataclass
class RecoveredMethod:
    """One recovered managed method with instruction-level provenance."""

    type_name: str
    method_name: str
    rva: int
    code_offset: int
    code_size: int
    decoded: bool
    undecodable_at: int  # IL offset where decoding stopped, -1 when fully decoded


@dataclass
class DotnetSemanticResult:
    """Outcome of one bounded semantic extraction over a managed assembly."""

    state: str = "not_managed"  # ok | unsupported | not_managed | interrupted
    reason: str = ""
    module_name: str = ""
    metadata_version: str = ""
    il_only: bool = False
    entry_point_token: int = 0
    method_rows: int = 0
    methods_recovered: list[RecoveredMethod] = field(default_factory=list)
    methods_truncated: int = 0
    methods_unmapped: int = 0
    methods_undecoded: int = 0
    calls_recovered: int = 0
    strings_recovered: int = 0
    tls_callbacks_unproven: int = 0
    il_bytes_decoded: int = 0
    signals: list[dict[str, Any]] = field(default_factory=list)
    signals_truncated: int = 0
    truncated: bool = False

    def to_coverage(self) -> dict[str, Any]:
        """Return the additive ``semantic_recovery`` coverage block."""
        return {
            "state": self.state,
            "reason": self.reason,
            "module_name": self.module_name,
            "metadata_version": self.metadata_version,
            "method_rows": self.method_rows,
            "methods_recovered": len(self.methods_recovered),
            "methods_truncated": self.methods_truncated,
            "methods_unmapped": self.methods_unmapped,
            "methods_undecoded": self.methods_undecoded,
            "calls_recovered": self.calls_recovered,
            "strings_recovered": self.strings_recovered,
            "tls_callbacks_unproven": self.tls_callbacks_unproven,
            "il_bytes_decoded": self.il_bytes_decoded,
            "signals": len(self.signals),
            "signals_truncated": self.signals_truncated,
            "truncated": self.truncated,
        }


# --- PE / CLR header parsing -------------------------------------------------


@dataclass(frozen=True)
class _Section:
    va: int
    vsize: int
    raw_off: int
    raw_size: int


@dataclass(frozen=True)
class _PeInfo:
    machine: int
    sections: tuple[_Section, ...]
    metadata_rva: int
    metadata_size: int
    cli_flags: int
    entry_point_token: int
    pe32_plus: bool


def _pe_u16(blob: bytes, off: int, what: str) -> int:
    if off < 0 or off + 2 > len(blob):
        raise UnsupportedMetadata(f"PE truncated reading {what}")
    return struct.unpack_from("<H", blob, off)[0]


def _pe_u32(blob: bytes, off: int, what: str) -> int:
    if off < 0 or off + 4 > len(blob):
        raise UnsupportedMetadata(f"PE truncated reading {what}")
    return struct.unpack_from("<I", blob, off)[0]


def _parse_pe(blob: bytes) -> _PeInfo:
    """Parse the bounded PE/CLR header of a managed assembly blob.

    Raises :class:`_NotManaged` when the blob never demonstrably carries a CLR
    directory (unreadable headers, native PE, missing directory) and
    :class:`UnsupportedMetadata` only once a CLR directory exists but its
    metadata cannot be parsed — so ``not_managed`` never covers a corrupt
    managed image and ``unsupported`` never covers a native binary.
    """
    if len(blob) < 64 or not blob.startswith(b"MZ"):
        raise _NotManaged("not a PE image (missing MZ header)")
    e_lfanew = _pe_u32(blob, 0x3C, "DOS e_lfanew")
    if e_lfanew <= 0 or e_lfanew + 24 > len(blob):
        raise _NotManaged("DOS e_lfanew out of range (PE headers unreadable)")
    if blob[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise _NotManaged("missing PE signature")
    coff = e_lfanew + 4
    # Everything up to and including the section table is pre-CLR-directory
    # territory: a bounds failure there means the image headers are unreadable,
    # which is a not-managed fact (no CLR directory was ever confirmed), never
    # an unsupported managed image.
    try:
        machine = _pe_u16(blob, coff, "COFF machine")
        num_sections = _pe_u16(blob, coff + 2, "COFF section count")
        if num_sections > DOTNET_SEMANTIC_MAX_PE_SECTIONS:
            raise _NotManaged(f"PE section count {num_sections} exceeds cap")
        opt_size = _pe_u16(blob, coff + 16, "COFF optional-header size")
        opt = coff + 20
        magic = _pe_u16(blob, opt, "optional-header magic")
        if magic == 0x10B:
            pe32_plus = False
            num_dirs_off = opt + 92
        elif magic == 0x20B:
            pe32_plus = True
            num_dirs_off = opt + 108
        else:
            raise _NotManaged(f"optional-header magic 0x{magic:04x} unreadable (not PE32/PE32+)")
        num_dirs = _pe_u32(blob, num_dirs_off, "NumberOfRvaAndSizes")
        if num_dirs < 15:
            raise _NotManaged(f"optional header declares {num_dirs} data directories (need 15)")
        dir_off = (opt + 96 if not pe32_plus else opt + 112) + 14 * 8
        clr_rva = _pe_u32(blob, dir_off, "CLR directory RVA")
        clr_size = _pe_u32(blob, dir_off + 4, "CLR directory size")
        if clr_rva == 0 or clr_size < 72:
            raise _NotManaged("no CLR data directory (not a managed image)")

        sections_end = opt + opt_size
        if sections_end + num_sections * 40 > len(blob):
            raise _NotManaged("PE section table truncated")
        sections: list[_Section] = []
        for i in range(num_sections):
            base = sections_end + i * 40
            vsize = _pe_u32(blob, base + 8, "section VirtualSize")
            va = _pe_u32(blob, base + 12, "section VirtualAddress")
            raw_size = _pe_u32(blob, base + 16, "section SizeOfRawData")
            raw_off = _pe_u32(blob, base + 20, "section PointerToRawData")
            sections.append(_Section(va=va, vsize=vsize, raw_off=raw_off, raw_size=raw_size))
    except UnsupportedMetadata as exc:
        raise _NotManaged(f"PE headers unreadable before the CLR directory: {exc}") from exc

    cli_off = _rva_to_offset(clr_rva, tuple(sections))
    if cli_off is None or cli_off + 72 > len(blob):
        raise UnsupportedMetadata("CLR header not mappable to file contents")
    meta_rva = _pe_u32(blob, cli_off + 8, "CLI Metadata RVA")
    meta_size = _pe_u32(blob, cli_off + 12, "CLI Metadata size")
    cli_flags = _pe_u32(blob, cli_off + 16, "CLI flags")
    entry_token = _pe_u32(blob, cli_off + 20, "CLI EntryPointToken")
    return _PeInfo(
        machine=machine,
        sections=tuple(sections),
        metadata_rva=meta_rva,
        metadata_size=meta_size,
        cli_flags=cli_flags,
        entry_point_token=entry_token,
        pe32_plus=pe32_plus,
    )


def _rva_to_offset(rva: int, sections: tuple[_Section, ...]) -> int | None:
    for sec in sections:
        span = max(sec.vsize, sec.raw_size)
        if sec.va <= rva < sec.va + span:
            delta = rva - sec.va
            if delta < sec.raw_size and sec.raw_off + delta < 2**31:
                return sec.raw_off + delta
            return None
    return None


# --- metadata stream parsing --------------------------------------------------


def _read_compressed_uint(buf: bytes, pos: int) -> tuple[int, int] | None:
    """Decode an ECMA-335 compressed unsigned integer from ``buf[pos:]``."""
    if pos >= len(buf):
        return None
    b0 = buf[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80 and pos + 1 < len(buf):
        return ((b0 & 0x3F) << 8) | buf[pos + 1], pos + 2
    if (b0 & 0xE0) == 0xC0 and pos + 3 < len(buf):
        val = ((b0 & 0x1F) << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]
        return val, pos + 4
    return None


def _parse_dotnet_bsjb_streams(
    blob: bytes,
    bsjb_off: int,
    *,
    clamp_to_blob: bool = True,
) -> dict[str, tuple[int, int]]:
    """Return ``{stream_name: (offset_in_blob, size)}`` for a .NET ``BSJB`` metadata header."""
    if bsjb_off < 0 or bsjb_off + 20 > len(blob) or blob[bsjb_off : bsjb_off + 4] != b"BSJB":
        return {}
    ver_len = struct.unpack_from("<I", blob, bsjb_off + 12)[0]
    if ver_len > 256:
        return {}
    aligned_ver = (ver_len + 3) & ~3
    hdr_off = bsjb_off + 16 + aligned_ver
    if hdr_off + 4 > len(blob):
        return {}
    _flags, stream_count = struct.unpack_from("<HH", blob, hdr_off)
    if stream_count == 0 or stream_count > 32:
        return {}

    streams: dict[str, tuple[int, int]] = {}
    cur = hdr_off + 4
    for _ in range(stream_count):
        if cur + 8 > len(blob):
            break
        s_off, s_size = struct.unpack_from("<II", blob, cur)
        cur += 8
        nul = blob.find(b"\x00", cur, min(len(blob), cur + 32))
        if nul < 0:
            break
        name = blob[cur:nul].decode("ascii", errors="replace")
        name_padded = ((nul - cur + 1) + 3) & ~3
        cur += name_padded
        abs_off = bsjb_off + s_off
        if s_size == 0 or abs_off < bsjb_off:
            continue
        if clamp_to_blob:
            if s_off <= len(blob) and abs_off < len(blob):
                streams[name] = (abs_off, min(s_size, len(blob) - abs_off))
        else:
            streams[name] = (abs_off, s_size)
    return streams


def _strings_heap_name(blob: bytes, heap: tuple[int, int], idx: int) -> str:
    """Read one NUL-terminated ``#Strings`` heap name, bounds-checked.

    The read never crosses the heap boundary: a missing terminator yields the
    bounded heap tail rather than bytes from the neighbouring stream.
    """
    off, size = heap
    if idx < 0 or idx >= size:
        raise UnsupportedMetadata(f"#Strings index {idx} outside heap ({size} bytes)")
    start = off + idx
    heap_end = min(len(blob), off + size)
    end = blob.find(b"\x00", start, min(heap_end, start + DOTNET_SEMANTIC_MAX_NAME_CHARS + 1))
    if end < 0:
        end = min(heap_end, start + DOTNET_SEMANTIC_MAX_NAME_CHARS)
    raw = blob[start:end]
    cleaned = raw.decode("utf-8", errors="replace")
    if len(cleaned) > DOTNET_SEMANTIC_MAX_NAME_CHARS:
        cleaned = cleaned[:DOTNET_SEMANTIC_MAX_NAME_CHARS]
    return cleaned


@dataclass(frozen=True)
class _Tables:
    """Row counts and byte offsets for the traversed metadata tables."""

    heap_sizes: int
    counts: dict[int, int]
    offsets: dict[int, int]  # table -> byte offset of its first row
    row_sizes: dict[int, int]
    strings: tuple[int, int]
    us: tuple[int, int] | None
    blob: tuple[int, int] | None


def _index_width(kind: str, tables: _Tables) -> int:
    if kind == "str":
        return 4 if tables.heap_sizes & 0x01 else 2
    if kind == "guid":
        return 4 if tables.heap_sizes & 0x02 else 2
    if kind == "blob":
        return 4 if tables.heap_sizes & 0x04 else 2
    if kind.startswith("idx:"):
        table = int(kind.split(":", 1)[1], 16)
        return 4 if tables.counts.get(table, 0) >= _WIDE else 2
    if kind == "cidx:tdr":
        biggest = max(tables.counts.get(t, 0) for t in _TYPEDEF_OR_REF_TABLES)
        return 4 if biggest >= (1 << (16 - _CODING_BITS)) else 2
    if kind == "cidx:rs":
        biggest = max(tables.counts.get(t, 0) for t in _RESOLUTION_SCOPE_TABLES)
        return 4 if biggest >= (1 << (16 - _CODING_BITS)) else 2
    raise UnsupportedMetadata(f"unknown metadata column kind {kind!r}")


def _row_size(table: int, tables: _Tables) -> int:
    columns = _TABLE_COLUMNS[table]
    total = 0
    for kind in columns:
        if kind == "u2":
            total += 2
        elif kind == "u4":
            total += 4
        else:
            total += _index_width(kind, tables)
    return total


def _parse_tables_header(blob: bytes, tbl_stream: tuple[int, int]) -> _Tables:
    """Parse the ``#~``/``#-`` header: heap sizes, Valid-mask row counts, row offsets.

    Row counts for *every* valid table are read (they feed coded-index width
    selection), but row bytes are only laid out for tables 0x00..0x0A — the
    tables whose offsets the traversed schema needs.  Counts beyond the
    hard sanity caps refuse the assembly (fail visibly); realistic large
    assemblies exceed the soft caps and are handled by bounded truncation
    during row processing instead.
    """
    off, size = tbl_stream
    if size < 24:
        raise UnsupportedMetadata("table stream shorter than its fixed header")
    heap_sizes = blob[off + 6]
    valid = struct.unpack_from("<Q", blob, off + 8)[0]
    if valid & 0xC000000000000000:
        raise UnsupportedMetadata("reserved metadata table bits are set")
    if valid & 0x3FFF000000000000:
        # Table numbers >= 0x30 are the Portable-PDB debug tables; their row
        # layouts are a different schema and are never guessed at.  Tables
        # 0x20..0x2F (Assembly..GenericParamConstraint) are ordinary ECMA-335
        # tables: their counts still feed coded-index widths, they are simply
        # never traversed.
        raise UnsupportedMetadata("Portable-PDB debug metadata tables present")
    table_numbers = [i for i in range(32) if valid & (1 << i)]
    rows_off = off + 24
    if rows_off + 4 * len(table_numbers) > len(blob):
        raise UnsupportedMetadata("table row-count array truncated")
    counts: dict[int, int] = {}
    for i, table in enumerate(table_numbers):
        counts[table] = struct.unpack_from("<I", blob, rows_off + 4 * i)[0]
    extra_data = bool(heap_sizes & 0x40)
    if extra_data and rows_off + 4 * len(table_numbers) + 4 > len(blob):
        raise UnsupportedMetadata("ExtraData flag set but the 4-byte value is missing")
    if sum(counts.values()) > DOTNET_SEMANTIC_MAX_TABLE_ROWS_TOTAL:
        raise UnsupportedMetadata("aggregate metadata row count exceeds cap")
    hard_caps = {
        0x00: 16,  # Module rows are always 1 in a valid image
        0x01: 1 << 20,
        0x02: 1 << 20,
        0x04: 1 << 20,
        0x06: 1 << 20,
        0x0A: 1 << 20,
    }
    for table, count in counts.items():
        cap = hard_caps.get(table)
        if cap is not None and count > cap:
            raise UnsupportedMetadata(f"table 0x{table:02x} row count {count} exceeds cap {cap}")

    cur = rows_off + 4 * len(table_numbers)
    if extra_data:
        # HeapSizes bit 0x40 (set by current Roslyn output): an additional
        # 4-byte value sits between the row-count array and the first row.
        cur += 4
    offsets: dict[int, int] = {}
    row_sizes: dict[int, int] = {}
    scratch = _Tables(heap_sizes=heap_sizes, counts=counts, offsets={}, row_sizes={},
                      strings=(0, 0), us=None, blob=None)
    for table in range(0x0B):
        if table not in counts:
            continue
        row_size = _row_size(table, scratch)
        span = row_size * counts[table]
        if cur + span > off + size or cur + span > len(blob):
            raise UnsupportedMetadata(f"table 0x{table:02x} rows exceed stream bounds")
        offsets[table] = cur
        row_sizes[table] = row_size
        cur += span
    return _Tables(
        heap_sizes=heap_sizes,
        counts=counts,
        offsets=offsets,
        row_sizes=row_sizes,
        strings=(0, 0),
        us=None,
        blob=None,
    )


# --- IL instruction decoding --------------------------------------------------


@dataclass(frozen=True)
class _Instruction:
    offset: int  # IL offset relative to method body start
    opcode: int  # 0x00..0xFE for one-byte, 0xFE00+second for two-byte
    operand: int  # unsigned operand value (token / index / immediate)


def _decode_il(blob: bytes, code_off: int, code_size: int) -> tuple[list[_Instruction], bool]:
    """Decode one bounded IL body into observed instructions.

    Returns ``(instructions, fully_decoded)``.  Stops at the first unassigned
    opcode or truncated operand (the caller records the body as undecoded from
    that point) — never guesses through unknown bytes, so an operand aliasing
    an opcode byte cannot fabricate a call or string.
    """
    out: list[_Instruction] = []
    pos = 0
    end = code_size
    while pos < end:
        b = blob[code_off + pos]
        op = b
        op_len = 1
        if b == 0xFE:
            if pos + 1 >= end:
                return out, False
            second = blob[code_off + pos + 1]
            op = 0xFE00 | second
            if op not in _IL2_OPERAND_SIZES:
                return out, False
            size = _IL2_OPERAND_SIZES[op]
            op_len = 2
        elif op not in _IL_OPERAND_SIZES:
            return out, False
        else:
            size = _IL_OPERAND_SIZES[op]
        operand = 0
        if size == -1:  # switch
            if pos + op_len + 4 > end:
                return out, False
            count = struct.unpack_from("<I", blob, code_off + pos + op_len)[0]
            total = op_len + 4 + 4 * count
            if count > end or pos + total > end:
                return out, False
            operand = count
            size = total - op_len
        elif size > 0:
            if pos + op_len + size > end:
                return out, False
            operand = int.from_bytes(
                blob[code_off + pos + op_len : code_off + pos + op_len + size], "little"
            )
        out.append(_Instruction(offset=pos, opcode=op, operand=operand))
        pos += op_len + max(size, 0)
    return out, pos == end


def _read_method_code_offset(blob: bytes, body_off: int) -> tuple[int, int] | None:
    """Return ``(code_offset, code_size)`` for a method body header, or None.

    The declared code size is validated against the blob so a corrupted header
    can never point the decoder past the buffer.
    """
    if body_off < 0 or body_off >= len(blob):
        return None
    first = blob[body_off]
    if first & 0x03 == 0x02:  # tiny header: 6-bit size
        code_size = first >> 2
        if body_off + 1 + code_size > len(blob):
            return None
        return (body_off + 1, code_size)
    if first & 0x07 == 0x03:  # fat header
        if body_off + 12 > len(blob):
            return None
        hdr_dwords = (blob[body_off + 1] >> 4) & 0x0F
        if hdr_dwords < 3:
            return None
        code_size = struct.unpack_from("<I", blob, body_off + 4)[0]
        code_off = body_off + hdr_dwords * 4
        if code_off + code_size > len(blob):
            return None
        return (code_off, code_size)
    return None


# --- typed row readers ----------------------------------------------------------


def _u(blob: bytes, off: int, size: int, what: str) -> int:
    if off < 0 or off + size > len(blob):
        raise UnsupportedMetadata(f"metadata truncated reading {what}")
    return int.from_bytes(blob[off : off + size], "little")


def _method_rows(blob: bytes, tables: _Tables) -> list[tuple[int, str]]:
    """Return ``(rva, name)`` for bounded MethodDef rows (with MethodPtr indirection)."""
    if 0x06 not in tables.offsets:
        raise UnsupportedMetadata("assembly metadata has no MethodDef table")
    row_size = tables.row_sizes[0x06]
    str_w = _index_width("str", tables)
    count = tables.counts[0x06]
    out: list[tuple[int, str]] = []
    for i in range(min(count, DOTNET_SEMANTIC_MAX_METHOD_ROWS)):
        base = tables.offsets[0x06] + i * row_size
        rva = _u(blob, base, 4, "MethodDef.RVA")
        name_idx = _u(blob, base + 8, str_w, "MethodDef.Name")
        out.append((rva, _strings_heap_name(blob, tables.strings, name_idx)))
    return out


def _method_ptr_map(blob: bytes, tables: _Tables) -> list[int]:
    """Return the MethodPtr column (row-number indirection), empty when absent."""
    if 0x05 not in tables.offsets:
        return []
    w = _index_width("idx:0x06", tables)
    count = tables.counts[0x05]
    return [
        _u(blob, tables.offsets[0x05] + i * w, w, "MethodPtr")
        for i in range(min(count, DOTNET_SEMANTIC_MAX_METHOD_ROWS))
    ]


def _typedef_rows(blob: bytes, tables: _Tables) -> list[tuple[str, int, int]]:
    """Return ``(namespace.name, method_list_start, method_list_end)`` (1-based row numbers)."""
    if 0x02 not in tables.offsets:
        return []
    row_size = tables.row_sizes[0x02]
    str_w = _index_width("str", tables)
    method_w = _index_width("idx:0x06", tables)
    # TypeDef columns: Flags(4) Name(str) Namespace(str) Extends(cidx) FieldList(idx) MethodList(idx)
    method_list_off = 4 + str_w + str_w + _index_width("cidx:tdr", tables) + _index_width("idx:0x04", tables)
    count = tables.counts[0x02]
    rows: list[tuple[str, int, int]] = []
    for i in range(min(count, DOTNET_SEMANTIC_MAX_TYPEDEF_ROWS)):
        base = tables.offsets[0x02] + i * row_size
        name_idx = _u(blob, base + 4, str_w, "TypeDef.Name")
        ns_idx = _u(blob, base + 4 + str_w, str_w, "TypeDef.Namespace")
        method_start = _u(blob, base + method_list_off, method_w, "TypeDef.MethodList")
        ns = _strings_heap_name(blob, tables.strings, ns_idx)
        name = _strings_heap_name(blob, tables.strings, name_idx)
        full = f"{ns}.{name}" if ns else name
        # MethodList is a 1-based "start row"; this type owns methods up to the
        # next row's start (ECMA-335 run-length encoding).
        rows.append((full, method_start, 0))
    for i in range(len(rows) - 1):
        rows[i] = (rows[i][0], rows[i][1], rows[i + 1][1])
    if rows:
        rows[-1] = (rows[-1][0], rows[-1][1], tables.counts[0x06] + 1)
    return rows


def _typeref_names(blob: bytes, tables: _Tables) -> dict[int, tuple[str, str]]:
    """Return ``{1-based row: (namespace, name)}`` for bounded TypeRef rows.

    ECMA-335 II.22.32 column order is ResolutionScope, Name, Namespace — the
    name precedes the namespace, exactly as in the TypeDef table.
    """
    if 0x01 not in tables.offsets:
        return {}
    row_size = tables.row_sizes[0x01]
    str_w = _index_width("str", tables)
    count = tables.counts[0x01]
    out: dict[int, tuple[str, str]] = {}
    for i in range(min(count, DOTNET_SEMANTIC_MAX_TYPEDEF_ROWS * 4)):
        base = tables.offsets[0x01] + i * row_size
        name_idx = _u(blob, base + _index_width("cidx:rs", tables), str_w, "TypeRef.Name")
        ns_idx = _u(blob, base + _index_width("cidx:rs", tables) + str_w, str_w, "TypeRef.Namespace")
        out[i + 1] = (
            _strings_heap_name(blob, tables.strings, ns_idx),
            _strings_heap_name(blob, tables.strings, name_idx),
        )
    return out


def _memberref_rows(blob: bytes, tables: _Tables) -> list[tuple[int, int]]:
    """Return ``(class_coded_value, name_index)`` for bounded MemberRef rows."""
    if 0x0A not in tables.offsets:
        return []
    row_size = tables.row_sizes[0x0A]
    str_w = _index_width("str", tables)
    count = tables.counts[0x0A]
    out: list[tuple[int, int]] = []
    for i in range(min(count, DOTNET_SEMANTIC_MAX_METHODREF_ROWS)):
        base = tables.offsets[0x0A] + i * row_size
        class_val = _u(blob, base, _index_width("cidx:tdr", tables), "MemberRef.Class")
        name_idx = _u(blob, base + _index_width("cidx:tdr", tables), str_w, "MemberRef.Name")
        out.append((class_val, name_idx))
    return out


def _us_literal(blob: bytes, us_heap: tuple[int, int], token: int) -> str | None:
    """Read one ``#US`` string literal addressed by an ``ldstr`` token.

    Only genuine user-string tokens (table 0x70) are honoured; a corrupted
    operand must not alias an arbitrary metadata offset into the heap.
    """
    if token >> 24 != 0x70:
        return None
    off, size = us_heap
    idx = token & 0xFFFFFF
    if idx <= 0 or idx >= size:
        return None
    pos = off + idx
    res = _read_compressed_uint(blob, pos)
    if res is None:
        return None
    length, pos2 = res
    if length <= 1 or pos2 + length > off + size or pos2 + length > len(blob):
        return None
    raw = blob[pos2 : pos2 + length - 1]  # trailing byte is the flag byte
    if len(raw) % 2:
        raw = raw[:-1]
    text = raw.decode("utf-16-le", errors="replace")
    if len(text) > DOTNET_SEMANTIC_MAX_NAME_CHARS:
        text = text[:DOTNET_SEMANTIC_MAX_NAME_CHARS]
    return text


def _resolve_member(blob: bytes, tables: _Tables, typerefs: dict[int, tuple[str, str]],
                    memberrefs: list[tuple[int, int]], token: int) -> tuple[str, str, str] | None:
    """Resolve a call/newobj token to ``(namespace, type, member)``, or None.

    A single corrupt name index degrades this one token to unresolved; it must
    not discard the rest of the assembly's recovered signals.
    """
    table = token >> 24
    row = token & 0xFFFFFF
    if table == 0x0A:
        if row <= 0 or row > len(memberrefs):
            return None
        class_val, name_idx = memberrefs[row - 1]
        tag = class_val & 0x03
        cls_row = class_val >> 2
        try:
            if tag == 0x01:  # TypeRef
                ns_name = typerefs.get(cls_row)
                if ns_name is None:
                    return None
                return (ns_name[0], ns_name[1], _strings_heap_name(blob, tables.strings, name_idx))
            if tag == 0x00:  # TypeDef (self-declared helper types)
                return ("", "", _strings_heap_name(blob, tables.strings, name_idx))
        except UnsupportedMetadata:
            return None
        return None  # TypeSpec/generic contexts are never guessed at
    return None


def _module_name(blob: bytes, tables: _Tables) -> str:
    """Read the ECMA-335 ``Module`` table name (row 0) when present.

    Provenance garnish only: a corrupt module name degrades to empty instead
    of refusing an otherwise-parseable assembly.
    """
    if 0x00 not in tables.offsets or tables.counts.get(0x00, 0) < 1:
        return ""
    try:
        str_w = _index_width("str", tables)
        name_idx = _u(blob, tables.offsets[0x00] + 2, str_w, "Module.Name")
        return _strings_heap_name(blob, tables.strings, name_idx)
    except UnsupportedMetadata:
        return ""


class _NotManaged(Exception):
    """Internal: the blob is a PE but carries no managed metadata at all."""


def extract_dotnet_semantics(
    pe_blob: bytes,
    *,
    url_validator: Callable[[str], bool] | None = None,
    deadline: Any = None,
) -> DotnetSemanticResult:
    """Extract bounded managed metadata/IL semantics from one assembly blob.

    Never raises: parse refusals become ``unsupported``/``not_managed`` states
    with a recorded reason, and a spent ``deadline`` (any object exposing
    ``expired()``) becomes ``interrupted``.  Signals are evidence-backed and
    capped; strings/config extraction upstream is never replaced.
    """
    result = DotnetSemanticResult()
    try:
        _extract_impl(pe_blob, result, url_validator=url_validator, deadline=deadline)
    except _NotManaged as exc:
        result = DotnetSemanticResult(state="not_managed", reason=str(exc))
    except UnsupportedMetadata as exc:
        result = DotnetSemanticResult(state="unsupported", reason=str(exc))
    return result


def _extract_impl(
    pe_blob: bytes,
    result: DotnetSemanticResult,
    *,
    url_validator: Callable[[str], bool] | None,
    deadline: Any,
) -> None:
    blob = pe_blob
    pe = _parse_pe(blob)
    result.il_only = bool(pe.cli_flags & 0x1)
    result.entry_point_token = pe.entry_point_token

    cli_meta_off = _rva_to_offset(pe.metadata_rva, pe.sections)
    if cli_meta_off is None or cli_meta_off >= len(blob):
        raise UnsupportedMetadata("CLI metadata directory not mappable to file contents")
    streams = _parse_dotnet_bsjb_streams(blob, cli_meta_off)
    if not streams:
        raise UnsupportedMetadata("BSJB metadata header missing or malformed")
    ver_len = struct.unpack_from("<I", blob, cli_meta_off + 12)[0]
    result.metadata_version = blob[cli_meta_off + 16 : cli_meta_off + 16 + min(ver_len, 64)].decode(
        "ascii", errors="replace").strip("\x00 ")
    tbl_stream = streams.get("#~") or streams.get("#-")
    if tbl_stream is None:
        raise UnsupportedMetadata("metadata carries no table stream (#~ / #-)")
    if "#Strings" not in streams:
        raise UnsupportedMetadata("metadata carries no #Strings heap")
    tables = _parse_tables_header(blob, tbl_stream)
    tables = _dc_replace(
        tables,
        strings=streams["#Strings"],
        us=streams.get("#US"),
        blob=streams.get("#Blob"),
    )
    result.module_name = _module_name(blob, tables)

    typerefs = _typeref_names(blob, tables)
    memberrefs = _memberref_rows(blob, tables)
    methods = _method_rows(blob, tables)
    ptr = _method_ptr_map(blob, tables)
    typedefs = _typedef_rows(blob, tables)
    result.method_rows = tables.counts.get(0x06, 0)
    if result.method_rows > len(methods):
        # Row enumeration itself was capped: the tail was never seen at all.
        result.methods_truncated += result.method_rows - len(methods)
        result.truncated = True
    # Enumeration caps on the reference tables degrade tail-row resolution to
    # "unresolved" rather than refusal; flag the incompleteness either way.
    if tables.counts.get(0x01, 0) > len(typerefs):
        result.truncated = True
    if tables.counts.get(0x02, 0) > len(typedefs):
        result.truncated = True
    if tables.counts.get(0x0A, 0) > len(memberrefs):
        result.truncated = True

    # Map 1-based MethodDef row numbers -> declaring type (MethodList run-length,
    # with the unoptimized-heap MethodPtr indirection when present).  When the
    # pointer table itself was capped, rows beyond it have no trustworthy
    # mapping and stay unattributed rather than being guessed; the affected
    # methods are still decoded, so this is an attribution gap (flagged via
    # ``truncated``), never extra truncation volume.
    method_type: dict[int, str] = {}
    for full_name, start, end in typedefs:
        if start < 1 or end < start:
            continue  # corrupt run-length bounds attribute nothing
        for row_no in range(start, min(end, len(methods) + 1)):
            if ptr:
                if row_no > len(ptr):
                    result.truncated = True
                    continue
                mdef_row = ptr[row_no - 1]
            else:
                mdef_row = row_no
            method_type[mdef_row] = full_name

    sections = pe.sections
    scan = _SignalScan(
        blob=blob,
        result=result,
        tables=tables,
        typerefs=typerefs,
        memberrefs=memberrefs,
        url_validator=url_validator,
    )
    total_il = 0
    trivial_true: dict[int, bool] = {}
    row_methods: dict[int, RecoveredMethod] = {}

    for mdef_row, (rva, name) in enumerate(methods, start=1):
        if deadline is not None and deadline.expired():
            result.state = "interrupted"
            result.reason = "stage deadline exceeded during managed IL recovery"
            result.truncated = True
            break
        if len(result.methods_recovered) >= DOTNET_SEMANTIC_MAX_METHOD_ROWS:
            result.methods_truncated += len(methods) - mdef_row + 1
            result.truncated = True
            break
        if rva == 0:
            continue  # abstract / P/Invoke / runtime-only row: no body exists
        body_off = _rva_to_offset(rva, sections)
        if body_off is None:
            result.methods_unmapped += 1
            continue
        code = _read_method_code_offset(blob, body_off)
        if code is None or code[1] > DOTNET_SEMANTIC_MAX_METHOD_DECODE_BYTES:
            result.methods_undecoded += 1
            continue
        code_off, code_size = code
        if total_il + code_size > DOTNET_SEMANTIC_MAX_TOTAL_IL_BYTES:
            result.methods_truncated += max(1, len(methods) - mdef_row + 1)
            result.truncated = True
            break
        instructions, fully_decoded = _decode_il(blob, code_off, code_size)
        total_il += code_size
        result.il_bytes_decoded = total_il
        rec = RecoveredMethod(
            type_name=method_type.get(mdef_row, ""),
            method_name=name,
            rva=rva,
            code_offset=code_off,
            code_size=code_size,
            decoded=fully_decoded,
            undecodable_at=-1 if fully_decoded else (instructions[-1].offset if instructions else 0),
        )
        if not fully_decoded:
            result.methods_undecoded += 1
        result.methods_recovered.append(rec)
        row_methods[mdef_row] = rec
        trivial_true[mdef_row] = _is_trivial_true(instructions)
        # Per-method event analysis runs immediately so decoded instructions
        # never accumulate across the assembly.
        scan.analyze(rec, instructions)

    scan.finish_tls(trivial_true, row_methods, deadline)
    if result.state == "not_managed":
        result.state = "ok"


def _is_trivial_true(instructions: list[_Instruction]) -> bool:
    """True when a decoded body is provably constant-true: ``ldc.i4.1; ret``."""
    meaningful = [i for i in instructions if i.opcode != _OP_NOP]
    return (
        len(meaningful) == 2
        and meaningful[0].opcode == _OP_LDC_I4_1
        and meaningful[1].opcode == _OP_RET
    )


@dataclass
class _SetterSite:
    """One TLS-callback-setter call site awaiting delegate-body proof."""

    method: RecoveredMethod
    il_offset: int
    member: str
    token: int
    ldftn_refs: tuple[tuple[int, int], ...]  # (MethodDef row, ldftn IL offset)


class _SignalScan:
    """Bounded per-method signal collector.

    ``analyze`` runs immediately after each method body is decoded (decoded
    instructions are never retained across methods); ``finish_tls`` pairs the
    recorded callback-setter sites with delegate-body proofs once every body
    has been seen, because the delegate row may be decoded after its referrer.
    """

    def __init__(
        self,
        *,
        blob: bytes,
        result: DotnetSemanticResult,
        tables: _Tables,
        typerefs: dict[int, tuple[str, str]],
        memberrefs: list[tuple[int, int]],
        url_validator: Callable[[str], bool] | None,
    ) -> None:
        self._blob = blob
        self._result = result
        self._tables = tables
        self._typerefs = typerefs
        self._memberrefs = memberrefs
        self._url_validator = url_validator
        self._resolved: dict[int, tuple[str, str, str] | None] = {}
        self._setter_sites: list[_SetterSite] = []
        self._setter_calls_seen = 0

    def _member_for(self, token: int) -> tuple[str, str, str] | None:
        # Only successful resolutions are cached: unresolved tokens (hostile
        # or dangling operands) are cheap to re-evaluate and unbounded in
        # variety, so caching them could grow the map without limit.
        if token not in self._resolved:
            resolved = _resolve_member(
                self._blob, self._tables, self._typerefs, self._memberrefs, token
            )
            if resolved is not None:
                self._resolved[token] = resolved
            return resolved
        return self._resolved[token]

    def _add_signal(self, sig: dict[str, Any]) -> bool:
        result = self._result
        if len(result.signals) >= DOTNET_SEMANTIC_MAX_SIGNALS:
            result.signals_truncated += 1
            result.truncated = True
            return False
        result.signals.append(sig)
        return True

    def analyze(self, rec: RecoveredMethod, instructions: list[_Instruction]) -> None:
        """Process one decoded body: counters, cleartext pairing, setter sites."""
        result = self._result
        tables = self._tables
        calls: list[tuple[_Instruction, str, str, str, bool]] = []
        ldftn_targets: list[int] = []
        for ins in instructions:
            if ins.opcode in _OP_CALLS:
                resolved = self._member_for(ins.operand)
                if resolved is not None:
                    result.calls_recovered += 1
                    ns, ty, member = resolved
                    calls.append((ins, ns, ty, member, ins.opcode == 0x73))
            elif ins.opcode in _OP_LDFLTN:
                if (ins.operand >> 24) == 0x06:
                    ldftn_targets.append((ins.operand & 0xFFFFFF, ins.offset))
            elif ins.opcode == _OP_LDSTR and tables.us is not None:
                if result.strings_recovered < DOTNET_SEMANTIC_MAX_STRINGS_READ:
                    result.strings_recovered += 1
                else:
                    result.truncated = True

        setter_calls = [
            (ins, ns, ty, member)
            for ins, ns, ty, member, _ctor in calls
            if (ns.strip().lower(), ty.strip().lower(), member.strip().lower()) in _TLS_CALLBACK_SETTERS
        ]
        self._setter_calls_seen += len(setter_calls)
        if setter_calls:
            if len(self._setter_sites) < DOTNET_SEMANTIC_MAX_SETTER_SITES:
                ins, ns, ty, member = setter_calls[0]
                self._setter_sites.append(_SetterSite(
                    method=rec,
                    il_offset=ins.offset,
                    member=f"{ns}.{ty}::{member}" if ns else f"{ty}::{member}",
                    token=ins.operand,
                    ldftn_refs=tuple(ldftn_targets),
                ))
            else:
                # Site metadata dropped at the retention cap; the call itself
                # stays counted (unproven) and the truncation stays visible.
                self._result.truncated = True

        # Cleartext transfer: a cleartext literal loaded in the same body that
        # calls a known network-send member (or constructs a network client).
        net_calls = [
            (ins, ns, ty, member, ctor)
            for ins, ns, ty, member, ctor in calls
            if self._is_net_call(ns, ty, member, ctor)
        ]
        if not net_calls or tables.us is None:
            return
        seen_pairs: set[tuple[str, str]] = set()
        for ins in instructions:
            if ins.opcode != _OP_LDSTR:
                continue
            literal = _us_literal(self._blob, tables.us, ins.operand)
            if literal is None:
                continue
            candidate = literal.strip()
            low = candidate.lower()
            if not (low.startswith("http://") or low.startswith("ws://")):
                continue
            # A real endpoint literal never carries control characters; the
            # strings layer's URL matcher excludes them too, so evidence stays
            # single-line and cannot inject report structure.
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
                continue
            if self._url_validator is not None and not self._url_validator(candidate):
                continue
            for cins, ns, ty, member, ctor in net_calls:
                pair = (candidate, f"{ns}.{ty}::{member}")
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                self._add_signal({
                    "kind": "cleartext_network_call",
                    "type": rec.type_name,
                    "method": rec.method_name,
                    "il_offset": cins.offset,
                    "method_rva": rec.rva,
                    "member": pair[1],
                    "member_table": "MemberRef",
                    "token": cins.operand,
                    "url_il_offset": ins.offset,
                    "url_token": ins.operand,
                    "url": candidate,
                    "is_constructor": ctor,
                })

    def finish_tls(
        self,
        trivial_true: dict[int, bool],
        row_methods: dict[int, RecoveredMethod],
        deadline: Any,
    ) -> None:
        """Pair recorded setter sites with constant-true delegate bodies.

        Every observed setter call ends up either proven (one signal, with
        instruction provenance) or counted in ``tls_callbacks_unproven`` — a
        callback whose body is unknown is never claimed.
        """
        result = self._result
        max_row = self._tables.counts.get(0x06, 0)
        proven_count = 0
        for site in self._setter_sites:
            if deadline is not None and deadline.expired():
                result.state = "interrupted"
                result.reason = "stage deadline exceeded during managed signal analysis"
                result.truncated = True
                break
            proven = next(
                (
                    ref
                    for ref in site.ldftn_refs
                    if 0 < ref[0] <= max_row and trivial_true.get(ref[0])
                ),
                None,
            )
            if proven is None:
                continue  # setter without proof is counted, never claimed
            proven_row, ldftn_offset = proven
            proven_count += 1
            cb_method = row_methods.get(proven_row)
            self._add_signal({
                "kind": "tls_validation_bypass",
                "type": site.method.type_name,
                "method": site.method.method_name,
                "il_offset": site.il_offset,
                "method_rva": site.method.rva,
                "member": site.member,
                "member_table": "MemberRef",
                "token": site.token,
                "always_accepts": True,
                "callback_method_row": proven_row,
                "callback_method_name": cb_method.method_name if cb_method else "",
                "callback_type": cb_method.type_name if cb_method else "",
                "callback_rva": cb_method.rva if cb_method else 0,
                "callback_il_offset": ldftn_offset,
            })
        result.tls_callbacks_unproven = max(0, self._setter_calls_seen - proven_count)

    def _is_net_call(self, ns: str, ty: str, member: str, is_ctor: bool) -> bool:
        key = (ns.strip().lower(), ty.strip().lower())
        if is_ctor:
            return key in _NET_CALL_CTOR_TYPES
        members = _NET_CALL_MEMBERS.get(key)
        return bool(members and member.strip().lower() in members)
