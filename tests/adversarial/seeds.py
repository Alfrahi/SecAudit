"""Deterministic synthetic seed inputs for the parser mutation campaign.

Every seed is constructed from scratch with fixed synthetic content - no
real application data, no downloaded samples, no fixture APKs.  Seeds embed
deliberately secret-shaped canary values (``SECRET_CANARIES``) in contexts the
redaction layer is documented to mask, so the harness can assert that no
parser path emits an unmasked secret into findings, logs, or artefacts.
Non-credential strings (package names, file names, URLs) stay obviously
synthetic so a leak of *those* into a report is expected and unremarkable.
"""
from __future__ import annotations

import io
import plistlib
import struct
import zipfile
from pathlib import Path

# Synthetic credential-shaped canaries.  Each value appears inside a context
# the redaction patterns cover (kv assignment, token prefixes); the harness
# asserts the raw value never reaches any output unmasked.  These are fake
# values generated for this harness only.
CANARY_KV = "FzSeedKv9c4b1e7d2a6f"
CANARY_STRIPE = "sk_live_FzSeedStripe0d3e5f8a1b2c"
CANARY_AWS = "AKIAFZSEEDAWS16BYTES"
CANARY_BEARER = "FzSeedBearer7a1c9e3b5d0f2h4j"

# Every raw canary that must never appear unmasked in parser output.
SECRET_CANARIES: tuple[str, ...] = (CANARY_KV, CANARY_STRIPE, CANARY_AWS, CANARY_BEARER)

# Synthetic, non-secret identity strings used across seeds.
SEED_PACKAGE = "com.example.seedapp"
SEED_BUNDLE_ID = "com.example.seedapp"
SEED_VERSION = "1.2.3"


def secret_kv_payload() -> bytes:
    """A source-like snippet whose assignments are all secret-shaped canaries."""
    return (
        f'ed.putString("api_key", "{CANARY_KV}")\n'
        f'cfg = {{ "client_secret": "{CANARY_KV}" }}\n'
        f"Authorization: Bearer {CANARY_BEARER}\n"
        f"{CANARY_STRIPE}\n"
        f"{CANARY_AWS}\n"
    ).encode("utf-8")


def _lz4_literal_block(payload: bytes) -> bytes:
    """Encode *payload* as a minimal LZ4 block of pure literals.

    One literal run, no matches: the block is valid LZ4 and decodes through
    the pure-Python decoder in ``static_crossplatform`` with its full
    ``max_out`` budget available, so mutations explore the real decoder
    rather than the encoder's own limits.
    """
    n = len(payload)
    out = bytearray()
    if n <= 14:
        out.append(n << 4)
        out.extend(payload)
        return bytes(out)
    out.append(0xF0)  # literal length code 15 -> extended length follows
    extra = n - 15
    while extra >= 255:
        out.append(255)
        extra -= 255
    out.append(extra)
    out.extend(payload)
    return bytes(out)


def _minimal_elf64(soname: str = "libseed.so") -> bytes:
    """A small but structurally valid little-endian ELF64 shared object.

    Layout: ELF header, two program headers (PT_LOAD covering the whole file
    plus PT_DYNAMIC carrying DT_SONAME/DT_STRTAB/DT_STRSZ), three section
    headers (NULL, .dynsym, .dynstr with ``sh_link`` pointing at .dynstr),
    and the corresponding payloads.  ``native.parse_elf_bytes`` resolves the
    SONAME through the dynamic segment and the symbol table through the
    section link, so mutations explore the real parsing paths rather than
    the early "not an ELF" exits.
    """
    ehdr_sz = 64
    phent_sz = 56
    phnum = 2
    shent_sz = 64
    shnum = 3
    phoff = ehdr_sz
    shoff = phoff + phnum * phent_sz
    dynsym_off = shoff + shnum * shent_sz
    dynsym = struct.pack("<IBBHQQ", 1, 0x12, 0, 3, 0, 0)  # st_name=1 -> soname
    dynstr_off = dynsym_off + len(dynsym)
    dynstr = b"\x00" + soname.encode("ascii") + b"\x00"
    dyn_off = dynstr_off + len(dynstr)
    # DT_STRTAB(5), DT_STRSZ(10), DT_SONAME(14)=1, DT_NULL(0)
    dyn = struct.pack("<QQ", 5, dynstr_off) + struct.pack("<QQ", 10, len(dynstr)) \
        + struct.pack("<QQ", 14, 1) + struct.pack("<QQ", 0, 0)
    shstrtab = b"\x00.dynsym\x00.dynstr\x00"
    total = dyn_off + len(dyn) + len(shstrtab)

    ehdr = bytearray(ehdr_sz)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHIQQQIHHHHHH", ehdr, 16,
                     3, 183, 1,
                     0,        # e_entry
                     phoff,    # e_phoff
                     shoff,    # e_shoff
                     0,        # e_flags
                     ehdr_sz, phent_sz, phnum,
                     shent_sz, shnum, 0)  # shstrndx 0 (no name section needed)

    def phdr(p_type: int, flags: int, offset: int, vaddr: int,
             filesz: int) -> bytes:
        # Elf64_Phdr: type, flags, offset(Q), vaddr(Q), paddr(Q), filesz(Q),
        # memsz(Q), align(Q).
        return struct.pack("<IIQQQQQQ", p_type, flags, offset, vaddr, 0,
                           filesz, filesz, 4096)

    load_hdr = phdr(1, 5, 0, 0, total)          # PT_LOAD covers the file
    dynamic_hdr = phdr(2, 6, dyn_off, dyn_off, len(dyn))  # PT_DYNAMIC

    def shdr(name_idx: int, sh_type: int, offset: int, size: int,
             link: int = 0, entsize: int = 0) -> bytes:
        # Elf64_Shdr: name, type, flags(Q), addr(Q), offset(Q), size(Q),
        # link, info, align(Q), entsize(Q).
        return struct.pack("<IIQQQQIIQQ", name_idx, sh_type, 0, 0, offset,
                           size, link, 0, 1, entsize)

    null_hdr = bytes(shent_sz)
    # .dynsym's sh_link points at section 2 (.dynstr); the sh_name indexes
    # into .shstrtab are unused by the parser but keep the table consistent.
    dynsym_hdr = shdr(1, 11, dynsym_off, len(dynsym), link=2, entsize=24)
    dynstr_hdr = shdr(9, 3, dynstr_off, len(dynstr))
    return (bytes(ehdr) + load_hdr + dynamic_hdr
            + null_hdr + dynsym_hdr + dynstr_hdr
            + dynsym + dynstr + dyn + shstrtab)


def _minimal_macho64(cryptid: int = 0) -> bytes:
    """A minimal little-endian 64-bit Mach-O with a ``__cstring`` section.

    Layout: header, an encryption-info load command, and an
    ``LC_SEGMENT_64`` mapping a ``__TEXT,__cstring`` section that carries the
    seed's cleartext URL and secret-shaped strings, so ``parse_macho``
    reaches its section scan and string-analysis paths instead of stopping at
    the load-command loop.
    """
    cstrings = b"https://seed.example.test/api\x00" + secret_kv_payload()
    hdr_sz = 32
    enc_cmd = struct.pack("<IIIII", 0x2C, 24, 0x4000, 0x1000, cryptid) + b"\x00" * 4
    seg_cmdsize = 72 + 80  # LC_SEGMENT_64 header + one section_64 entry
    cstrings_off = hdr_sz + 24 + seg_cmdsize
    section = (
        b"__cstring\x00\x00\x00\x00\x00\x00\x00"  # sectname (16: 9 + 7 NULs)
        + b"__TEXT\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"  # segname (16)
        # addr, size, offset, align, reloff, nreloc, flags, res1, res2, res3
        + struct.pack("<QQIIIIIIII", 0x1000, len(cstrings), cstrings_off,
                      4, 0, 0, 0, 0, 0, 0)
    )
    segment = (
        struct.pack("<II16sQQQQiiII", 0x19, seg_cmdsize, b"__TEXT",
                    0x1000, 0x2000, cstrings_off, len(cstrings),
                    7, 5, 1, 0)
        + section
    )
    header = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 2,
                         24 + seg_cmdsize, 0x200000, 0)
    return header + enc_cmd + segment + cstrings


def _proto_manifest() -> bytes:
    """An aapt2-protobuf XmlNode manifest declaring the seed package."""

    def tag(field: int, wire: int) -> bytes:
        return bytes([(field << 3) | wire])

    def ld(field: int, payload: bytes) -> bytes:
        return tag(field, 2) + bytes([len(payload)]) + payload

    attr = ld(2, b"package") + ld(3, SEED_PACKAGE.encode("ascii"))
    elem = ld(3, b"manifest") + ld(4, attr)
    return ld(1, elem)


def _dex_seed() -> bytes:
    """A minimal plausible DEX header with an empty string-id table."""
    dex = bytearray(112)
    dex[0:8] = b"dex\n035\x00"
    struct.pack_into("<I", dex, 32, 112)      # file_size
    struct.pack_into("<I", dex, 56, 112)      # header fields region
    struct.pack_into("<I", dex, 64, 0)        # string_ids_size
    struct.pack_into("<I", dex, 68, 112)      # string_ids_off
    return bytes(dex)


def _info_plist_bin() -> bytes:
    return plistlib.dumps({
        "CFBundleExecutable": "SeedApp",
        "CFBundleIdentifier": SEED_BUNDLE_ID,
        "CFBundleName": "SeedApp",
        "CFBundleShortVersionString": SEED_VERSION,
        "CFBundleVersion": "12",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
    }, fmt=plistlib.FMT_BINARY)


def _mobileprovision() -> bytes:
    ent = plistlib.dumps({
        "Entitlements": {
            "get-task-allow": False,
            "keychain-access-groups": [f"{SEED_BUNDLE_ID}.*"],
        },
    }, fmt=plistlib.FMT_XML)
    return b"\x30\x82" + struct.pack(">H", len(ent)) + ent


def seed_ipa_bytes() -> bytes:
    """A synthetic .ipa: main plist, Mach-O, provisioning, privacy manifest."""
    buf = io.BytesIO()
    app = "Payload/SeedApp.app/"
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(app + "Info.plist", _info_plist_bin())
        zf.writestr(app + "SeedApp", _minimal_macho64())
        zf.writestr(app + "embedded.mobileprovision", _mobileprovision())
        zf.writestr(app + "PrivacyInfo.xcprivacy", plistlib.dumps({
            "NSPrivacyTracking": False,
            "NSPrivacyCollectedDataTypes": [],
            "NSPrivacyAccessedAPITypes": [],
        }, fmt=plistlib.FMT_XML))
        zf.writestr(app + "main.jsbundle", secret_kv_payload())
    return buf.getvalue()


def seed_apk_bytes() -> bytes:
    """A synthetic .apk exercising META-INF, native and DEX identity paths."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("META-INF/com.example.seed_version", SEED_VERSION)
        zf.writestr(
            "META-INF/maven/com.example.seed/libseed/pom.properties",
            f"groupId=com.example.seed\nartifactId=libseed\nversion={SEED_VERSION}\n",
        )
        zf.writestr("lib/arm64-v8a/libseed.so", _minimal_elf64())
        zf.writestr("classes.dex", _dex_seed() + secret_kv_payload())
    return buf.getvalue()


def seed_aab_bytes() -> bytes:
    """A synthetic .aab with protobuf manifest, dex, native lib and metadata."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("base/manifest/AndroidManifest.xml", _proto_manifest())
        zf.writestr("base/dex/classes.dex", _dex_seed())
        zf.writestr("base/lib/arm64-v8a/libseed.so", _minimal_elf64())
        zf.writestr("base/assets/www/index.html", secret_kv_payload())
        zf.writestr("BUNDLE-METADATA/com.example.seed/notes.txt", b"seed bundle metadata")
    return buf.getvalue()


def seed_dex_apk_bytes() -> bytes:
    """A synthetic .apk whose only interesting member is a classes.dex."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("classes.dex", _dex_seed() + secret_kv_payload())
    return buf.getvalue()


def seed_xalz_bytes() -> bytes:
    """A valid XALZ wrapper around a literal-only LZ4 block."""
    payload = secret_kv_payload() * 2
    block = _lz4_literal_block(payload)
    return b"XALZ" + struct.pack("<II", 0, len(payload)) + block


def seed_lz4_block_bytes() -> bytes:
    """A raw LZ4 block (no XALZ header) of pure literals."""
    return _lz4_literal_block(secret_kv_payload() * 3)


def seed_hermes_bytes() -> bytes:
    """A Hermes bytecode blob header with a plausible string storage size."""
    blob = bytearray(64)
    blob[0:8] = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"
    struct.pack_into("<I", blob, 8, 96)          # version
    struct.pack_into("<I", blob, 32, 4096)       # declared file length
    struct.pack_into("<6I", blob, 40, 8, 4, 16, 64, 2, 512)
    return bytes(blob) + secret_kv_payload()


def seed_il2cpp_bytes() -> bytes:
    """A Unity IL2CPP global-metadata.dat style header."""
    blob = bytearray(64)
    blob[0:4] = b"\xaf\x1b\xb1\xfa"
    struct.pack_into("<i", blob, 4, 29)
    struct.pack_into("<6I", blob, 8, 64, 128, 192, 256, 320, 384)
    return bytes(blob) + secret_kv_payload()


def seed_xamarin_blob_bytes() -> bytes:
    """A Xamarin XABA assembly-store header plus a store entry count."""
    return b"XABA" + struct.pack("<I", 2) + struct.pack("<I", 64) + secret_kv_payload()


def seed_dotnet_us_heap_bytes() -> bytes:
    """A .NET PE-shaped blob with a BSJB metadata header carrying a #US heap.

    The BSJB header follows ECMA-335 layout: signature, version length (16,
    padded version string), flags, stream count, then one stream header
    (offset, size, NUL-padded name) per stream, with the #US heap placed at
    the declared offset relative to the BSJB start.  The #US heap entries use
    ECMA-335 compressed length prefixes followed by UTF-16LE payload and a
    trailing flag byte, matching what ``static_crossplatform`` extracts from
    managed assemblies.
    """

    def us_entry(text: str) -> bytes:
        raw = text.encode("utf-16-le") + b"\x01"
        ln = len(raw)
        if ln < 0x80:
            prefix = bytes([ln])
        elif ln < 0x4000:
            prefix = bytes([0x80 | (ln >> 8), ln & 0xFF])
        else:
            prefix = bytes([0xC0 | (ln >> 24), (ln >> 16) & 0xFF, (ln >> 8) & 0xFF, ln & 0xFF])
        return prefix + raw

    us_heap = b"\x00" + us_entry(f"api_key={CANARY_KV}") + us_entry("SeedUserString for the campaign")
    prefix_blob = b"\x00\x00\x00\x00" + b"PE\x00\x00seed"  # opaque PE-ish prefix
    version = b"v4.0.30319\x00\x00\x00\x00\x00\x00"  # exactly 16 bytes
    # BSJB header: magic(4) + major/minor(2+2) + reserved(4) + ver_len(4)
    # + version(16) + flags(2) + stream count(2) = 36 bytes.
    header_sz = 4 + 12 + len(version) + 4
    stream_hdr_sz = 4 + 4 + 4  # offset + size + "#US\0"
    us_rel_off = header_sz + stream_hdr_sz
    bsjb = (
        b"BSJB"
        + struct.pack("<HHII", 1, 1, 0, len(version))
        + version
        + struct.pack("<HH", 0, 1)  # flags, stream count
        + struct.pack("<II", us_rel_off, len(us_heap))
        + b"#US\x00"
    )
    assert len(bsjb) == header_sz + stream_hdr_sz, (len(bsjb), header_sz, stream_hdr_sz)
    return prefix_blob + bsjb + us_heap + secret_kv_payload()


def seed_dotnet_il_bytes() -> bytes:
    """A structurally valid managed assembly with one signal-bearing method.

    Builds the ECMA-335 layout the managed-IL semantic extractor parses: PE32
    headers, CLR directory, BSJB streams (#~ tables + #Strings + #US), a
    TypeDef with one method whose body loads a cleartext literal and calls a
    MemberRef, plus a second constant-true method for delegate-proof shapes.
    Mutations therefore reach table-layout, heap, header, and IL decoding.
    """

    def enc_uint(v: int) -> bytes:
        if v < 0x80:
            return bytes([v])
        if v < 0x4000:
            return bytes([0x80 | (v >> 8), v & 0xFF])
        return bytes([0xC0 | (v >> 24), (v >> 16) & 0xFF, (v >> 8) & 0xFF, v & 0xFF])

    strings = bytearray(b"\x00")

    def s_idx(text: str) -> int:
        i = len(strings)
        strings.extend(text.encode("utf-8") + b"\x00")
        return i

    ns_http, ty_http = s_idx("System.Net.Http"), s_idx("HttpClient")
    ns_net, ty_net = s_idx("System.Net"), s_idx("ServicePointManager")
    ns_app, ty_app = s_idx("Seed.App"), s_idx("Client")
    m_get = s_idx("GetAsync")
    m_set = s_idx("set_ServerCertificateValidationCallback")
    m_sync = s_idx("SyncOrders")
    m_trust = s_idx("TrustAll")
    m_accept = s_idx("AcceptAll")
    mod_name = s_idx("Seed.dll")

    us = bytearray(b"\x00")
    us_entry1 = f"http://seed.dotnet-il.test/{CANARY_KV}".encode("utf-16-le") + b"\x01"
    us.extend(enc_uint(len(us_entry1)))
    us.extend(us_entry1)

    def call(token: int) -> bytes:
        return b"\x28" + struct.pack("<I", token)

    def ldstr(token: int) -> bytes:
        return b"\x72" + struct.pack("<I", token)

    il_fetch = ldstr(0x70000001) + call(0x0A000001) + b"\x2A"
    il_trust = b"\xFE\x06" + struct.pack("<I", 0x06000003) + call(0x0A000002) + b"\x2A"
    il_accept = b"\x17\x2A"

    tables = bytearray(struct.pack("<IBBBB", 0, 1, 1, 0, 0))
    valid = (1 << 0) | (1 << 1) | (1 << 2) | (1 << 6) | (1 << 0x0A)
    tables.extend(struct.pack("<Q", valid))
    tables.extend(struct.pack("<Q", 0))
    for _table, _count in ((0x00, 1), (0x01, 2), (0x02, 1), (0x06, 3), (0x0A, 2)):
        tables.extend(struct.pack("<I", _count))
    tables.extend(struct.pack("<HH", 0, mod_name) + b"\x00" * 6)  # Module (10 B)
    # TypeRef rows: ResolutionScope, Name, Namespace (ECMA-335 II.22.32).
    tables.extend(struct.pack("<HHH", 0, ty_http, ns_http))  # TypeRef 1
    tables.extend(struct.pack("<HHH", 0, ty_net, ns_net))  # TypeRef 2
    # TypeDef row: Flags(4) Name(2) Namespace(2) Extends(2) FieldList(2) MethodList(2)
    tables.extend(struct.pack("<IHHHHH", 0, ty_app, ns_app, 0, 1, 1))
    # MethodDef rows: RVAs patched after body layout, names assigned here.
    mdef_rel = len(tables)
    for name_idx in (m_sync, m_trust, m_accept):
        tables.extend(struct.pack("<IHHHHH", 0, 0, 0, name_idx, 0, 1))
    tables.extend(struct.pack("<HH", (1 << 2) | 1, m_get))  # MemberRef 1
    tables.extend(struct.pack("<HH", (2 << 2) | 1, m_set))  # MemberRef 2

    bodies = bytearray()
    body_rel_offsets: list[int] = []

    def append_body(il: bytes) -> None:
        pad = (-len(bodies)) % 4
        bodies.extend(b"\x00" * pad)
        body_rel_offsets.append(len(bodies))
        bodies.extend(bytes([(len(il) << 2) | 0x02]) + il)

    append_body(il_fetch)
    append_body(il_trust)
    append_body(il_accept)
    # MethodDef RVAs are absolute: bodies sit after the BSJB blob, whose size
    # is computable from the stream layout before anything is assembled.
    ver_len = len(b"v4.0.30319\x00\x00")
    stream_hdr = sum(8 + ((len(n) + 1 + 3) & ~3) for n in ("#~", "#Strings", "#US"))
    hdr_len = 16 + ver_len + 4 + stream_hdr
    body_base_file = (
        0x250
        + hdr_len
        + ((len(tables) + 3) & ~3)
        + ((len(strings) + 3) & ~3)
        + ((len(us) + 3) & ~3)
    )
    base_rva = 0x2000 + (body_base_file - 0x200)
    for i, rel in enumerate(body_rel_offsets):
        struct.pack_into("<I", tables, mdef_rel + i * 14, base_rva + rel)

    ver = b"v4.0.30319\x00\x00"
    streams = [("#~", bytes(tables)), ("#Strings", bytes(strings)), ("#US", bytes(us))]
    hdr_len = 16 + len(ver) + 4 + sum(8 + ((len(n) + 1 + 3) & ~3) for n, _ in streams)
    cursor = hdr_len
    hdr = bytearray(b"BSJB" + struct.pack("<HHII", 1, 1, 0, len(ver)) + ver + struct.pack("<HH", 0, len(streams)))
    payloads = bytearray()
    for name, data in streams:
        hdr.extend(struct.pack("<II", cursor, len(data)))
        raw = name.encode("ascii") + b"\x00"
        hdr.extend(raw + b"\x00" * ((-len(raw)) % 4))
        payloads.extend(data)
        cursor += len(data)
        cursor = (cursor + 3) & ~3
        payloads.extend(b"\x00" * ((-len(payloads)) % 4))
    bsjb = bytes(hdr) + bytes(payloads)

    cli_off = 0x200
    meta_off = 0x250
    text = bytearray(72)
    struct.pack_into("<I", text, 0, 72)
    struct.pack_into("<HH", text, 4, 2, 5)
    struct.pack_into("<II", text, 8, 0x2050, len(bsjb))
    struct.pack_into("<I", text, 16, 0x1)
    text.extend(b"\x00" * (meta_off - cli_off - len(text)))
    text.extend(bsjb)
    body_base = meta_off + len(bsjb)
    body_base = (body_base + 3) & ~3
    text.extend(b"\x00" * (body_base - cli_off - len(text)))
    text.extend(bodies)

    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    pe = bytearray(b"PE\x00\x00" + struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 224, 0x2102))
    opt = bytearray(224)
    struct.pack_into("<H", opt, 0, 0x10B)
    struct.pack_into("<I", opt, 92, 16)
    struct.pack_into("<II", opt, 96 + 14 * 8, 0x2000, 72)
    sect = bytearray(40)
    sect[0:6] = b".text\x00"
    struct.pack_into("<IIII", sect, 8, len(text), 0x2000, len(text), cli_off)
    blob = bytes(dos) + bytes(pe) + bytes(opt) + bytes(sect)
    blob += b"\x00" * (cli_off - len(blob))
    return blob + bytes(text)


def seed_plugin_artefact_bytes() -> bytes:
    """A plugin artefact document shaped like the plugin host expects."""
    finding = {
        "rule_id": "SEED-PLUGIN-RULE",
        "title": "Synthetic plugin finding",
        "severity": "low",
        "confidence": "potential",
        "evidence": f"matched {CANARY_KV} in the seed artefact",
        "location": "seed/artifact.txt:1",
    }
    import json

    return json.dumps({
        "engine": "seed",
        "findings": [finding],
        "tool_versions": {"seed": "1.0.0"},
    }, indent=1).encode("utf-8")


def seed_finding_doc_bytes() -> bytes:
    """A canonical-ish finding document for schema-adapter mutation."""
    import json

    return json.dumps({
        "rule_id": "SECRET-ASSIGN",
        "title": "Hardcoded secret",
        "severity": "high",
        "masvs": "MASVS-STORAGE-2",
        "confidence": "confirmed",
        "evidence": f'ed.putString("api_key", "{CANARY_KV}")',
        "location": "sources/com/example/Seed.java:7",
        "snippet": secret_kv_payload().decode("utf-8"),
    }, indent=1).encode("utf-8")


def seed_osv_response_doc() -> dict:
    """An OSV querybatch response document matching the seed dependency."""
    return {
        "results": [
            {
                "vulns": [
                    {
                        "id": "OSV-SEED-0001",
                        "summary": "Synthetic advisory for the seed dependency",
                        "aliases": ["CVE-2026-0001"],
                        "affected": [
                            {
                                "package": {"ecosystem": "Maven", "name": "com.example.seed:libseed"},
                                "ranges": [
                                    {"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}
                                ],
                            }
                        ],
                        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
                        "database_specific": {"severity": "high"},
                        "references": [{"type": "WEB", "url": "https://seed.example.test/advisory"}],
                    }
                ]
            }
        ]
    }


def seed_osv_db_zip_bytes() -> bytes:
    """A compressed offline OSV database (zip of advisory JSON documents)."""
    import json

    advisory = {
        "id": "OSV-SEED-0001",
        "summary": "Synthetic advisory for the seed dependency",
        "affected": [
            {
                "package": {"ecosystem": "Maven", "name": "com.example.seed:libseed"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0.0"}, {"fixed": "2.0.0"}]}],
            }
        ],
    }
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Maven/OSV-SEED-0001.json", json.dumps(advisory, indent=1))
    return buf.getvalue()


def seed_dependency() -> dict:
    """The dependency record the OSV seeds are built to match."""
    return {
        "fileName": "libseed-1.2.3.jar",
        "group": "com.example.seed",
        "artifact": "libseed",
        "version": SEED_VERSION,
        "sha1": "0" * 40,
        "identifiers": [f"pkg:maven/com.example.seed/libseed@{SEED_VERSION}"],
    }


def write_seed_file(directory: Path, name: str, data: bytes) -> Path:
    """Write *data* as *name* inside *directory* and return the path."""
    path = directory / name
    path.write_bytes(data)
    return path
