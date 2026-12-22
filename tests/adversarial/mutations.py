"""Seeded mutation operators for the parser mutation campaign.

Two operator families exist:

- byte-level operators (bit flips, truncation, splices, boundary values) that
  apply to any input;
- zip-structure operators that locate archive headers (local file headers and
  central directory entries) and corrupt specific fields with boundary values
  (lying sizes, unsupported compression methods, encrypted/patched flag bits,
  traversal member names, symlink mode attributes).

Every operator is a pure function ``(data, rng) -> bytes``; which operator
runs and with which parameters is decided solely by the caller-provided
``random.Random`` instance, so the same seed always produces the same mutated
input.  The generators never reach the network or the filesystem.
"""
from __future__ import annotations

import random
import struct
import zipfile
from collections.abc import Callable

# Bytes with a history of finding parser edge cases.
_BOUNDARY_BYTES = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x7F, 0x80, 0xC0, 0xFE, 0xFF)
# Declared-size values used by the inflate operators (2 GiB / 4 GiB - 1).
_INFLATED_32 = (0x7FFFFFFF, 0xFFFFFFFF, 0xFFFF, 64)
_LFH_SIG = b"PK\x03\x04"
_CDH_SIG = b"PK\x01\x02"


def _find_all(data: bytes, sig: bytes) -> list[int]:
    out: list[int] = []
    start = 0
    while True:
        idx = data.find(sig, start)
        if idx < 0:
            return out
        out.append(idx)
        start = idx + 1


def _rand_span(rng: random.Random, length: int, max_len: int) -> tuple[int, int]:
    """A random ``(start, end)`` span with 1..max_len bytes inside *length*."""
    span = rng.randint(1, max(1, min(max_len, length)))
    start = rng.randrange(0, max(1, length - span + 1))
    return start, min(length, start + span)


def _random_payload(rng: random.Random, size: int) -> bytes:
    return bytes(rng.randrange(256) for _ in range(size))


# --- byte-level operators -------------------------------------------------


def _op_flip_bit(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    b = bytearray(data)
    idx = rng.randrange(len(b))
    b[idx] ^= 1 << rng.randrange(8)
    return bytes(b)


def _op_set_boundary(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    b = bytearray(data)
    b[rng.randrange(len(b))] = rng.choice(_BOUNDARY_BYTES)
    return bytes(b)


def _op_set_random(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    b = bytearray(data)
    b[rng.randrange(len(b))] = rng.randrange(256)
    return bytes(b)


def _op_truncate(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    return data[: rng.randrange(len(data))]


def _op_truncate_to_empty(data: bytes, _rng: random.Random) -> bytes:
    return b""


def _op_insert_random(data: bytes, rng: random.Random) -> bytes:
    idx = rng.randrange(len(data) + 1)
    return data[:idx] + _random_payload(rng, rng.randint(1, 16)) + data[idx:]


def _op_insert_boundary_run(data: bytes, rng: random.Random) -> bytes:
    idx = rng.randrange(len(data) + 1)
    run = bytes([rng.choice(_BOUNDARY_BYTES)]) * rng.randint(1, 12)
    return data[:idx] + run + data[idx:]


def _op_delete_span(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    start, end = _rand_span(rng, len(data), 16)
    return data[:start] + data[end:]


def _op_repeat_span(data: bytes, rng: random.Random) -> bytes:
    if not data:
        return data
    start, end = _rand_span(rng, len(data), 16)
    return data[:end] + data[start:end] + data[end:]


def _op_swap_spans(data: bytes, rng: random.Random) -> bytes:
    if len(data) < 4:
        return data
    a0, a1 = _rand_span(rng, len(data), 8)
    b0, b1 = _rand_span(rng, len(data), 8)
    if a0 > b0:
        (a0, a1), (b0, b1) = (b0, b1), (a0, a1)
    mid1, mid2 = data[a0:a1], data[b0:b1]
    middle = data[a1:b0]
    return data[:a0] + mid2 + middle + mid1 + data[b1:]


def _op_append_random(data: bytes, rng: random.Random) -> bytes:
    return data + _random_payload(rng, rng.randint(1, 32))


def _op_append_boundary_run(data: bytes, rng: random.Random) -> bytes:
    return data + bytes([rng.choice(_BOUNDARY_BYTES)]) * rng.randint(1, 64)


# --- zip-structure operators ----------------------------------------------


def _fits(data_len: int, off: int, span: int) -> bool:
    """True when a fixed-layout header at *off* fits whole inside the buffer."""
    return 0 <= off and off + span <= data_len


def _op_zip_field_corrupt(data: bytes, rng: random.Random) -> bytes:
    """Overwrite a random byte inside a located zip header region."""
    if not data:
        return data
    regions: list[tuple[int, int]] = []
    for sig, span in ((_LFH_SIG, 30), (_CDH_SIG, 46)):
        for off in _find_all(data, sig):
            if _fits(len(data), off, span):
                regions.append((off, off + span))
    if not regions:
        return data
    off, end = rng.choice(regions)
    b = bytearray(data)
    b[rng.randrange(off, end)] = rng.choice(_BOUNDARY_BYTES)
    return bytes(b)


def _op_zip_inflate_declared_size(data: bytes, rng: random.Random) -> bytes:
    """Set a declared compressed/uncompressed size field to a huge value."""
    cdhs = [off for off in _find_all(data, _CDH_SIG) if _fits(len(data), off, 28)]
    lfhs = [off for off in _find_all(data, _LFH_SIG) if _fits(len(data), off, 26)]
    if not cdhs and not lfhs:
        return data
    b = bytearray(data)
    if cdhs and (not lfhs or rng.random() < 0.5):
        off = rng.choice(cdhs)
        # CDH: crc@16, compressed size@20, uncompressed size@24
        struct.pack_into("<I", b, off + rng.choice((20, 24)), rng.choice(_INFLATED_32))
    else:
        off = rng.choice(lfhs)
        # LFH: crc@14, compressed size@18, uncompressed size@22
        struct.pack_into("<I", b, off + rng.choice((18, 22)), rng.choice(_INFLATED_32))
    return bytes(b)


def _op_zip_corrupt_method_or_flags(data: bytes, rng: random.Random) -> bytes:
    """Set a compression-method or flag field to an unsupported/boundary value."""
    cdhs = [off for off in _find_all(data, _CDH_SIG) if _fits(len(data), off, 12)]
    lfhs = [off for off in _find_all(data, _LFH_SIG) if _fits(len(data), off, 12)]
    if not cdhs and not lfhs:
        return data
    b = bytearray(data)
    values = (0x0001, 0x0008, 0x0020, 0x0040, 0x2000)
    if cdhs and (not lfhs or rng.random() < 0.5):
        off = rng.choice(cdhs)
        if rng.random() < 0.5:
            struct.pack_into("<H", b, off + 10, rng.choice((1, 2, 3, 4, 5, 6, 7, 9, 96, 99, 0xFFFF)))
        else:
            struct.pack_into("<H", b, off + 8, rng.choice(values))
    else:
        off = rng.choice(lfhs)
        if rng.random() < 0.5:
            struct.pack_into("<H", b, off + 8, rng.choice(values))
        else:
            struct.pack_into("<H", b, off + 10, rng.choice((1, 2, 3, 4, 5, 6, 7, 9, 96, 99, 0xFFFF)))
    return bytes(b)


def _rewrite_member_names(data: bytes, old: bytes, new: bytes) -> bytes:
    """Replace a member name in the local header and central directory.

    The local-file-header and central-directory name-length fields are
    rewritten to the new length so the produced archive stays structurally
    consistent enough for parsers to reach member reads.  Headers that do not
    fit whole inside the buffer (a truncated archive) are left alone.
    """
    b = bytearray(data)
    for sig, name_len_off, hdr_len in ((_LFH_SIG, 26, 30), (_CDH_SIG, 28, 46)):
        pos = 0
        while True:
            idx = b.find(sig, pos)
            if idx < 0:
                break
            pos = idx + 4
            if not _fits(len(b), idx, hdr_len):
                continue
            struct.pack_into("<H", b, idx + name_len_off, len(new))
            # Overwrite whatever follows the fixed header up to the old length.
            name_start = idx + hdr_len
            b[name_start : name_start + len(old)] = new
    return bytes(b)


def _op_zip_hostile_member_name(data: bytes, rng: random.Random) -> bytes:
    """Rename a member to a traversal/absolute/backslash/symlink-shaped path."""
    hostile = rng.choice((
        b"../../escaped.txt",
        b"a/../..//../escaped2.txt",
        b"/absolute/escape.txt",
        b"dir\\..\\..\\escape.txt",
        b"....//....//escape.txt",
        b"dir/../" + b"x" * 200,
        b"\x00hidden",
        b"dir/subdir/../../../deep_escape.txt",
    ))
    members: list[bytes] = []
    for off in _find_all(data, _LFH_SIG):
        if not _fits(len(data), off, 30):
            continue
        n = struct.unpack_from("<H", data, off + 26)[0]
        if 0 < n < 512 and off + 30 + n <= len(data):
            members.append(data[off + 30 : off + 30 + n])
    if not members:
        return data
    old = rng.choice(members)
    return _rewrite_member_names(data, old, hostile)


def _op_zip_symlink_member(data: bytes, rng: random.Random) -> bytes:
    """Give a member a symlink file mode in its external attributes."""
    cdhs = [off for off in _find_all(data, _CDH_SIG) if _fits(len(data), off, 42)]
    if not cdhs:
        return data
    off = rng.choice(cdhs)
    b = bytearray(data)
    # CDH external_attr sits at offset 38 (4 bytes, high 16 bits = POSIX mode).
    struct.pack_into("<I", b, off + 38, (0o120777 << 16) | rng.randrange(0x10000))
    return bytes(b)


# --- registry ---------------------------------------------------------------

ByteOp = Callable[[bytes, random.Random], bytes]

BYTE_OPS: dict[str, ByteOp] = {
    "flip_bit": _op_flip_bit,
    "set_boundary": _op_set_boundary,
    "set_random": _op_set_random,
    "truncate": _op_truncate,
    "truncate_empty": _op_truncate_to_empty,
    "insert_random": _op_insert_random,
    "insert_boundary_run": _op_insert_boundary_run,
    "delete_span": _op_delete_span,
    "repeat_span": _op_repeat_span,
    "swap_spans": _op_swap_spans,
    "append_random": _op_append_random,
    "append_boundary_run": _op_append_boundary_run,
}

ZIP_OPS: dict[str, ByteOp] = {
    "zip_field_corrupt": _op_zip_field_corrupt,
    "zip_inflate_declared_size": _op_zip_inflate_declared_size,
    "zip_corrupt_method_or_flags": _op_zip_corrupt_method_or_flags,
    "zip_hostile_member_name": _op_zip_hostile_member_name,
    "zip_symlink_member": _op_zip_symlink_member,
}

ALL_OPS: dict[str, ByteOp] = {**BYTE_OPS, **ZIP_OPS}


def op_names(zip_kind: bool) -> tuple[str, ...]:
    """Operator names eligible for an input: zip ops only for zip-shaped seeds."""
    return tuple(BYTE_OPS) + (tuple(ZIP_OPS) if zip_kind else ())


def mutated_bytes(data: bytes, rng: random.Random, *, zip_kind: bool = False) -> bytes:
    """Apply one deterministically chosen operator to *data*.

    The operator is selected from the rng, so callers fully control
    reproducibility by seeding the rng themselves.
    """
    names = op_names(zip_kind)
    name = names[rng.randrange(len(names))]
    return ALL_OPS[name](data, rng)


def mutate_bytes_input(
    data: bytes,
    rng: random.Random,
    *,
    zip_kind: bool = False,
    op_name: str | None = None,
) -> bytes:
    """Apply one operator to *data*: *op_name* when given, else rng-chosen.

    This is the single entry point the harness uses so a recorded operator
    name always reproduces the exact input the campaign saw.
    """
    if op_name is not None:
        if op_name not in ALL_OPS:
            raise ValueError(f"unknown mutation operator: {op_name}")
        return ALL_OPS[op_name](data, rng)
    return mutated_bytes(data, rng, zip_kind=zip_kind)


def _deep_lists(depth: int) -> list:
    """A nested list *depth* levels deep (recursion-bomb shaped JSON)."""
    if depth <= 0:
        return [1]
    return [_deep_lists(depth - 1)]


def mutate_json_doc(doc: object, rng: random.Random, *, max_depth: int = 24) -> object:
    """Return a structurally mutated copy of a parsed JSON document.

    One random value in the document is replaced by a differently-typed JSON
    value (scalar/list/dict swap, bogus severity strings, deep nesting capped
    at *max_depth*, huge numbers).  This complements byte mutation for the
    pure-JSON surfaces, where archive corruption is not the interesting
    failure mode - type confusion is.
    """

    def _walk(node: object) -> bool:
        # Depth-first with a rng-driven early exit once one value is replaced.
        if isinstance(node, dict):
            keys = list(node)
            if keys and rng.random() < 0.08:
                key = rng.choice(keys)
                node[key] = _replacement(rng, max_depth)
                return True
            for key in keys:
                if _walk(node[key]):
                    return True
            return False
        if isinstance(node, list):
            if node and rng.random() < 0.08:
                idx = rng.randrange(len(node))
                node[idx] = _replacement(rng, max_depth)
                return True
            for item in node:
                if _walk(item):
                    return True
            return False
        return False

    import copy

    out = copy.deepcopy(doc)
    if not _walk(out):
        # Guarantee at least one mutation even for tiny documents.
        if isinstance(out, dict):
            out["mutated"] = _replacement(rng, max_depth)
        elif isinstance(out, list):
            out.append(_replacement(rng, max_depth))
        else:
            out = _replacement(rng, max_depth)
    return out


def _replacement(rng: random.Random, max_depth: int) -> object:
    return rng.choice((
        None,
        True,
        False,
        0,
        -1,
        12345,
        2**63,
        3.5,
        "",
        " ",
        "medium",
        "critical",
        "not-a-severity",
        "../escape",
        "A" * 4096,
        [],
        {},
        [1, "two", None],
        {"severity": 17},
        _deep_lists(rng.randint(1, max_depth)),
    ))


def valid_zip(data: bytes) -> bool:
    """True when *data* opens as a zip archive (used by seed sanity checks)."""
    import io

    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            zf.namelist()
        return True
    except Exception:
        return False
