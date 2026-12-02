"""Pure-Python bounded Mach-O binary & code-signature entitlement parser for iOS.

Never executes analysed binaries; mirrors ``audit/lib/native.py``'s bounded
slicing guarantees and provides optional offline subprocess helpers for external
``rizin`` / ``ipsw`` analyzers.
"""
from __future__ import annotations

import plistlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .. import common as C
from .rules_ios import IOS_RULE_META

MACHO_MAX_BYTES = 96 * 1024 * 1024
_MAX_LOAD_COMMANDS = 4096
_MAX_FAT_ARCHES = 32
_MAX_SYMTAB_BYTES = 16 * 1024 * 1024
_MAX_CODESIG_BYTES = 8 * 1024 * 1024

_MH_MAGIC = 0xFEEDFACE
_MH_CIGAM = 0xCEFAEDFE
_MH_MAGIC_64 = 0xFEEDFACF
_MH_CIGAM_64 = 0xCFFAEDFE
_FAT_MAGIC = 0xCAFEBABE
_FAT_CIGAM = 0xBEBAFECA
_FAT_MAGIC_64 = 0xCAFEBABF
_FAT_CIGAM_64 = 0xBFBECAFE

_CPU_TYPE_ARM64 = 0x0100000C
_CPU_NAMES = {
    0x0100000C: "arm64",
    12: "arm",
    0x01000007: "x86_64",
    7: "x86",
}

_MH_PIE = 0x200000
_LC_SYMTAB = 0x2
_LC_CODE_SIGNATURE = 0x1D
_LC_ENCRYPTION_INFO = 0x21
_LC_ENCRYPTION_INFO_64 = 0x2C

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
_ARC_SYMS = frozenset({"_objc_release", "objc_release", "_objc_retain", "objc_retain", "_objc_autoreleaseReturnValue"})
_OBJC_INDICATOR_SYMS = frozenset({"_objc_msgSend", "objc_msgSend", "_objc_alloc", "objc_alloc", "_objc_release", "_objc_retain"})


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
            parsed = plistlib.loads(xml_bytes)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}
    return {}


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
    ncmds = min(hdr[4], _MAX_LOAD_COMMANDS)
    sizeofcmds = hdr[5]
    flags = hdr[6]
    arch = _CPU_NAMES.get(cputype, f"0x{cputype:x}")

    cmd_cursor = hdr_sz
    cmds_end = min(len(slice_blob), hdr_sz + sizeofcmds)
    has_enc = False
    cryptid: int | None = None
    symbols: set[str] = set()
    symbols_resolved = False
    entitlements: dict[str, Any] = {}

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
            ent = _parse_entitlements_codesig(slice_blob, dataoff, datasize)
            if ent:
                entitlements = ent
        elif cmd == _LC_SYMTAB and cmdsize >= 24:
            _symoff, nsyms, stroff, strsize = struct.unpack_from(f"{endian}IIII", slice_blob, cmd_cursor + 8)
            if stroff < len(slice_blob) and 0 < strsize <= _MAX_SYMTAB_BYTES and stroff + strsize <= len(slice_blob):
                strtab = slice_blob[stroff : stroff + strsize]
                for item in strtab.split(b"\x00"):
                    if item:
                        symbols.add(item.decode("ascii", errors="ignore"))
                symbols_resolved = bool(symbols or nsyms > 0)
        cmd_cursor += cmdsize

    is_objc = any(sym in symbols for sym in _OBJC_INDICATOR_SYMS) if symbols_resolved else False
    has_canary = any(sym in symbols for sym in _CANARY_SYMS) if symbols_resolved else None
    has_arc = (any(sym in symbols for sym in _ARC_SYMS) if is_objc else None) if symbols_resolved else None

    unsafe_imports: dict[str, list[str]] = {}
    if symbols:
        for rule_id, names in _UNSAFE_IMPORT_RULES.items():
            matched = sorted({n.lstrip("_") for n in names if n in symbols})
            if matched:
                unsafe_imports[rule_id] = matched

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


def evaluate_macho(info: MachoInfo, rel_path: str = "Mach-O") -> list[dict[str, Any]]:
    """Convert ``MachoInfo`` hardening and symbol observations into findings."""
    findings: list[dict[str, Any]] = []
    if not info.has_pie:
        findings.append(
            _mk_ios(
                "IOS-MACHO-NO-PIE",
                "confirmed",
                f"{rel_path} ({info.arch}) header flags=0x{info.flags:x} lack MH_PIE",
                location=rel_path,
                extra={"arch": info.arch, "flags": info.flags},
            )
        )
    if info.symbols_resolved and info.has_canary is False:
        findings.append(
            _mk_ios(
                "IOS-MACHO-NO-CANARY",
                "potential",
                f"{rel_path} ({info.arch}) symbol table lacks ___stack_chk_guard/___stack_chk_fail",
                location=rel_path,
                extra={"arch": info.arch},
            )
        )
    if info.symbols_resolved and info.has_arc is False:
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
    else:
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
    return findings


def run_rizin_macho(binary_path: Path, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Optional offline ``rizin`` Mach-O header/import check (subprocess-isolated, unavailable-safe)."""
    c = C.as_config(cfg)
    rz_bin = str(c.get("analyzers.rizin.binary") or "rizin")
    resolved = C.which(rz_bin)
    if not resolved:
        return {"available": False, "status": "unavailable", "reason": f"{rz_bin} binary not installed"}
    if not binary_path.is_file() or binary_path.is_symlink():
        return {"available": True, "status": "error", "reason": f"invalid binary path: {binary_path}"}
    res = C.run(
        [resolved, "-q", "-2", "-c", "iIj;iij", str(binary_path)],
        env=C.child_env(),
        timeout=min(120, int(c.get("analyzers.rizin.timeout_sec", 120) or 120)),
    )
    if res.returncode != 0:
        return {"available": True, "status": "error", "reason": C.redact(res.stderr[:200] or "rizin failed")}
    return {"available": True, "status": "ok", "stdout": res.stdout[:65536]}


def run_ipsw_info(ipa_path: Path, cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Optional offline ``ipsw`` Mach-O/entitlement helper (subprocess-isolated, unavailable-safe)."""
    c = C.as_config(cfg)
    ipsw_bin = str(c.get("analyzers.ipsw.binary", "") or "ipsw")
    resolved = C.which(ipsw_bin)
    if not resolved:
        return {"available": False, "status": "unavailable", "reason": f"{ipsw_bin} binary not installed"}
    if not ipa_path.is_file():
        return {"available": True, "status": "error", "reason": f"IPA not found: {ipa_path}"}
    res = C.run(
        [resolved, "macho", "info", str(ipa_path)],
        env=C.child_env(),
        timeout=120,
    )
    if res.returncode != 0:
        return {"available": True, "status": "error", "reason": C.redact(res.stderr[:200] or "ipsw failed")}
    return {"available": True, "status": "ok", "stdout": res.stdout[:65536]}
