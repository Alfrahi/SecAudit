"""Xamarin / .NET MAUI assembly store, XALZ/LZ4, and #US string extractor."""
from __future__ import annotations

import re
import struct
from pathlib import Path
from typing import Any, Callable

from .. import common as C
from .. import rules_manifest as RM
from ..xplat_dotnet_il import _parse_dotnet_bsjb_streams, _read_compressed_uint
from .common import (
    XPLAT_MAX_DECOMPRESSED_BYTES,
    XPLAT_MAX_XABA_ENTRIES,
    _extract_ascii_strings,
    _extract_utf16le_strings,
    _is_safe_regular_file,
    _iter_bounded_files,
    _mk_xplat,
    _read_bounded,
    _scan_binary_strings,
    _stream_binary_scan,
)

_XAMARIN_BLOB_MAGICS = (b"XABA", b"XALZ")
_DOTNET_BSJB_MAGIC = b"BSJB"


def inspect_xamarin_blob(blob: bytes) -> dict[str, Any] | None:
    """Return Xamarin ``assemblies.blob`` header info if a known magic matches."""
    if not blob or len(blob) < 8:
        return None
    for magic in _XAMARIN_BLOB_MAGICS:
        if blob.startswith(magic):
            entry_count = struct.unpack_from("<I", blob, 4)[0]
            return {"magic": magic.decode("ascii"), "header_word": entry_count}
    return None


def lz4_decompress_block(src: bytes, *, max_out: int = XPLAT_MAX_DECOMPRESSED_BYTES, expected_size: int | None = None) -> bytes:
    """Pure-Python bounded LZ4 raw block decoder with decompression-bomb guards.

    Implements the standard LZ4 block format used by Xamarin/MAUI ``XALZ``
    assembly payloads. Enforces strict bounds against truncated inputs, invalid
    back-reference offsets, and outputs exceeding ``max_out``.
    """
    if max_out <= 0:
        raise ValueError("max_out must be positive")
    cap = min(max_out, expected_size) if (expected_size is not None and expected_size > 0) else max_out
    if expected_size is not None and expected_size > max_out:
        raise ValueError(f"XALZ declared uncompressed size {expected_size} exceeds cap {max_out}")

    n = len(src)
    pos = 0
    out = bytearray()

    while pos < n:
        token = src[pos]
        pos += 1
        lit_len = (token >> 4) & 0x0F
        match_base = token & 0x0F

        if lit_len == 15:
            while True:
                if pos >= n:
                    raise ValueError("truncated LZ4 literal length")
                extra = src[pos]
                pos += 1
                lit_len += extra
                if lit_len > cap:
                    raise ValueError("LZ4 literal length exceeds output cap")
                if extra != 255:
                    break

        if pos + lit_len > n:
            raise ValueError("truncated LZ4 literal payload")
        if len(out) + lit_len > cap:
            raise ValueError("LZ4 decompressed output exceeds cap")
        if lit_len:
            out.extend(src[pos : pos + lit_len])
            pos += lit_len

        if pos == n:
            break
        if pos + 2 > n:
            raise ValueError("truncated LZ4 match offset")

        offset = src[pos] | (src[pos + 1] << 8)
        pos += 2
        if offset == 0 or offset > len(out):
            raise ValueError(f"invalid LZ4 match offset {offset}")

        match_len = match_base + 4
        if match_base == 15:
            while True:
                if pos >= n:
                    raise ValueError("truncated LZ4 match length")
                extra = src[pos]
                pos += 1
                match_len += extra
                if len(out) + match_len > cap:
                    raise ValueError("LZ4 match length exceeds output cap")
                if extra != 255:
                    break

        if len(out) + match_len > cap:
            raise ValueError("LZ4 decompressed output exceeds cap")

        if offset >= match_len:
            start = len(out) - offset
            out.extend(out[start : start + match_len])
        else:
            unit = bytes(out[-offset:])
            q, r = divmod(match_len, offset)
            out.extend(unit * q + unit[:r])

    return bytes(out)


def decompress_xalz(blob: bytes, *, max_out: int = XPLAT_MAX_DECOMPRESSED_BYTES) -> bytes:
    """Decompress a Xamarin/MAUI ``XALZ`` assembly payload safely."""
    if not blob or len(blob) < 12 or not blob.startswith(b"XALZ"):
        raise ValueError("not an XALZ payload")
    _desc_idx, uncomp_len = struct.unpack_from("<II", blob, 4)
    if uncomp_len == 0:
        raise ValueError("XALZ header declares zero uncompressed length")
    if uncomp_len > max_out:
        raise ValueError(f"XALZ uncompressed length {uncomp_len} exceeds cap {max_out}")
    out = lz4_decompress_block(blob[12:], max_out=max_out, expected_size=uncomp_len)
    if len(out) != uncomp_len:
        raise ValueError(f"XALZ decompressed length mismatch ({len(out)} != {uncomp_len})")
    return out


def _parse_us_heap_bytes(us_blob: bytes) -> list[str]:
    """Extract printable string literals from a .NET ``#US`` metadata heap."""
    if not us_blob or len(us_blob) < 4:
        return []
    out: list[str] = []
    pos = 1 if us_blob[0] == 0 else 0
    n = len(us_blob)
    while pos < n:
        res = _read_compressed_uint(us_blob, pos)
        if res is None:
            break
        length, pos = res
        if length == 0:
            continue
        if pos + length > n:
            break
        entry = us_blob[pos : pos + length]
        pos += length
        if len(entry) < 3:
            continue
        # Last byte in each #US entry is a terminal byte; preceding bytes are UTF-16LE.
        raw_utf16 = entry[:-1]
        if len(raw_utf16) % 2 != 0:
            raw_utf16 = raw_utf16[:-1]
        if len(raw_utf16) < 12:
            continue
        decoded = raw_utf16.decode("utf-16-le", errors="replace").strip("\x00")
        if len(decoded) >= 6 and any(ch.isprintable() and not ch.isspace() for ch in decoded):
            out.append(decoded[:512])
    return out


def _extract_dotnet_user_strings(blob: bytes) -> list[str]:
    """Extract .NET ``#US`` heap literals from a PE assembly blob."""
    pos = blob.find(_DOTNET_BSJB_MAGIC)
    if pos < 0:
        return []
    streams = _parse_dotnet_bsjb_streams(blob, pos)
    us_loc = streams.get("#US")
    if not us_loc:
        return []
    off, sz = us_loc
    return _parse_us_heap_bytes(blob[off : off + sz])


def _extract_dotnet_module_name(blob: bytes) -> str:
    """Return the ECMA-335 ``Module`` table name if ``blob`` contains valid CLI metadata."""
    pos = blob.find(_DOTNET_BSJB_MAGIC)
    if pos < 0:
        return ""
    streams = _parse_dotnet_bsjb_streams(blob, pos)
    tbl_loc = streams.get("#~") or streams.get("#-")
    str_loc = streams.get("#Strings")
    if not tbl_loc or not str_loc:
        return ""
    t_off, t_sz = tbl_loc
    s_off, s_sz = str_loc
    if t_sz < 24:
        return ""
    heap_sizes = blob[t_off + 6]
    str_idx_4 = bool(heap_sizes & 0x01)
    valid_mask = struct.unpack_from("<Q", blob, t_off + 8)[0]
    if (valid_mask & 1) == 0:
        return ""
    row_counts_n = valid_mask.bit_count()
    mod_row_off = t_off + 24 + row_counts_n * 4
    idx_sz = 4 if str_idx_4 else 2
    if mod_row_off + 2 + idx_sz > t_off + t_sz:
        return ""
    name_idx = struct.unpack_from("<I" if str_idx_4 else "<H", blob, mod_row_off + 2)[0]
    if name_idx >= s_sz:
        return ""
    abs_str = s_off + name_idx
    nul = blob.find(b"\x00", abs_str, min(s_off + s_sz, abs_str + 260))
    if nul <= abs_str:
        return ""
    return blob[abs_str:nul].decode("utf-8", errors="replace").strip()


def _extract_pe_dotnet_strings(blob: bytes) -> list[str]:
    """Extract ASCII, UTF-16LE, and .NET ``#US`` strings while preserving order without bloat."""
    seen: set[str] = set()
    out: list[str] = []
    for item in _extract_dotnet_user_strings(blob) + _extract_ascii_strings(blob) + _extract_utf16le_strings(blob):
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def _extract_us_from_file_at_bsjb(
    path: Path,
    bsjb_file_offset: int,
    *,
    max_decompressed_bytes: int,
) -> list[str]:
    """Seek-read a .NET ``BSJB`` header and ``#US`` stream directly from ``path``."""
    try:
        with open(path, "rb") as fh:
            fh.seek(bsjb_file_offset)
            hdr = fh.read(1024)
            streams = _parse_dotnet_bsjb_streams(hdr, 0, clamp_to_blob=False)
            us_loc = streams.get("#US")
            if not us_loc:
                return []
            us_off, us_size = us_loc
            fh.seek(bsjb_file_offset + us_off)
            us_blob = fh.read(min(us_size, max_decompressed_bytes))
            return _parse_us_heap_bytes(us_blob)
    except OSError:
        return []


def _safe_assembly_label(raw_name: str) -> str:
    """Sanitize untrusted assembly labels from ``assemblies.manifest`` or metadata."""
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "", str(raw_name or "").strip())
    cleaned = cleaned.replace("\\", "/").split("/")[-1]
    cleaned = cleaned.lstrip(".")
    if not cleaned or cleaned in (".", ".."):
        return "unknown.dll"
    return cleaned if cleaned.lower().endswith(".dll") else f"{cleaned}.dll"


def _is_xamarin_bcl_name(name: str) -> bool:
    return Path(name).name.lower().startswith(("system.", "microsoft.", "mono.", "mscorlib.", "netstandard."))


def _is_xamarin_bcl(path: Path) -> bool:
    return _is_xamarin_bcl_name(path.name)


def parse_assemblies_manifest(manifest_path: Path) -> dict[tuple[int, int], str]:
    """Parse Xamarin/MAUI ``assemblies.manifest`` mapping ``(blob_id, blob_idx) -> name``."""
    out: dict[tuple[int, int], str] = {}
    if not manifest_path.is_file() or manifest_path.is_symlink():
        return out
    blob, _, _ = _read_bounded(manifest_path, 2 * 1024 * 1024)
    if not blob:
        return out
    for line in blob.decode("utf-8", errors="replace").splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "Hash")):
            continue
        parts = s.split()
        if len(parts) < 5:
            continue
        try:
            blob_id = int(parts[2], 0)
            blob_idx = int(parts[3], 0)
        except ValueError:
            continue
        label = _safe_assembly_label(" ".join(parts[4:]))
        out[(blob_id, blob_idx)] = label
        out.setdefault((-1, blob_idx), label)
    return out


def _scan_xaba_blob(
    path: Path,
    *,
    rel_path: str,
    f_size: int,
    max_file_bytes: int,
    remaining_budget: int,
    max_decomp: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    stats_out: dict[str, int] | None = None,
    decomp_budget: dict[str, int] | None = None,
    semantic_runner: Any = None,
    deadline: C.StageDeadline | None = None,
) -> tuple[list[RM.Finding], int, int]:
    """Unpack a Xamarin/MAUI ``XABA`` assembly store safely under bounded caps.

    ``decomp_budget`` is a scan-wide mutable accumulator with the keys
    ``remaining`` (aggregate expanded-output budget), ``total`` (bytes
    decompressed so far) and ``truncated`` (entries skipped because the
    aggregate budget ran out). Per-entry caps still apply on top of it.
    ``semantic_runner`` (when provided) receives each decompressed user
    assembly blob for optional managed-IL recovery.

    Returns ``(findings, raw_bytes_scanned, skipped_cap_bytes)``.
    """
    try:
        with open(path, "rb") as fh:
            hdr = fh.read(20)
    except OSError:
        return [], 0, f_size

    if len(hdr) < 20 or not hdr.startswith(b"XABA"):
        cap_for_file = min(max_file_bytes, remaining_budget)
        findings, scanned, _ = _stream_binary_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            extract_utf16=True,
            parse_dotnet_us=True,
            max_decompressed_bytes=max_decomp,
            stats_out=stats_out,
            bsjb_us_extractor=_extract_us_from_file_at_bsjb,
        )
        return findings, scanned, max(0, f_size - scanned)

    version, local_count, global_count, store_id = struct.unpack_from("<4I", hdr, 4)
    if version != 1 or local_count == 0 or local_count > XPLAT_MAX_XABA_ENTRIES or (20 + local_count * 24) > f_size:
        cap_for_file = min(max_file_bytes, remaining_budget)
        findings, scanned, _ = _stream_binary_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
            secret_rule="XPLAT-XAMARIN-SECRET",
            url_conf="potential",
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            extract_utf16=True,
            parse_dotnet_us=True,
            max_decompressed_bytes=max_decomp,
            stats_out=stats_out,
            bsjb_us_extractor=_extract_us_from_file_at_bsjb,
        )
        x_meta = inspect_xamarin_blob(hdr) or {"magic": "XABA", "header_word": version}
        info_finding = _mk_xplat(
            "XPLAT-XAMARIN-ASSEMBLIES",
            "confirmed",
            f"Xamarin blob ({x_meta['magic']}) at {rel_path} inspected under bounded cap ({f_size} bytes)",
            location=rel_path,
            extra={"bytes": f_size, "blob": {**x_meta, "local_entries": local_count, "global_entries": global_count}},
        )
        return [info_finding] + findings, scanned, max(0, f_size - scanned)

    manifest_map = parse_assemblies_manifest(path.parent / "assemblies.manifest")
    table_bytes_len = local_count * 24
    try:
        with open(path, "rb") as fh:
            fh.seek(20)
            table_raw = fh.read(table_bytes_len)
    except OSError:
        return [], 0, f_size

    if len(table_raw) < table_bytes_len:
        return [], 0, f_size

    entries: list[tuple[int, int]] = []
    for idx in range(local_count):
        data_off, data_sz, _dbg_off, _dbg_sz, _cfg_off, _cfg_sz = struct.unpack_from("<6I", table_raw, idx * 24)
        entries.append((data_off, data_sz))

    budget = remaining_budget
    raw_scanned = min(budget, 20 + table_bytes_len)
    budget = max(0, budget - raw_scanned)
    skipped_cap = 0

    bcl_skipped = 0
    user_scanned = 0
    xalz_decompressed = 0
    xalz_errors = 0
    xalz_truncated = 0
    xalz_decompressed_bytes = 0
    user_names: list[str] = []
    entry_findings: list[RM.Finding] = []
    extracted_bytes = 0

    try:
        with open(path, "rb") as fh:
            for idx, (data_off, data_sz) in enumerate(entries):
                if data_off < 20 or data_sz == 0 or data_off + data_sz > f_size:
                    continue
                entry_name = manifest_map.get((store_id, idx)) or manifest_map.get((-1, idx)) or f"entry_{idx:04d}.dll"
                if (store_id, idx) in manifest_map or (-1, idx) in manifest_map:
                    if _is_xamarin_bcl_name(entry_name):
                        bcl_skipped += 1
                        continue
                if budget <= 0:
                    skipped_cap += data_sz
                    continue
                read_cap = min(data_sz, max_file_bytes, budget)
                fh.seek(data_off)
                entry_raw = fh.read(read_cap)
                budget -= len(entry_raw)
                raw_scanned += len(entry_raw)
                if data_sz > len(entry_raw):
                    skipped_cap += data_sz - len(entry_raw)
                if not entry_raw:
                    continue

                pe_blob = entry_raw
                if entry_raw.startswith(b"XALZ") and len(entry_raw) >= 12:
                    if len(entry_raw) < data_sz:
                        xalz_errors += 1
                        continue
                    declared_len = struct.unpack_from("<I", entry_raw, 8)[0]
                    if decomp_budget is not None and declared_len > decomp_budget["remaining"]:
                        # Aggregate expanded-output budget spent: skip rather
                        # than decompress past the intended resource profile.
                        decomp_budget["truncated"] += 1
                        xalz_truncated += 1
                        skipped_cap += data_sz
                        continue
                    try:
                        pe_blob = decompress_xalz(entry_raw, max_out=max_decomp)
                        xalz_decompressed += 1
                        xalz_decompressed_bytes += len(pe_blob)
                        if decomp_budget is not None:
                            decomp_budget["total"] += len(pe_blob)
                            decomp_budget["remaining"] = max(0, decomp_budget["remaining"] - len(pe_blob))
                    except ValueError as exc:
                        C.warn(f"xamarin XALZ decompression skipped for {rel_path}:{entry_name}: {exc}")
                        xalz_errors += 1
                        continue

                if entry_name.startswith("entry_"):
                    mod_name = _extract_dotnet_module_name(pe_blob)
                    if mod_name:
                        entry_name = _safe_assembly_label(mod_name)
                        if _is_xamarin_bcl_name(entry_name):
                            bcl_skipped += 1
                            continue

                user_scanned += 1
                user_names.append(entry_name)
                strs = _extract_pe_dotnet_strings(pe_blob)
                entry_ext = sum(len(s.encode("utf-8", errors="replace")) for s in strs)
                extracted_bytes += min(len(entry_raw), entry_ext)
                entry_findings += _scan_binary_strings(
                    strs,
                    rel_path=f"{rel_path}:{entry_name}",
                    cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                    secret_rule="XPLAT-XAMARIN-SECRET",
                    url_conf="potential",
                    min_ent=min_ent,
                    min_len=min_len,
                    cap_locs=cap_locs,
                )
                if semantic_runner is not None:
                    entry_findings += semantic_runner(
                        pe_blob, f"{rel_path}:{entry_name}", deadline
                    )
    except OSError:
        return [], raw_scanned, max(0, f_size - raw_scanned)

    info_finding = _mk_xplat(
        "XPLAT-XAMARIN-ASSEMBLIES",
        "confirmed",
        (
            f"Xamarin/.NET XABA store at {rel_path} unpacked: {local_count} entries "
            f"({user_scanned} user scanned, {xalz_decompressed} XALZ decompressed, "
            f"{bcl_skipped} BCL skipped, {f_size} bytes)"
            + (
                f"; {xalz_truncated} XALZ entr(y/ies) skipped at the aggregate "
                f"decompressed-output cap"
                if xalz_truncated
                else ""
            )
        ),
        location=rel_path,
        extra={
            "bytes": f_size,
            "blob": {
                "magic": "XABA",
                "version": version,
                "local_entries": local_count,
                "global_entries": global_count,
                "store_id": store_id,
                "user_scanned": user_scanned,
                "xalz_decompressed": xalz_decompressed,
                "xalz_errors": xalz_errors,
                "xalz_truncated": xalz_truncated,
                "xalz_decompressed_bytes": xalz_decompressed_bytes,
                "bcl_skipped": bcl_skipped,
                "user_assemblies": user_names[:cap_locs],
            },
        },
    )
    if xalz_truncated:
        info_finding.extra["decompression_truncated"] = True
    if stats_out is not None:
        stats_out["extracted_bytes"] = min(min(f_size, raw_scanned), extracted_bytes)
        stats_out["decompressed_bytes"] = xalz_decompressed_bytes
    return [info_finding] + entry_findings, min(f_size, raw_scanned), skipped_cap


def _dotnet_semantic_findings(
    result: Any,
    *,
    rel_path: str,
    cap_locs: int,
) -> list[RM.Finding]:
    """Convert evidence-backed IL signals into ``potential`` XPLAT findings.

    Every finding carries an ``il_provenance`` block (extractor, assembly,
    declaring type, method, IL offset, metadata token) so the claim is tied to
    recovered instructions, and stays at ``potential`` confidence: managed IL
    recovery is a static heuristic, never a confirmed exploit proof.
    """
    out: list[RM.Finding] = []
    for sig in result.signals or []:
        kind = str(sig.get("kind") or "")
        type_name = str(sig.get("type") or "")
        method_name = str(sig.get("method") or "")
        member = str(sig.get("member") or "")
        il_off = int(sig.get("il_offset") or 0)
        provenance: dict[str, Any] = {
            "extractor": "dotnet-il",
            "assembly": rel_path,
            "module": result.module_name,
            "metadata_version": result.metadata_version,
            "type": type_name,
            "method": method_name,
            "il_offset": il_off,
            "method_rva": int(sig.get("method_rva") or 0),
            "member": member,
            "token": f"0x{int(sig.get('token') or 0):08x}",
        }
        if kind == "tls_validation_bypass":
            cb_name = str(sig.get("callback_method_name") or "")
            cb_type = str(sig.get("callback_type") or "")
            provenance.update({
                "always_accepts": True,
                "callback_method": f"{cb_type}.{cb_name}" if cb_type else cb_name,
                "callback_method_rva": int(sig.get("callback_rva") or 0),
                "callback_il_offset": int(sig.get("callback_il_offset") or 0),
            })
            out.append(_mk_xplat(
                "XPLAT-XAMARIN-TLS-BYPASS",
                "potential",
                (
                    f"trust-all certificate validation callback in {type_name}::{method_name} "
                    f"at IL_0x{il_off:04x}: installs {member}; delegate body "
                    f"{cb_type}::{cb_name} is constant-true (ldc.i4.1; ret)"
                ),
                location=rel_path,
                extra={"il_provenance": provenance, "occurrences": 1},
            ))
        elif kind == "cleartext_network_call":
            url = str(sig.get("url") or "")
            url_off = int(sig.get("url_il_offset") or 0)
            provenance.update({
                "url": url,
                "url_il_offset": url_off,
                "is_constructor": bool(sig.get("is_constructor")),
            })
            out.append(_mk_xplat(
                "XPLAT-XAMARIN-CLEARTEXT-CALL",
                "potential",
                (
                    f"cleartext endpoint {url} loaded at IL_0x{url_off:04x} and used by "
                    f"{member} in {type_name}::{method_name} at IL_0x{il_off:04x}"
                ),
                location=rel_path,
                extra={
                    "il_provenance": provenance,
                    "occurrences": 1,
                    "urls": [url][:cap_locs],
                },
            ))
    return out



def collect_artifacts(
    root: Path,
    fw_name: str,
    add: Callable[[str, Path], None],
    *,
    count_fn: Callable[[], int],
) -> None:
    """Queue Xamarin/.NET MAUI assembly stores and DLLs (user assemblies before BCL)."""
    for blob_dir in (root, root / "assemblies", root / "Assemblies", root / "assets", root / "assets" / "assemblies"):
        if blob_dir.is_dir() and not blob_dir.is_symlink():
            for blob_cand in sorted(blob_dir.glob("assemblies*.blob")):
                head, _, _ = _read_bounded(blob_cand, 512)
                if (
                    fw_name == "xamarin"
                    or inspect_xamarin_blob(head) is not None
                    or (blob_dir / "assemblies.manifest").is_file()
                ):
                    add("xamarin_blob", blob_cand)

    dlls: list[Path] = []
    for dll_base in (root / "assemblies", root / "Assemblies", root / "assets" / "assemblies"):
        if dll_base.is_dir() and not dll_base.is_symlink():
            dlls.extend(_iter_bounded_files(dll_base, exts=(".dll",), max_depth=3, max_entries=2000))
    for root_dll in sorted(root.glob("*.dll"))[:512]:
        if not _is_safe_regular_file(root_dll, root):
            continue
        head, _, _ = _read_bounded(root_dll, 512)
        # A loose root-level DLL is only attributed to Xamarin when it carries
        # CLI metadata (PE header plus BSJB) or XALZ compression, or when the
        # manifest fingerprint already identified the runtime.
        if fw_name == "xamarin" or (
            (head[:2] == b"MZ" and b"BSJB" in head) or head.startswith(b"XALZ")
        ):
            dlls.append(root_dll)
    dlls = sorted(set(dlls))
    user_dlls = [d for d in dlls if not _is_xamarin_bcl(d)]
    bcl_dlls = [d for d in dlls if _is_xamarin_bcl(d)]
    for dll in user_dlls + bcl_dlls:
        add("xamarin_dll", dll)
        if count_fn() > 256:
            break


def scan_blob_artifact(
    path: Path,
    *,
    rel_path: str,
    head: bytes,
    f_size: int,
    max_file_bytes: int,
    avail_budget: int,
    cap_for_file: int,
    max_decomp: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    decomp_budget: dict[str, int],
    dotnet_semantic_enabled: bool,
    run_semantic: Callable[..., list[RM.Finding]],
    deadline: C.StageDeadline | None,
    xamarin_reported: bool,
) -> tuple[list[RM.Finding], int, int, int | None, bool]:
    """Scan a Xamarin ``assemblies*.blob`` artifact.

    Returns ``(findings, scanned_bytes, extracted_bytes, skip_override, xamarin_reported)``.
    """
    x_meta = inspect_xamarin_blob(head)
    bstats: dict[str, int] = {}
    if x_meta and x_meta["magic"] == "XABA":
        blob_findings, scanned, blob_skipped = _scan_xaba_blob(
            path,
            rel_path=rel_path,
            f_size=f_size,
            max_file_bytes=max_file_bytes,
            remaining_budget=avail_budget,
            max_decomp=max_decomp,
            chunk_bytes=chunk_bytes,
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            stats_out=bstats,
            decomp_budget=decomp_budget,
            semantic_runner=(
                (lambda blob, r, dl: run_semantic(blob, r, dl, kind="xamarin_blob"))
                if dotnet_semantic_enabled else None
            ),
            deadline=deadline,
        )
        if any(f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" for f in blob_findings):
            xamarin_reported = True
        return blob_findings, scanned, bstats.get("extracted_bytes", 0), blob_skipped, xamarin_reported

    bin_findings, scanned, _ = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
        secret_rule="XPLAT-XAMARIN-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        extract_utf16=True,
        parse_dotnet_us=True,
        max_decompressed_bytes=max_decomp,
        stats_out=bstats,
        bsjb_us_extractor=_extract_us_from_file_at_bsjb,
    )
    out: list[RM.Finding] = []
    if not xamarin_reported:
        xamarin_reported = True
        desc = f"Xamarin blob ({x_meta['magic']}) at {rel_path}" if x_meta else f"Xamarin blob at {rel_path}"
        out.append(
            _mk_xplat(
                "XPLAT-XAMARIN-ASSEMBLIES",
                "confirmed",
                f"{desc} inspected under bounded cap ({f_size} bytes)",
                location=rel_path,
                extra={"bytes": f_size, **({"blob": x_meta} if x_meta else {})},
            )
        )
    out += bin_findings
    return out, scanned, bstats.get("extracted_bytes", 0), None, xamarin_reported


def scan_dll_artifact(
    path: Path,
    *,
    kind: str,
    rel_path: str,
    head: bytes,
    f_size: int,
    cap_for_file: int,
    max_decomp: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    decomp_budget: dict[str, int],
    dotnet_semantic_enabled: bool,
    run_semantic: Callable[..., list[RM.Finding]],
    record_semantic: Callable[..., None],
    deadline: C.StageDeadline | None,
    xamarin_reported: bool,
    read_bounded_fn: Callable[[Path, int], tuple[bytes, int, bool]] = _read_bounded,
) -> tuple[list[RM.Finding], int, int, bool]:
    """Scan a standalone Xamarin/.NET DLL (XALZ-compressed or raw PE).

    Returns ``(findings, scanned_bytes, extracted_bytes, xamarin_reported)``.
    """
    out: list[RM.Finding] = []
    if head.startswith(b"XALZ") and len(head) >= 12:
        raw_dll, _, truncated = read_bounded_fn(path, cap_for_file)
        scanned = len(raw_dll)
        xalz_err = False
        pe_blob = b""
        extracted_xalz = 0
        declared_len = struct.unpack_from("<II", head, 4)[1]
        if decomp_budget is not None and declared_len > decomp_budget["remaining"]:
            # Aggregate expanded-output budget spent: record truncation
            # instead of decompressing past the resource profile.
            decomp_budget["truncated"] += 1
            xamarin_reported = True
            out.append(
                _mk_xplat(
                    "XPLAT-XAMARIN-ASSEMBLIES",
                    "confirmed",
                    f"Xamarin/.NET XALZ assembly {rel_path} detected but not decompressed: "
                    f"aggregate decompressed-output budget spent",
                    location=rel_path,
                    extra={"bytes": f_size, "xalz": True, "xalz_truncated_by_budget": True},
                )
            )
        else:
            if not xamarin_reported:
                xamarin_reported = True
                out.append(
                    _mk_xplat(
                        "XPLAT-XAMARIN-ASSEMBLIES",
                        "confirmed",
                        f"Xamarin/.NET XALZ assembly {rel_path} inspected under bounded cap ({f_size} bytes)",
                        location=rel_path,
                        extra={"bytes": f_size, "xalz": True},
                    )
                )
            if not truncated:
                try:
                    pe_blob = decompress_xalz(raw_dll, max_out=max_decomp)
                    if decomp_budget is not None:
                        decomp_budget["total"] += len(pe_blob)
                        decomp_budget["remaining"] = max(0, decomp_budget["remaining"] - len(pe_blob))
                except ValueError as exc:
                    C.warn(f"xamarin XALZ decompression skipped for {rel_path}: {exc}")
                    xalz_err = True
            else:
                xalz_err = True
        if pe_blob:
            strs = _extract_pe_dotnet_strings(pe_blob)
            extracted_xalz = sum(len(s.encode("utf-8", errors="replace")) for s in strs)
            out += _scan_binary_strings(
                strs,
                rel_path=rel_path,
                cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
                secret_rule="XPLAT-XAMARIN-SECRET",
                url_conf="potential",
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            out += run_semantic(pe_blob, rel_path, deadline, kind=kind)
        if xalz_err:
            for f in out:
                if f.rule_id == "XPLAT-XAMARIN-ASSEMBLIES" and f.location == rel_path:
                    f.extra["xalz_decompression_error"] = True
        return out, scanned, extracted_xalz, xamarin_reported

    bstats: dict[str, int] = {}
    bin_findings, scanned, _ = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule="XPLAT-XAMARIN-CLEARTEXT",
        secret_rule="XPLAT-XAMARIN-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        extract_utf16=True,
        parse_dotnet_us=True,
        max_decompressed_bytes=max_decomp,
        stats_out=bstats,
        bsjb_us_extractor=_extract_us_from_file_at_bsjb,
    )
    if dotnet_semantic_enabled:
        asm_blob, _, asm_truncated = read_bounded_fn(path, cap_for_file)
        if asm_truncated:
            C.warn(
                f"managed IL recovery skipped for {rel_path}: assembly "
                f"exceeded the {cap_for_file}-byte cap"
            )
            record_semantic(
                rel_path,
                {
                    "state": "truncated",
                    "reason": (
                        f"assembly exceeded the {cap_for_file}-byte scan cap; "
                        "managed IL recovery skipped"
                    ),
                    "truncated": True,
                },
                kind=kind,
            )
        elif asm_blob:
            bin_findings += run_semantic(asm_blob, rel_path, deadline, kind=kind)
    if not xamarin_reported:
        xamarin_reported = True
        out.append(
            _mk_xplat(
                "XPLAT-XAMARIN-ASSEMBLIES",
                "confirmed",
                f"Xamarin/.NET assembly {rel_path} inspected under bounded cap ({f_size} bytes)",
                location=rel_path,
                extra={"bytes": f_size},
            )
        )
    out += bin_findings
    return out, scanned, bstats.get("extracted_bytes", 0), xamarin_reported
