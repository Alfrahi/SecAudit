"""Unity IL2CPP metadata and native library string extractor."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Callable

from .. import common as C
from .. import rules_manifest as RM
from .common import (
    _PRINTABLE_ASCII_RE,
    _mk_xplat,
    _scan_binary_strings,
    _stream_binary_scan,
)

_IL2CPP_METADATA_MAGIC = b"\xaf\x1b\xb1\xfa"


def inspect_il2cpp_metadata(blob: bytes) -> dict[str, Any] | None:
    """Return Unity IL2CPP ``global-metadata.dat`` header metadata or ``None``."""
    if not blob or not blob.startswith(_IL2CPP_METADATA_MAGIC) or len(blob) < 8:
        return None
    version = struct.unpack_from("<i", blob, 4)[0]
    out: dict[str, Any] = {
        "magic": _IL2CPP_METADATA_MAGIC.hex(),
        "version": version,
    }
    if len(blob) >= 32:
        _lit_off, _lit_sz, lit_data_off, lit_data_sz, str_off, str_sz = struct.unpack_from("<6I", blob, 8)
        out["string_literal_data_offset"] = lit_data_off
        out["string_literal_data_size"] = lit_data_sz
        out["string_table_offset"] = str_off
        out["string_table_size"] = str_sz
    return out


def _scan_il2cpp_string_tables(
    path: Path,
    *,
    rel_path: str,
    il_meta: dict[str, Any],
    file_size: int,
    max_bytes: int,
    already_scanned_end: int = 0,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int, int]:
    """Scan bounded Unity IL2CPP ``stringLiteralData`` / ``stringOffset`` slices past ``already_scanned_end``."""
    if max_bytes <= 0:
        return [], 0, 0
    ranges: list[tuple[int, int]] = []
    remaining_tbl_cap = max_bytes
    for off_key, sz_key in (
        ("string_literal_data_offset", "string_literal_data_size"),
        ("string_table_offset", "string_table_size"),
    ):
        if remaining_tbl_cap <= 0:
            break
        off = int(il_meta.get(off_key) or 0)
        sz = int(il_meta.get(sz_key) or 0)
        if off >= 32 and sz > 0 and off < file_size:
            eff_off = max(off, already_scanned_end)
            end = min(off + sz, file_size)
            if eff_off < end:
                bounded_sz = min(end - eff_off, remaining_tbl_cap)
                if bounded_sz > 0:
                    ranges.append((eff_off, bounded_sz))
                    remaining_tbl_cap -= bounded_sz
    if not ranges:
        return [], 0, 0
    strings: list[str] = []
    bytes_read = 0
    extracted_bytes = 0
    try:
        with open(path, "rb") as fh:
            for off, sz in ranges:
                fh.seek(off)
                blob = fh.read(sz)
                bytes_read += len(blob)
                for m in _PRINTABLE_ASCII_RE.finditer(blob):
                    extracted_bytes += len(m.group())
                    strings.append(m.group().decode("utf-8", "replace"))
    except OSError:
        return [], 0, 0
    if not strings:
        return [], bytes_read, 0
    tbl_findings = _scan_binary_strings(
        strings,
        rel_path=rel_path,
        cleartext_rule="XPLAT-UNITY-CLEARTEXT",
        secret_rule="XPLAT-UNITY-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
    )
    return tbl_findings, bytes_read, extracted_bytes


def _merge_unity_table_findings(
    bin_findings: list[RM.Finding],
    tbl_findings: list[RM.Finding],
    *,
    rel_path: str,
    cap_locs: int,
) -> None:
    """Merge Unity IL2CPP table findings into ``bin_findings`` without dropping URLs/secrets."""
    existing_cleartext = next((bf for bf in bin_findings if bf.rule_id == "XPLAT-UNITY-CLEARTEXT"), None)
    seen_secrets = {(bf.rule_id, str(bf.snippet or "")) for bf in bin_findings if bf.rule_id != "XPLAT-UNITY-CLEARTEXT"}
    for tf in tbl_findings:
        if tf.rule_id == "XPLAT-UNITY-CLEARTEXT":
            if existing_cleartext is None:
                bin_findings.append(tf)
                existing_cleartext = tf
            else:
                old_urls = list(existing_cleartext.extra.get("urls") or [])
                new_urls = [u for u in (tf.extra.get("urls") or []) if u not in old_urls]
                if new_urls:
                    merged_urls = old_urls + new_urls
                    existing_cleartext.extra["urls"] = merged_urls[:cap_locs]
                    existing_cleartext.extra["locations"] = [f"{rel_path} ({u})" for u in merged_urls[:cap_locs]]
                    existing_cleartext.extra["occurrences"] = (
                        int(existing_cleartext.extra.get("occurrences") or len(old_urls))
                        + int(tf.extra.get("occurrences") or len(new_urls))
                    )
                    existing_cleartext.extra["locations_truncated"] = (
                        bool(existing_cleartext.extra.get("locations_truncated"))
                        or bool(tf.extra.get("locations_truncated"))
                        or len(merged_urls) > cap_locs
                    )
                    existing_cleartext.locations_truncated = existing_cleartext.extra["locations_truncated"]
                    existing_cleartext.evidence = C.redact(
                        f"{existing_cleartext.extra['occurrences']} cleartext HTTP URL(s) in binary strings: "
                        f"{', '.join(merged_urls[:4])}"
                    )
        else:
            key = (tf.rule_id, str(tf.snippet or ""))
            if key not in seen_secrets:
                seen_secrets.add(key)
                bin_findings.append(tf)



def collect_artifacts(root: Path, add: Callable[[str, Path], None]) -> None:
    """Queue Unity IL2CPP metadata files and native libraries."""
    lib_dir = root / "lib"
    for um in (
        root / "assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
        root / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
        root / "Assets" / "bin" / "Data" / "Managed" / "Metadata" / "global-metadata.dat",
    ):
        add("unity_meta", um)
    for so in sorted(lib_dir.glob("*/libil2cpp.so")) if lib_dir.is_dir() and not lib_dir.is_symlink() else []:
        add("unity_so", so)
    add("unity_so", root / "Frameworks" / "UnityFramework.framework" / "UnityFramework")


def scan_artifact(
    path: Path,
    *,
    kind: str,
    rel_path: str,
    head: bytes,
    f_size: int,
    cap_for_file: int,
    max_file_bytes: int,
    avail_budget: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    unity_meta_reported: bool,
) -> tuple[list[RM.Finding], int, int, bool]:
    """Scan one Unity IL2CPP metadata or native library artifact.

    Returns ``(findings, scanned_bytes, extracted_bytes, unity_meta_reported)``.
    """
    il_meta = inspect_il2cpp_metadata(head) if kind == "unity_meta" else None
    bstats: dict[str, int] = {}
    bin_findings, scanned, _ = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule="XPLAT-UNITY-CLEARTEXT",
        secret_rule="XPLAT-UNITY-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        stats_out=bstats,
    )
    tbl_bytes_read = 0
    tbl_ext_bytes = 0
    if il_meta is not None:
        tbl_budget = max(0, min(max_file_bytes, avail_budget - scanned))
        tbl_findings, tbl_bytes_read, tbl_ext_bytes = _scan_il2cpp_string_tables(
            path,
            rel_path=rel_path,
            il_meta=il_meta,
            file_size=f_size,
            max_bytes=tbl_budget,
            already_scanned_end=scanned,
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
        )
        _merge_unity_table_findings(
            bin_findings,
            tbl_findings,
            rel_path=rel_path,
            cap_locs=cap_locs,
        )
    out: list[RM.Finding] = []
    if il_meta is not None and not unity_meta_reported:
        unity_meta_reported = True
        extra_unity = {"metadata_version": il_meta["version"], "bytes": f_size}
        if il_meta.get("string_table_size"):
            extra_unity["string_table_size"] = il_meta["string_table_size"]
        out.append(
            _mk_xplat(
                "XPLAT-UNITY-IL2CPP",
                "confirmed",
                (
                    f"Unity IL2CPP global-metadata.dat v{il_meta['version']} parsed at {rel_path} "
                    f"({f_size} bytes; IL2CPP native code remains opaque)"
                ),
                location=rel_path,
                extra=extra_unity,
            )
        )
    elif kind == "unity_so" and not unity_meta_reported:
        unity_meta_reported = True
        out.append(
            _mk_xplat(
                "XPLAT-UNITY-IL2CPP",
                "confirmed",
                f"Unity IL2CPP native binary {rel_path} string-scanned ({f_size} bytes; binary logic opaque)",
                location=rel_path,
                extra={"bytes": f_size},
            )
        )
    out += bin_findings
    return (
        out,
        min(f_size, scanned + tbl_bytes_read),
        bstats.get("extracted_bytes", 0) + tbl_ext_bytes,
        unity_meta_reported,
    )
