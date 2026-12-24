"""React Native JS and Hermes bytecode bundle extractor."""
from __future__ import annotations

import struct
from pathlib import Path
from typing import Any, Callable

from .. import rules_manifest as RM
from .common import (
    _iter_bounded_files,
    _mk_xplat,
    _read_bounded,
    _stream_binary_scan,
    _stream_text_scan,
)

_HERMES_MAGIC = b"\xc6\x1f\xbc\x03\xc1\x03\x19\x1f"


def inspect_hermes_header(blob: bytes) -> dict[str, Any] | None:
    """Return parsed Hermes bytecode header metadata or ``None`` if absent."""
    if not blob or not blob.startswith(_HERMES_MAGIC) or len(blob) < 12:
        return None
    version = struct.unpack_from("<I", blob, 8)[0]
    file_length = struct.unpack_from("<I", blob, 32)[0] if len(blob) >= 36 else None
    out: dict[str, Any] = {
        "magic": _HERMES_MAGIC.hex(),
        "version": version,
    }
    if file_length:
        out["declared_file_length"] = file_length
    if len(blob) >= 64:
        fn_cnt, _sk_cnt, _id_cnt, str_cnt, _ov_cnt, str_storage_sz = struct.unpack_from("<6I", blob, 40)
        if fn_cnt <= 2_000_000 and str_cnt <= 2_000_000 and str_storage_sz <= 256 * 1024 * 1024:
            out["function_count"] = fn_cnt
            out["string_count"] = str_cnt
            out["string_storage_size"] = str_storage_sz
    return out


def collect_artifacts(
    root: Path,
    fw_name: str,
    add: Callable[[str, Path], None],
) -> None:
    """Queue React Native JS and Hermes bytecode bundles for scanning."""
    for rel in ("assets/index.android.bundle", "assets/main.jsbundle", "main.jsbundle"):
        add("rn_bundle", root / rel)
    assets_dir = root / "assets"
    if assets_dir.is_dir() and not assets_dir.is_symlink():
        for p in _iter_bounded_files(assets_dir, exts=(".bundle", ".jsbundle", ".hbc")):
            head, _, _ = _read_bounded(p, 512)
            # Generic bundle-named files need format or fingerprint corroboration;
            # the well-known names above are themselves the RN marker.
            if fw_name == "react-native" or inspect_hermes_header(head) is not None:
                add("rn_bundle", p)
    for p in _iter_bounded_files(root, exts=(".jsbundle",), max_depth=3, max_entries=500):
        head, _, _ = _read_bounded(p, 512)
        if fw_name == "react-native" or inspect_hermes_header(head) is not None:
            add("rn_bundle", p)


def scan_artifact(
    path: Path,
    *,
    rel_path: str,
    head: bytes,
    f_size: int,
    cap_for_file: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int, int, bool]:
    """Scan one React Native bundle artifact.

    Returns ``(findings, scanned_bytes, extracted_bytes, is_text)``.
    """
    hermes = inspect_hermes_header(head)
    if hermes is not None:
        bstats: dict[str, int] = {}
        bin_findings, scanned, _ = _stream_binary_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-RN-CLEARTEXT",
            secret_rule="XPLAT-RN-SECRET",
            url_conf="potential",
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
            collect_asyncstorage=True,
            stats_out=bstats,
        )
        extra_hermes = {"hermes_version": hermes["version"], "bytes": f_size}
        if "string_count" in hermes:
            extra_hermes["string_count"] = hermes["string_count"]
        if "string_storage_size" in hermes:
            extra_hermes["string_storage_size"] = hermes["string_storage_size"]
        header_finding = _mk_xplat(
            "XPLAT-RN-HERMES",
            "confirmed",
            (
                f"Hermes bytecode v{hermes['version']} detected in {rel_path} "
                f"({f_size} bytes; {scanned} bytes string-scanned)"
            ),
            location=rel_path,
            extra=extra_hermes,
        )
        return [header_finding] + bin_findings, scanned, bstats.get("extracted_bytes", 0), False
    if b"\x00" not in head:
        txt_findings, scanned = _stream_text_scan(
            path,
            rel_path=rel_path,
            max_bytes=cap_for_file,
            chunk_bytes=chunk_bytes,
            cleartext_rule="XPLAT-RN-CLEARTEXT",
            secret_rule="XPLAT-RN-SECRET",
            storage_rule=None,
            rn_asyncstorage=True,
            min_ent=min_ent,
            min_len=min_len,
            cap_locs=cap_locs,
        )
        return txt_findings, scanned, scanned, True
    bstats = {}
    bin_findings, scanned, _ = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule="XPLAT-RN-CLEARTEXT",
        secret_rule="XPLAT-RN-SECRET",
        url_conf="potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        stats_out=bstats,
    )
    return bin_findings, scanned, bstats.get("extracted_bytes", 0), False
