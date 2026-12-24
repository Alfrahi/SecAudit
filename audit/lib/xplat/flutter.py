"""Flutter Dart snapshot and BoringSSL engine metadata extractor."""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from .. import rules_manifest as RM
from .common import _mk_xplat, _stream_binary_scan

_BORINGSSL_MARKERS = (b"BoringSSL", b"boringssl", b"dart:io", b"Dart VM", b"flutter/")



def collect_artifacts(root: Path, add: Callable[[str, Path], None]) -> None:
    """Queue Flutter snapshots and kernel blobs before engine libraries."""
    lib_dir = root / "lib"
    if lib_dir.is_dir() and not lib_dir.is_symlink():
        for so in sorted(lib_dir.glob("*/libapp.so")):
            add("flutter_so", so)
    add("flutter_so", root / "Frameworks" / "App.framework" / "App")
    for kblob in (
        root / "assets" / "flutter_assets" / "kernel_blob.bin",
        root / "Frameworks" / "App.framework" / "flutter_assets" / "kernel_blob.bin",
        root / "flutter_assets" / "kernel_blob.bin",
    ):
        add("flutter_blob", kblob)
    if lib_dir.is_dir() and not lib_dir.is_symlink():
        for so in sorted(lib_dir.glob("*/libflutter.so")):
            add("flutter_so", so)
    add("flutter_so", root / "Frameworks" / "Flutter.framework" / "Flutter")


def scan_artifact(
    path: Path,
    *,
    kind: str,
    rel_path: str,
    cap_for_file: int,
    chunk_bytes: int,
    min_ent: float,
    min_len: int,
    cap_locs: int,
) -> tuple[list[RM.Finding], int, int, list[str]]:
    """Scan one Flutter binary/blob artifact and collect BoringSSL markers."""
    bstats: dict[str, int] = {}
    bin_findings, scanned, boring_markers = _stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=cap_for_file,
        chunk_bytes=chunk_bytes,
        cleartext_rule="XPLAT-FLUTTER-CLEARTEXT",
        secret_rule="XPLAT-FLUTTER-SECRET",
        url_conf="likely" if kind == "flutter_blob" else "potential",
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        collect_markers=_BORINGSSL_MARKERS,
        stats_out=bstats,
    )
    return bin_findings, scanned, bstats.get("extracted_bytes", 0), boring_markers


def build_metadata_finding(
    *,
    location: str,
    flutter_files: list[str],
    flutter_markers: list[str],
    flutter_total_bytes: int,
) -> RM.Finding:
    """Construct the summary ``XPLAT-FLUTTER-METADATA`` informational finding."""
    note_markers = ", ".join(flutter_markers) if flutter_markers else "Dart/Flutter binary"
    art_word = "artifact" if len(flutter_files) == 1 else "artifacts"
    return _mk_xplat(
        "XPLAT-FLUTTER-METADATA",
        "confirmed",
        (
            f"Flutter {art_word} {', '.join(flutter_files)} inspected ({flutter_total_bytes} bytes; "
            f"markers: {note_markers}; Dart snapshot logic remains opaque to Java AST rules)"
        ),
        location=location,
        extra={
            "markers": list(flutter_markers),
            "artifacts": list(flutter_files),
            "bytes": flutter_total_bytes,
        },
    )
