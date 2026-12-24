"""Bounded offline cross-platform asset & binary visibility extractors.

Compatibility facade and orchestration layer over the per-framework modules in
:mod:`lib.xplat`:

- :mod:`lib.xplat.common` — bounded readers, byte-budget caps, redaction, and
  streaming text/binary scanners
- :mod:`lib.xplat.rule_meta` — ``CROSSPLATFORM_RULE_META`` catalog
- :mod:`lib.xplat.react_native` — React Native JS and Hermes bytecode bundles
- :mod:`lib.xplat.flutter` — Flutter Dart snapshots and BoringSSL metadata
- :mod:`lib.xplat.unity_il2cpp` — Unity IL2CPP metadata and native libraries
- :mod:`lib.xplat.xamarin_maui` — Xamarin/.NET MAUI ``XABA``/``XALZ``/``#US``
- :mod:`lib.xplat.cordova_capacitor` — Cordova/Capacitor configs & web assets
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from . import common as C
from . import rules_manifest as RM
from . import xplat_dotnet_il as XDI
from .static_common import _cov_sink, _effective_cfg, _evidence_locations_cap, _get_secrets_config
from .xplat import cordova_capacitor as _cc_mod
from .xplat import flutter as _flutter_mod
from .xplat import react_native as _rn_mod
from .xplat import unity_il2cpp as _unity_mod
from .xplat import xamarin_maui as _xam_mod
from .xplat.common import (
    XPLAT_CHUNK_BYTES,
    XPLAT_CONFIG_MAX_BYTES,
    XPLAT_MAX_DECOMPRESSED_BYTES,
    XPLAT_MAX_FILE_BYTES,
    XPLAT_MAX_TOTAL_BYTES,
    XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES,
    XPLAT_MAX_WEB_FILES,
    XPLAT_MAX_XABA_ENTRIES,
    _BENIGN_HTTP_HOSTS,
    _BINARY_KV_SECRET_RE,
    _CRED_KEY_SUFFIX,
    _HTTP_URL_RE,
    _JS_ASYNC_STORAGE_READ_RE,
    _JS_ASYNC_STORAGE_WRITE_RE,
    _JS_KV_SECRET_RE,
    _KNOWN_TOKEN_RES,
    _LOOPBACK_HOSTS,
    _PLACEHOLDER_HOSTS,
    _PRINTABLE_ASCII_RE,
    _PRINTABLE_UTF16LE_RE,
    _SENSITIVE_STORAGE_KEY_RE,
    _SKIP_WEB_DIRS,
    _VENDOR_MINIFIED_NAME_RE,
    _WEB_ASSET_EXTS,
    _WEB_STORAGE_READ_PATTERNS,
    _WEB_STORAGE_WRITE_PATTERNS,
    _WS_URL_RE,
    _XPLAT_DEPTH_BY_KIND,
    _XPLAT_DEPTH_ORDER,
    _XPLAT_SEMANTIC_DEPTH_KINDS,
    _BsjbUsExtractor,
    _JsCommentStripper,
    _asyncstorage_findings,
    _collect_asyncstorage_keys,
    _collect_cleartext_urls,
    _collect_web_storage_keys,
    _extract_ascii_strings,
    _extract_utf16le_strings,
    _finalize_asyncstorage_findings,
    _finalize_cleartext_finding,
    _finalize_web_storage_findings,
    _is_loopback_origin,
    _is_safe_regular_file,
    _iter_binary_chunks,
    _iter_bounded_files,
    _mk_xplat,
    _read_bounded,
    _redact_secret_literal,
    _scan_binary_strings,
    _scan_binary_strings_into,
    _scan_text_line,
    _scan_text_secrets_and_urls,
    _snippet_around,
    _stream_binary_scan as _common_stream_binary_scan,
    _stream_text_scan,
    _valid_cleartext_url,
    _valid_single_label_host,
    _xplat_caps,
)
from .xplat.cordova_capacitor import (
    _analyze_capacitor_config,
    _analyze_cordova_config,
    _is_cordova_config_xml,
    _iter_bounded_web_assets,
    _parse_xml_safely,
)
from .xplat.flutter import _BORINGSSL_MARKERS
from .xplat.react_native import _HERMES_MAGIC, inspect_hermes_header
from .xplat.rule_meta import CROSSPLATFORM_RULE_META
from .xplat.unity_il2cpp import (
    _IL2CPP_METADATA_MAGIC,
    _merge_unity_table_findings,
    _scan_il2cpp_string_tables,
    inspect_il2cpp_metadata,
)
from .xplat.xamarin_maui import (
    _DOTNET_BSJB_MAGIC,
    _XAMARIN_BLOB_MAGICS,
    _dotnet_semantic_findings,
    _extract_dotnet_module_name,
    _extract_dotnet_user_strings,
    _extract_pe_dotnet_strings,
    _extract_us_from_file_at_bsjb,
    _is_xamarin_bcl,
    _is_xamarin_bcl_name,
    _parse_us_heap_bytes,
    _safe_assembly_label,
    _scan_xaba_blob,
    decompress_xalz,
    inspect_xamarin_blob,
    lz4_decompress_block,
    parse_assemblies_manifest,
)
from .xplat_dotnet_il import _parse_dotnet_bsjb_streams, _read_compressed_uint


def _stream_binary_scan(
    path: Path,
    *,
    rel_path: str,
    max_bytes: int,
    chunk_bytes: int,
    cleartext_rule: str,
    secret_rule: str,
    url_conf: str,
    min_ent: float,
    min_len: int,
    cap_locs: int,
    extract_utf16: bool = False,
    parse_dotnet_us: bool = False,
    max_decompressed_bytes: int = XPLAT_MAX_DECOMPRESSED_BYTES,
    collect_markers: tuple[bytes, ...] = (),
    collect_asyncstorage: bool = False,
    stats_out: dict[str, int] | None = None,
    bsjb_us_extractor: _BsjbUsExtractor | None = None,
) -> tuple[list[RM.Finding], int, list[str]]:
    """Stream binary/bytecode files in bounded chunks with optional .NET ``#US`` extraction."""
    extractor = bsjb_us_extractor
    if parse_dotnet_us and extractor is None:
        extractor = _extract_us_from_file_at_bsjb
    return _common_stream_binary_scan(
        path,
        rel_path=rel_path,
        max_bytes=max_bytes,
        chunk_bytes=chunk_bytes,
        cleartext_rule=cleartext_rule,
        secret_rule=secret_rule,
        url_conf=url_conf,
        min_ent=min_ent,
        min_len=min_len,
        cap_locs=cap_locs,
        extract_utf16=extract_utf16,
        parse_dotnet_us=parse_dotnet_us,
        max_decompressed_bytes=max_decompressed_bytes,
        collect_markers=collect_markers,
        collect_asyncstorage=collect_asyncstorage,
        stats_out=stats_out,
        bsjb_us_extractor=extractor,
    )


def _collect_xplat_artifacts(root: Path, framework: dict | None = None) -> list[tuple[str, str, Path]]:
    """Return deterministic ``(kind, rel_path, Path)`` entries for cross-platform assets.

    Collection is gated on per-framework corroboration so a generic artifact
    (a ``.bundle`` data file, an unrelated ``assets/www`` directory, a loose
    ``*.dll``) is never scanned under framework-specific rules: an artifact is
    collected when a framework-specific marker names it (well-known path or
    file name, format magic, sibling manifest/config) or when the manifest
    fingerprint already identified that runtime.
    """
    out: list[tuple[str, str, Path]] = []
    seen_paths: set[Path] = set()
    fw_name = str((framework or {}).get("name") or "")

    def _add(kind: str, p: Path) -> None:
        if p in seen_paths or not _is_safe_regular_file(p, root):
            return
        seen_paths.add(p)
        try:
            rel = str(p.relative_to(root))
        except ValueError:
            rel = p.name
        out.append((kind, rel, p))

    _rn_mod.collect_artifacts(root, fw_name, _add)
    _flutter_mod.collect_artifacts(root, _add)
    _unity_mod.collect_artifacts(root, _add)
    _xam_mod.collect_artifacts(root, fw_name, _add, count_fn=lambda: len(out))
    _cc_mod.collect_cordova_artifacts(root, fw_name, _add)
    _cc_mod.collect_capacitor_artifacts(root, fw_name, _add)
    return out


def scan_crossplatform(
    ap: Path | None,
    framework: dict | None = None,
    cfg: C.Config | dict | None = None,
    *,
    coverage: dict | None = None,
    deadline: C.StageDeadline | None = None,
) -> list[RM.Finding]:
    """Bounded offline extractor for React Native, Flutter, Unity, Xamarin/MAUI, Cordova, and Capacitor."""
    if not ap or not Path(ap).exists():
        return []
    root = Path(ap)
    artifacts = _collect_xplat_artifacts(root, framework)
    is_opaque_fw = bool(framework and framework.get("opaque"))
    if not artifacts and not is_opaque_fw:
        return []

    c = _effective_cfg(cfg)
    max_file_bytes, max_total_bytes, chunk_bytes, max_decomp, max_total_decomp = _xplat_caps(c)
    min_ent, min_len, _, _ = _get_secrets_config(c)
    cap_locs = _evidence_locations_cap(c)
    xplat_cfg = c.get("scan.crossplatform", {}) or {}
    dotnet_semantic_enabled = bool(xplat_cfg.get("dotnet_semantic", True)) if isinstance(xplat_cfg, dict) else True
    # Scan-wide aggregate budget for expanded XALZ output; shared by the XABA
    # store unpacker and every standalone XALZ assembly so thousands of
    # compressed entries cannot multiply the intended resource profile.
    decomp_budget = {"remaining": max_total_decomp, "total": 0, "truncated": 0}

    findings: list[RM.Finding] = []
    remaining_budget = max_total_bytes
    total_bytes = 0
    text_scanned_bytes = 0
    binary_strings_scanned_bytes = 0
    binary_string_bytes_extracted = 0
    opaque_bytes = 0
    skipped_cap_bytes = 0
    artifacts_scanned = 0
    flutter_meta_pos: int | None = None
    flutter_meta_location = ""
    flutter_total_bytes = 0
    flutter_markers: list[str] = []
    flutter_files: list[str] = []
    unity_meta_reported = False
    xamarin_reported = False
    xamarin_names: list[str] = []

    _web_cfg_kinds = frozenset({"cordova_config", "capacitor_config", "cordova_web", "capacitor_web"})
    sized_artifacts: list[tuple[str, str, Path, int]] = []
    web_cfg_total_bytes = 0
    for kind, rel, path in artifacts:
        try:
            f_size = path.stat().st_size
        except OSError:
            continue
        sized_artifacts.append((kind, rel, path, f_size))
        if kind in _web_cfg_kinds:
            web_cfg_total_bytes += f_size
    web_bytes_pending = web_cfg_total_bytes
    web_reserve_cap = max_total_bytes // 4 if web_cfg_total_bytes else 0
    reserved_web_budget = min(web_bytes_pending, web_reserve_cap) if web_bytes_pending else 0

    def _release_web_budget(k: str, f_sz: int, scanned_b: int) -> None:
        nonlocal web_bytes_pending, web_reserve_cap, reserved_web_budget
        if k not in _web_cfg_kinds:
            return
        web_bytes_pending = max(0, web_bytes_pending - f_sz)
        web_reserve_cap = max(0, web_reserve_cap - max(0, scanned_b))
        reserved_web_budget = min(web_bytes_pending, web_reserve_cap)

    # Obtained early so the artifact loop can record a deadline interruption
    # into the same coverage sink the summary block below finalizes.
    cov_sink = _cov_sink(coverage)

    by_kind: dict[str, dict[str, int]] = {}

    def _kind_bucket(k: str) -> dict[str, int]:
        return by_kind.setdefault(
            k,
            {
                "artifacts_found": 0,
                "artifacts_scanned": 0,
                "total_bytes": 0,
                "text_scanned_bytes": 0,
                "binary_strings_scanned_bytes": 0,
                "binary_string_bytes_extracted": 0,
                "opaque_bytes": 0,
                "skipped_cap_bytes": 0,
            },
        )

    def _record_text(k: str, f_sz: int, scanned_b: int) -> None:
        nonlocal remaining_budget, text_scanned_bytes, skipped_cap_bytes
        remaining_budget -= scanned_b
        text_scanned_bytes += scanned_b
        skip = max(0, f_sz - scanned_b)
        skipped_cap_bytes += skip
        kb = _kind_bucket(k)
        kb["text_scanned_bytes"] += scanned_b
        kb["skipped_cap_bytes"] += skip
        _release_web_budget(k, f_sz, scanned_b)

    def _record_binary(k: str, f_sz: int, scanned_b: int, extracted_b: int, skip_b: int | None = None) -> None:
        nonlocal remaining_budget, binary_strings_scanned_bytes, binary_string_bytes_extracted, opaque_bytes, skipped_cap_bytes
        remaining_budget = max(0, remaining_budget - scanned_b)
        binary_strings_scanned_bytes += scanned_b
        ext = min(scanned_b, max(0, extracted_b))
        skip = max(0, f_sz - scanned_b) if skip_b is None else max(0, skip_b)
        opq = max(0, f_sz - skip - ext)
        binary_string_bytes_extracted += ext
        opaque_bytes += opq
        skipped_cap_bytes += skip
        kb = _kind_bucket(k)
        kb["binary_strings_scanned_bytes"] += scanned_b
        kb["binary_string_bytes_extracted"] += ext
        kb["opaque_bytes"] += opq
        kb["skipped_cap_bytes"] += skip
        _release_web_budget(k, f_sz, scanned_b)

    deadline_interrupted = False
    # Managed IL semantic recovery (optional, bounded): per-assembly coverage
    # records stay capped so a store with thousands of assemblies cannot bloat
    # the coverage document; aggregates always count every considered assembly.
    semantic_records: list[dict[str, Any]] = []
    semantic_records_truncated = 0
    semantic_states: dict[str, int] = {}
    semantic_totals = {
        "methods_recovered": 0,
        "calls_recovered": 0,
        "strings_recovered": 0,
        "signals": 0,
        "signals_truncated": 0,
        "tls_callbacks_unproven": 0,
    }
    semantic_truncated = False
    semantic_ok_kinds: set[str] = set()

    def _record_semantic(
        rel_path: str,
        cov_entry: dict[str, Any],
        *,
        kind: str = "",
    ) -> None:
        nonlocal semantic_records_truncated, semantic_truncated
        state = str(cov_entry.get("state") or "unknown")
        semantic_states[state] = semantic_states.get(state, 0) + 1
        if cov_entry.get("truncated"):
            semantic_truncated = True
        if state == "ok" and kind:
            semantic_ok_kinds.add(kind)
        for key in semantic_totals:
            semantic_totals[key] += int(cov_entry.get(key) or 0)
        if len(semantic_records) < 8:
            semantic_records.append({"artifact": rel_path, **cov_entry})
        else:
            semantic_records_truncated += 1

    def _run_dotnet_semantic(
        pe_blob: bytes,
        rel_path: str,
        dl: C.StageDeadline | None,
        *,
        kind: str = "xamarin_dll",
    ) -> list[RM.Finding]:
        """Optional bounded managed-IL recovery for one user assembly blob."""
        if not dotnet_semantic_enabled:
            return []
        result = XDI.extract_dotnet_semantics(pe_blob, url_validator=_valid_cleartext_url, deadline=dl)
        cov_entry = result.to_coverage()
        _record_semantic(rel_path, cov_entry, kind=kind)
        if result.state == "unsupported":
            C.warn(f"managed IL recovery unavailable for {rel_path}: {result.reason}")
        if result.state == "interrupted" and cov_sink is not None:
            # Mid-assembly deadline expiry must reach the stage-level
            # interruption contract even when this was the last artifact.
            cov_sink.setdefault("interrupted", (
                "stage deadline exceeded while scanning cross-platform artifacts "
                f"({artifacts_scanned}/{len(sized_artifacts)} scanned)"))
        return _dotnet_semantic_findings(result, rel_path=rel_path, cap_locs=cap_locs)

    for kind, rel, path, f_size in sized_artifacts:
        # Between-units cancellation: a spent stage deadline leaves the
        # remaining cross-platform artifacts unscanned and recorded as such.
        if deadline is not None and deadline.expired():
            deadline_interrupted = True
            if cov_sink is not None:
                cov_sink.setdefault("interrupted", (
                    "stage deadline exceeded while scanning cross-platform artifacts "
                    f"({artifacts_scanned}/{len(sized_artifacts)} scanned)"))
            break
        total_bytes += f_size
        kb = _kind_bucket(kind)
        kb["artifacts_found"] += 1
        kb["total_bytes"] += f_size

        if kind == "xamarin_dll" and _is_xamarin_bcl(path):
            # System/BCL assemblies stay un-read so they never consume the scan byte budget,
            # while their sizes remain accounted for in total_bytes and opaque_bytes.
            opaque_bytes += f_size
            kb["opaque_bytes"] += f_size
            xamarin_names.append(Path(rel).name)
            if not xamarin_reported:
                xamarin_reported = True
                findings.append(
                    _mk_xplat(
                        "XPLAT-XAMARIN-ASSEMBLIES",
                        "confirmed",
                        f"Xamarin/.NET assembly {rel} detected ({f_size} bytes; BCL strings skipped)",
                        location=rel,
                        extra={"bytes": f_size, "bcl_skipped": True},
                    )
                )
            continue

        avail_budget = remaining_budget if kind in _web_cfg_kinds else max(0, remaining_budget - reserved_web_budget)
        if avail_budget <= 0:
            skipped_cap_bytes += f_size
            kb["skipped_cap_bytes"] += f_size
            _release_web_budget(kind, f_size, 0)
            continue

        cap_for_file = min(max_file_bytes, avail_budget)
        head, _, _ = _read_bounded(path, 512)
        if not head and f_size > 0:
            opaque_bytes += f_size
            kb["opaque_bytes"] += f_size
            _release_web_budget(kind, f_size, 0)
            continue

        artifacts_scanned += 1
        kb["artifacts_scanned"] += 1

        if kind == "rn_bundle":
            rn_findings, scanned, extracted_b, is_text = _rn_mod.scan_artifact(
                path,
                rel_path=rel,
                head=head,
                f_size=f_size,
                cap_for_file=cap_for_file,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            if is_text:
                _record_text(kind, f_size, scanned)
            else:
                _record_binary(kind, f_size, scanned, extracted_b)
            findings += rn_findings

        elif kind in ("flutter_so", "flutter_blob"):
            fl_findings, scanned, extracted_b, boring_markers = _flutter_mod.scan_artifact(
                path,
                kind=kind,
                rel_path=rel,
                cap_for_file=cap_for_file,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            _record_binary(kind, f_size, scanned, extracted_b)
            if rel not in flutter_files:
                flutter_files.append(rel)
            for bm in boring_markers:
                if bm not in flutter_markers:
                    flutter_markers.append(bm)
            flutter_total_bytes += f_size
            if flutter_meta_pos is None and (kind == "flutter_so" or boring_markers):
                flutter_meta_pos = len(findings)
                flutter_meta_location = rel
            findings += fl_findings

        elif kind in ("unity_meta", "unity_so"):
            u_findings, scanned, extracted_b, unity_meta_reported = _unity_mod.scan_artifact(
                path,
                kind=kind,
                rel_path=rel,
                head=head,
                f_size=f_size,
                cap_for_file=cap_for_file,
                max_file_bytes=max_file_bytes,
                avail_budget=avail_budget,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
                unity_meta_reported=unity_meta_reported,
            )
            _record_binary(kind, f_size, scanned, extracted_b)
            findings += u_findings

        elif kind == "xamarin_blob":
            xamarin_names.append(Path(rel).name)
            x_findings, scanned, extracted_b, skip_override, xamarin_reported = _xam_mod.scan_blob_artifact(
                path,
                rel_path=rel,
                head=head,
                f_size=f_size,
                max_file_bytes=max_file_bytes,
                avail_budget=avail_budget,
                cap_for_file=cap_for_file,
                max_decomp=max_decomp,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
                decomp_budget=decomp_budget,
                dotnet_semantic_enabled=dotnet_semantic_enabled,
                run_semantic=_run_dotnet_semantic,
                deadline=deadline,
                xamarin_reported=xamarin_reported,
            )
            _record_binary(kind, f_size, scanned, extracted_b, skip_b=skip_override)
            findings += x_findings

        elif kind == "xamarin_dll":
            xamarin_names.append(Path(rel).name)
            x_findings, scanned, extracted_b, xamarin_reported = _xam_mod.scan_dll_artifact(
                path,
                kind=kind,
                rel_path=rel,
                head=head,
                f_size=f_size,
                cap_for_file=cap_for_file,
                max_decomp=max_decomp,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
                decomp_budget=decomp_budget,
                dotnet_semantic_enabled=dotnet_semantic_enabled,
                run_semantic=_run_dotnet_semantic,
                record_semantic=_record_semantic,
                deadline=deadline,
                xamarin_reported=xamarin_reported,
                read_bounded_fn=_read_bounded,
            )
            _record_binary(kind, f_size, scanned, extracted_b)
            findings += x_findings

        elif kind == "cordova_config":
            cfg_findings, scanned = _analyze_cordova_config(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            _record_text(kind, f_size, scanned)
            findings += cfg_findings

        elif kind == "capacitor_config":
            cfg_findings, scanned = _analyze_capacitor_config(
                path,
                rel_path=rel,
                max_bytes=cap_for_file,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            _record_text(kind, f_size, scanned)
            findings += cfg_findings

        elif kind in ("cordova_web", "capacitor_web"):
            w_findings, scanned, extracted_b, is_text = _cc_mod.scan_web_artifact(
                path,
                kind=kind,
                rel_path=rel,
                head=head,
                cap_for_file=cap_for_file,
                chunk_bytes=chunk_bytes,
                min_ent=min_ent,
                min_len=min_len,
                cap_locs=cap_locs,
            )
            if is_text:
                _record_text(kind, f_size, scanned)
            else:
                _record_binary(kind, f_size, scanned, extracted_b)
            findings += w_findings

    if flutter_meta_pos is not None:
        flutter_meta = _flutter_mod.build_metadata_finding(
            location=flutter_meta_location,
            flutter_files=flutter_files,
            flutter_markers=flutter_markers,
            flutter_total_bytes=flutter_total_bytes,
        )
        findings.insert(flutter_meta_pos, flutter_meta)

    scanned_total = text_scanned_bytes + binary_strings_scanned_bytes
    extracted_total = text_scanned_bytes + binary_string_bytes_extracted
    cov = _cov_sink(coverage)
    if cov is not None and (artifacts or is_opaque_fw):
        fw_name = str((framework or {}).get("name") or "cross-platform")
        cov["crossplatform_scan"] = {
            "framework": fw_name,
            "artifacts_found": len(artifacts),
            "artifacts_scanned": artifacts_scanned,
            "total_bytes": total_bytes,
            "scanned_bytes": scanned_total,
            "extracted_bytes": extracted_total,
            "text_scanned_bytes": text_scanned_bytes,
            "binary_strings_scanned_bytes": binary_strings_scanned_bytes,
            "binary_string_bytes_extracted": binary_string_bytes_extracted,
            "opaque_bytes": opaque_bytes,
            "skipped_cap_bytes": skipped_cap_bytes,
            "max_file_bytes": max_file_bytes,
            "max_total_bytes": max_total_bytes,
            "chunk_bytes": chunk_bytes,
            "by_kind": by_kind,
            "interrupted_deadline": deadline_interrupted,
        }
        # Depth is published for artifact kinds that were actually scanned;
        # found-but-unscanned kinds (budget/deadline skips) claim nothing.
        # ``il-methods`` is claimed for a kind only when managed IL recovery
        # actually succeeded there; otherwise the kind stays at its string-level.
        scanned_kinds = sorted(k for k, bucket in by_kind.items() if bucket.get("artifacts_scanned"))
        kind_depths = {
            k: ("il-methods" if k in semantic_ok_kinds else _XPLAT_DEPTH_BY_KIND[k])
            for k in scanned_kinds
        }
        depths_scanned = sorted(
            set(kind_depths.values()),
            key=_XPLAT_DEPTH_ORDER.index,
        )
        cov["crossplatform_scan"]["decompressed_bytes"] = decomp_budget["total"]
        cov["crossplatform_scan"]["decompression_truncated"] = bool(decomp_budget["truncated"])
        cov["crossplatform_scan"]["extraction_depth"] = {
            "max": depths_scanned[-1] if depths_scanned else "fingerprint",
            "by_kind": kind_depths,
            "control_data_flow": "not_performed",
            "vocabulary": list(_XPLAT_DEPTH_ORDER),
        }
        if dotnet_semantic_enabled and (semantic_states or semantic_ok_kinds):
            cov["crossplatform_scan"]["semantic_recovery"] = {
                "enabled": True,
                "extractors": ["dotnet-il"],
                "assemblies_considered": sum(semantic_states.values()),
                "states": dict(sorted(semantic_states.items())),
                "records_truncated": semantic_records_truncated,
                "assemblies": semantic_records,
                "truncated": semantic_truncated,
                **semantic_totals,
            }
        elif not dotnet_semantic_enabled and any(k in by_kind for k in _XPLAT_SEMANTIC_DEPTH_KINDS):
            cov["crossplatform_scan"]["semantic_recovery"] = {
                "enabled": False,
                "extractors": [],
                "assemblies_considered": 0,
                "states": {},
                "records_truncated": 0,
                "assemblies": [],
                "truncated": False,
                **{k: 0 for k in semantic_totals},
            }
        if decomp_budget["truncated"]:
            cov.setdefault("notes", []).append(
                f"cross-platform XALZ aggregate decompression truncated: "
                f"{decomp_budget['truncated']} entr(y/ies) skipped at the "
                f"{max_total_decomp}-byte expanded-output cap"
            )
        if semantic_states:
            state_summary = ", ".join(f"{k}={v}" for k, v in sorted(semantic_states.items()))
            cov.setdefault("notes", []).append(
                f"managed IL recovery ({fw_name}): {sum(semantic_states.values())} assembly(a/s) "
                f"[{state_summary}], methods={semantic_totals['methods_recovered']}, "
                f"calls={semantic_totals['calls_recovered']}, signals={semantic_totals['signals']}"
                + (", truncated" if semantic_truncated else "")
            )
        unsupported_records = [r for r in semantic_records if r.get("state") == "unsupported"]
        for rec in unsupported_records[:3]:
            cov.setdefault("notes", []).append(
                f"managed IL recovery unavailable for {rec.get('artifact')}: {rec.get('reason')}"
            )
        if semantic_records_truncated:
            cov.setdefault("notes", []).append(
                f"managed IL recovery coverage records truncated: "
                f"{semantic_records_truncated} more assembly(a/s) not listed"
            )
        if not dotnet_semantic_enabled and any(k in by_kind for k in _XPLAT_SEMANTIC_DEPTH_KINDS):
            cov.setdefault("notes", []).append(
                "managed IL recovery disabled by scan.crossplatform.dotnet_semantic=false; "
                "managed assemblies stay at string-level extraction depth"
            )
        if deadline_interrupted:
            cov.setdefault("notes", []).append(
                f"cross-platform scan stopped early: {cov.get('interrupted')}"
            )
        cov.setdefault("notes", []).append(
            f"cross-platform assets ({fw_name}): {artifacts_scanned}/{len(artifacts)} artifact(s), "
            f"text={text_scanned_bytes}B, binary_strings={binary_strings_scanned_bytes}B "
            f"(extracted={binary_string_bytes_extracted}B), opaque={opaque_bytes}B, "
            f"cap_skipped={skipped_cap_bytes}B"
        )
    return findings


__all__ = [
    "CROSSPLATFORM_RULE_META",
    "XDI",
    "XPLAT_CHUNK_BYTES",
    "XPLAT_CONFIG_MAX_BYTES",
    "XPLAT_MAX_DECOMPRESSED_BYTES",
    "XPLAT_MAX_FILE_BYTES",
    "XPLAT_MAX_TOTAL_BYTES",
    "XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES",
    "XPLAT_MAX_WEB_FILES",
    "XPLAT_MAX_XABA_ENTRIES",
    "_BENIGN_HTTP_HOSTS",
    "_BINARY_KV_SECRET_RE",
    "_BORINGSSL_MARKERS",
    "_CRED_KEY_SUFFIX",
    "_DOTNET_BSJB_MAGIC",
    "_HERMES_MAGIC",
    "_HTTP_URL_RE",
    "_IL2CPP_METADATA_MAGIC",
    "_JS_ASYNC_STORAGE_READ_RE",
    "_JS_ASYNC_STORAGE_WRITE_RE",
    "_JS_KV_SECRET_RE",
    "_JsCommentStripper",
    "_KNOWN_TOKEN_RES",
    "_LOOPBACK_HOSTS",
    "_PLACEHOLDER_HOSTS",
    "_PRINTABLE_ASCII_RE",
    "_PRINTABLE_UTF16LE_RE",
    "_SENSITIVE_STORAGE_KEY_RE",
    "_SKIP_WEB_DIRS",
    "_VENDOR_MINIFIED_NAME_RE",
    "_WEB_ASSET_EXTS",
    "_WEB_STORAGE_READ_PATTERNS",
    "_WEB_STORAGE_WRITE_PATTERNS",
    "_WS_URL_RE",
    "_XAMARIN_BLOB_MAGICS",
    "_XPLAT_DEPTH_BY_KIND",
    "_XPLAT_DEPTH_ORDER",
    "_XPLAT_SEMANTIC_DEPTH_KINDS",
    "_analyze_capacitor_config",
    "_analyze_cordova_config",
    "_asyncstorage_findings",
    "_collect_asyncstorage_keys",
    "_collect_cleartext_urls",
    "_collect_web_storage_keys",
    "_collect_xplat_artifacts",
    "_dotnet_semantic_findings",
    "_extract_ascii_strings",
    "_extract_dotnet_module_name",
    "_extract_dotnet_user_strings",
    "_extract_pe_dotnet_strings",
    "_extract_us_from_file_at_bsjb",
    "_extract_utf16le_strings",
    "_finalize_asyncstorage_findings",
    "_finalize_cleartext_finding",
    "_finalize_web_storage_findings",
    "_is_cordova_config_xml",
    "_is_loopback_origin",
    "_is_safe_regular_file",
    "_is_xamarin_bcl",
    "_is_xamarin_bcl_name",
    "_iter_binary_chunks",
    "_iter_bounded_files",
    "_iter_bounded_web_assets",
    "_merge_unity_table_findings",
    "_mk_xplat",
    "_parse_dotnet_bsjb_streams",
    "_parse_us_heap_bytes",
    "_parse_xml_safely",
    "_read_bounded",
    "_read_compressed_uint",
    "_redact_secret_literal",
    "_safe_assembly_label",
    "_scan_binary_strings",
    "_scan_binary_strings_into",
    "_scan_il2cpp_string_tables",
    "_scan_text_line",
    "_scan_text_secrets_and_urls",
    "_scan_xaba_blob",
    "_snippet_around",
    "_stream_binary_scan",
    "_stream_text_scan",
    "_valid_cleartext_url",
    "_valid_single_label_host",
    "_xplat_caps",
    "decompress_xalz",
    "inspect_hermes_header",
    "inspect_il2cpp_metadata",
    "inspect_xamarin_blob",
    "lz4_decompress_block",
    "parse_assemblies_manifest",
    "scan_crossplatform",
]
