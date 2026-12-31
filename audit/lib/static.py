"""Static analysis facade.

The static stage is split into focused modules; this module re-exports
their public surface so callers keep importing ``lib.static`` unchanged:

- ``static_common``    — shared primitives (context, config, finding builder)
- ``static_ast``       — bounded iterative structural Java/Kotlin parsing
- ``static_decode``    — apktool decode + jadx decompile
- ``static_manifest``  — manifest parsing and manifest-driven detection
- ``static_scan_code`` — Java/Kotlin rule scanning
- ``static_scan_smali`` — smali fallback scanning
- ``static_scan_native`` — native (.so) analysis
- ``static_scan_resources`` — resource/asset secret scanning
- ``static_analyse``   — caching, hashing, budget/run recording, tallies

``analyse_apk`` and its implementation stay here so the sub-stage calls
they make resolve through this module, which tests monkeypatch.
"""
from __future__ import annotations

import copy
import json
import shutil
import time
from pathlib import Path

from . import common as C
from . import native as NAT
from . import rules_manifest as RM
from . import schema as SC

from .static_common import (
    NS,
    _ACTIVE_CFG,
    _ACTIVE_COVERAGE,
    _EXTERNAL_STAGE_RECORDER,
    _evidence_locations_cap,
    _extract_java_kotlin_context,
    _extract_smali_context,
    _get_secrets_config,
    _has_code_pinning,
    _has_flag_secure,
    _mk,
    annotate_permission_reachability,
    extract_declared_permissions,
    modulate_reachability_severity,
    relocate_work_paths,
    _OCCURRENCE_PROSE_FILES_RE,
    _occurrence_prose_suffix,
    _rewrite_occurrence_prose,
)
from .static_decode import (
    apk_size_gate,
    decode,
    decompile,
    max_apk_bytes,
)
from .static_manifest import (
    _backup_rules_finding,
    _framework_finding,
    _netcfg_findings,
    _paths_finding,
    _signing_scheme_finding,
    debuggable_state,
    detect_framework,
    is_launcher_exempt,
    is_launcher_filter,
    is_release_build,
    manifest_findings,
    parse_manifest,
)
from .static_scan_code import (
    CRYPTO_LEGACY_NON_SECURITY_KEYWORDS,
    scan_code,
)
from .static_scan_smali import (
    _find_undecompiled_smali,
    scan_smali,
)
from .static_scan_native import (
    _NATIVE_MAX_BYTES,
    scan_native,
)
from .static_scan_resources import (
    scan_resources,
)
from .static_crossplatform import (
    CROSSPLATFORM_RULE_META,
    XPLAT_CHUNK_BYTES,
    XPLAT_CONFIG_MAX_BYTES,
    XPLAT_MAX_DECOMPRESSED_BYTES,
    XPLAT_MAX_FILE_BYTES,
    XPLAT_MAX_TOTAL_BYTES,
    XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES,
    XPLAT_MAX_WEB_FILES,
    XPLAT_MAX_XABA_ENTRIES,
    decompress_xalz,
    inspect_hermes_header,
    inspect_il2cpp_metadata,
    inspect_xamarin_blob,
    lz4_decompress_block,
    parse_assemblies_manifest,
    scan_crossplatform,
)
from .static_analyse import (
    ANALYZER_VERSION,
    _inv_cache_digest,
    _lookup_and_restore_cache,
    _record_static_manifest,
    _restore_cached_trees,
    _scan_config_digest,
    _stale_hash_mismatch,
    _store_static_cache,
    _tally,
    _wipe_stale_work_dir,
    static_analyzer_version,
)
from .static_graph import (
    GRAPH_SCHEMA_VERSION,
    annotate_component_reachability,
    build_component_graph,
    graph_findings,
)
from .static_webview import (
    WEBVIEW_RULE_IDS,
    analyze_webview_surfaces,
    annotate_webview_findings,
    classify_webview_url,
)
from .static_ast import (
    DEFAULT_MAX_ASSIGNMENTS,
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_SCAN_CHARS,
    DEFAULT_MAX_STATEMENTS,
    Assignment,
    BalancedSpan,
    LineIndex,
    MethodSpan,
    ScopeIndex,
    ScopedFrame,
    build_scope_index,
    extract_assignments,
    extract_balanced_brace,
    extract_balanced_paren,
    extract_enclosing_class_span,
    extract_enclosing_method,
    extract_enclosing_method_chain,
    extract_method_body,
    extract_param_list,
    find_matching_delimiter,
    find_top_level_assignment_op,
    line_number_at,
    method_chain_from_index,
    prepare_views,
)
from .static_flows import (
    DEFAULT_MAX_FLOW_HOPS,
    DEFAULT_TAINT_MAX_HOPS,
    DEFAULT_TAINT_MAX_STATEMENTS,
    FLOWS_SCHEMA_VERSION,
    build_focused_flows,
    flow_findings,
    taint_context_for_match,
    taint_engine_settings,
)



def _fold_chain_overlaps(findings: list[RM.Finding], component_graph: dict) -> None:
    """Drop base-rule occurrences that a CHAIN-* finding already reports.

    ``CHAIN-PENDINGINTENT-HIJACK`` is a strict refinement of
    ``IPC-PENDING-MUTABLE`` at the very same call site (same conditions plus
    an implicit base Intent and no creator check), so reporting both would list
    one mutable PendingIntent twice — once at ``medium``/``potential`` and once
    at ``high``/``likely`` — and charge the score for both.  The chain finding
    is the canonical entry for the call sites it covers; only the base rule's
    *uncovered* locations survive, because it legitimately flags mutable
    PendingIntents the chain conditions exclude (explicit base Intent, or a
    creator check in the same file).

    Coverage is matched on (file, line) within one surface.  A class jadx
    decompiled only with errors yields a chain location in the java form and
    base-rule locations in both forms (the partial-smali merge), which the
    (file, line) key cannot equate — such a site stays reported by both
    rules rather than being hidden: a visible duplicate can be reconciled
    by a reader, a silently dropped occurrence cannot.
    """
    if not isinstance(component_graph, dict):
        return
    supersets = {
        "CHAIN-PENDINGINTENT-HIJACK": "IPC-PENDING-MUTABLE",
    }
    if not any(f.rule_id in supersets for f in findings):
        return
    # (file, line) the chain findings already report, per chain rule id.
    covered_by_rule: dict[str, set[tuple[str, int | None]]] = {}
    for f in findings:
        if f.rule_id not in supersets:
            continue
        seen = covered_by_rule.setdefault(f.rule_id, set())
        for loc in list(f.extra.get("locations") or []) + list(f.extra.get("code_flows") or []):
            if isinstance(loc, dict) and loc.get("file"):
                seen.add((str(loc["file"]), loc.get("line")))

    for chain_id, base_id in supersets.items():
        covered = covered_by_rule.get(chain_id) or set()
        if not covered:
            continue
        survivors: list[RM.Finding] = []
        for f in findings:
            if f.rule_id != base_id:
                survivors.append(f)
                continue
            locs = [ln for ln in (f.extra.get("locations") or []) if isinstance(ln, dict)]
            remaining = [
                ln for ln in locs
                if (str(ln.get("file") or ""), ln.get("line")) not in covered
            ]
            if not remaining:
                # `locations` is capped at the evidence-locations cap, so an
                # empty remainder only proves the *sample* is chain-covered.
                # Drop the finding only when the sample is complete; a
                # truncated one may sit on un-sampled occurrences the chain
                # rule never verified, and dropping those would hide them.
                total = int(f.extra.get("occurrences") or 1)
                if locs and total <= len(locs):
                    # Every occurrence is reported by the chain finding already.
                    continue
                if locs:
                    f.extra["occurrences"] = total - len(locs)
                    f.extra["locations"] = []
                    # The primary location/snippet stay anchored to the
                    # chain-covered site on purpose: the un-sampled sites are
                    # by definition unknown (that is why they were never
                    # sampled), so there is no truthful location to redirect
                    # to, and the chain finding at the same site is the
                    # canonical reporter for the covered part.
                    f.extra["locations_truncated"] = True
                    f.locations_truncated = True
                    f.evidence = (
                        f"{total - len(locs)} occurrence(s) beyond the reported location "
                        "sample (sampled sites are chain-covered)"
                        + _occurrence_prose_suffix(f.evidence)
                    )
                # No sample at all: nothing was verified either way — leave
                # the finding untouched rather than inventing evidence.
                survivors.append(f)
                continue
            f.extra["locations"] = remaining
            f.extra["occurrences"] = new_occ = max(1, int(f.extra.get("occurrences") or 1) - (len(locs) - len(remaining)))
            f.extra["locations_truncated"] = bool(f.extra.get("locations_truncated")) or len(remaining) < len(locs)
            f.locations_truncated = bool(f.extra["locations_truncated"])
            # The surviving sample is smaller: rebuild the occurrence prose
            # so the evidence agrees with the counts rendered beside it.
            _rewrite_occurrence_prose(f, new_occ, len({str(ln.get("file") or "") for ln in remaining}))
            first = remaining[0]
            line_no = first.get("line")
            f.location = f"{first.get('file')}:{line_no}" if line_no else str(first.get("file"))
            if first.get("cls"):
                f.extra["cls"] = str(first["cls"])
            if first.get("smali_class"):
                f.extra["smali_class"] = str(first["smali_class"])
            if first.get("method"):
                f.extra["method"] = str(first["method"])
            survivors.append(f)
        findings[:] = survivors


def _merge_partial_smali_coverage(dst: dict, src: dict) -> None:
    """Fold a partial-smali sink's oversized-source skip facts into the stage
    coverage block.

    The partial-smali fallback scans into its own coverage sink; a smali
    class skipped by the per-file read cap must reach the stage block or it
    would read as a silent absence.  Additive keys accumulate so a stage can
    carry skips from both the code and the smali pass; the smali sink's notes
    (which name the skipped paths) come across verbatim.
    """
    smali_skipped = int(src.get("source_files_skipped_cap", 0) or 0)
    if not smali_skipped:
        return
    dst["source_files_skipped_cap"] = (
        int(dst.get("source_files_skipped_cap", 0) or 0) + smali_skipped)
    if src.get("source_max_file_bytes") is not None:
        dst["source_max_file_bytes"] = src["source_max_file_bytes"]
    extra_files = list(src.get("skipped_oversized_files") or [])
    if extra_files:
        dst["skipped_oversized_files"] = (
            list(dst.get("skipped_oversized_files") or []) + extra_files)
    if src.get("skipped_oversized_files_truncated"):
        dst["skipped_oversized_files_truncated"] = True
    for note in src.get("notes") or []:
        dst.setdefault("notes", []).append(note)


def _merge_partial_smali(code_findings: list[RM.Finding], smali_extra: list[RM.Finding],
                         cfg: C.Config | dict | None = None) -> list[RM.Finding]:
    """Merge partial-smali fallback findings into the jadx code findings.

    Canonical rule findings merge by (rule_id, context, origin, sdk_package)
    so the partial smali fallback never double-counts findings already found
    in jadx.  The merged occurrence count, location list, and the
    "N occurrence(s) across M file(s)" evidence prose are recomputed together
    so the prose never contradicts the ``occurrences`` value rendered beside
    it.  Findings with no jadx counterpart are returned for the caller to
    append; the file count derives from the (capped) merged location sample,
    which ``locations_truncated`` already flags as incomplete.  The merge
    keys on (rule_id, context, origin, sdk_package), so when a class jadx
    decompiled only with errors is scanned on both surfaces, one logical
    call site can be counted once per surface — visible as a summed
    occurrence count with both location forms listed; reconciling that
    cross-surface identity is left to the reader rather than risked on a
    (class, method) heuristic that overloads break.
    """
    existing_by_key = {
        (
            f.rule_id,
            f.extra.get("context", ""),
            f.origin,
            f.sdk_package,
        ): f
        for f in code_findings
    }
    cap = _evidence_locations_cap(cfg=cfg)
    new_findings: list[RM.Finding] = []
    for sf in smali_extra:
        k = (sf.rule_id, sf.extra.get("context", ""), sf.origin, sf.sdk_package)
        if k in existing_by_key:
            target = existing_by_key[k]
            prev_occ = int(target.extra.get("occurrences", 1) or 1)
            add_occ = int(sf.extra.get("occurrences", 1) or 1)
            target.extra["occurrences"] = prev_occ + add_occ
            merged_locs = list(target.extra.get("locations") or []) + list(sf.extra.get("locations") or [])
            merged_files = {
                str(ln.get("file") or "")
                for ln in merged_locs
                if isinstance(ln, dict)
            }
            target.extra["locations"] = merged_locs[:cap]
            target.extra["locations_truncated"] = target.extra.get("locations_truncated", False) or (len(merged_locs) > cap)
            target.locations_truncated = bool(target.extra["locations_truncated"])
            # The jadx side's file count was exact in its prose (scan_code
            # counts files over its uncapped hit list); the merged prose must
            # never report fewer files than that side really had.
            old_m = _OCCURRENCE_PROSE_FILES_RE.match(target.evidence or "")
            files = max(len(merged_files), int(old_m.group(1))) if old_m else len(merged_files)
            _rewrite_occurrence_prose(
                target, int(target.extra["occurrences"]), files)
        else:
            new_findings.append(sf)
    return new_findings


# --------------------------------------------------------------------------
# Entry point
# --------------------------------------------------------------------------

def _deadline_kw(dl: C.StageDeadline | None) -> dict:
    """Keyword args forwarding the stage deadline, or nothing when unbounded.

    The deadline strictly gates its own enforcement: ``None`` (a direct
    ``analyse_apk`` caller that asked for no deadline) forwards nothing, so
    every child call site keeps its exact pre-deadline behavior.
    """
    return {"deadline": dl} if dl is not None else {}


def analyse_apk(apk: Path, skip_decompile: bool = False,
                include_sdk_sources: bool | None = None,
                cfg: C.Config | dict | None = None,
                deadline: C.StageDeadline | None = None) -> dict:
    """Analyse one APK.

    ``deadline`` is the per-target absolute deadline handed down by the
    pipeline (``run_stage`` derives it from ``budgets.static``); when it is
    given, apktool and jadx children are reaped at the remaining time and every
    scan loop stops between units once it expires.  Work cut short after
    findings existed is persisted as a partial ``static.json`` whose coverage
    self-declares the interruption, and the deadline expiry is re-raised as
    :class:`~lib.common.StageTimeout` so the stage records ``timeout`` instead
    of a clean ``ok``; an expiry before anything was scanned raises directly
    (there is no partial artefact to keep).
    """
    cov_markers: dict = {"notes": []}
    cov_token = _ACTIVE_COVERAGE.set(cov_markers)
    cfg_token = _ACTIVE_CFG.set(C.as_config(cfg))
    try:
        return _analyse_apk_impl(
            apk,
            skip_decompile=skip_decompile,
            include_sdk_sources=include_sdk_sources,
            cfg=cfg,
            cov_markers=cov_markers,
            deadline=deadline,
        )
    finally:
        _ACTIVE_CFG.reset(cfg_token)
        _ACTIVE_COVERAGE.reset(cov_token)


def _unpack_aab_fallback_assets(scan_apk: Path, ap_dir: Path) -> None:
    """Populate ``ap_dir/{lib,assets,res}`` safely when apktool fails on a proto AAB manifest."""
    import zipfile

    if not scan_apk.is_file():
        return
    ap_dir.mkdir(parents=True, exist_ok=True)
    root_resolved = ap_dir.resolve()
    total_bytes = 0
    cap_bytes = 256 * 1024 * 1024
    file_count = 0
    try:
        from . import aab as AAB
        max_files = AAB.AAB_MAX_FILES
        with zipfile.ZipFile(scan_apk, "r") as zf:
            for info in zf.infolist():
                if file_count >= max_files:
                    break
                if info.is_dir():
                    continue
                fn = info.filename
                if not fn or fn.startswith("/") or "\\" in fn or ".." in Path(fn).parts:
                    continue
                if not fn.startswith(("lib/", "assets/", "res/")):
                    continue
                dest = (ap_dir / fn).resolve()
                if not dest.is_relative_to(root_resolved):
                    continue
                if dest.exists():
                    continue
                if info.file_size > 64 * 1024 * 1024 or total_bytes + info.file_size > cap_bytes:
                    continue
                file_count += 1
                dest.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info, "r") as src, open(dest, "wb") as dst:
                    while chunk := src.read(65536):
                        total_bytes += len(chunk)
                        if total_bytes > cap_bytes:
                            break
                        dst.write(chunk)
                if total_bytes > cap_bytes:
                    break
    except Exception:
        pass


def _analyse_apk_impl(apk: Path, skip_decompile: bool = False,
                      include_sdk_sources: bool | None = None,
                      cfg: C.Config | dict | None = None,
                      cov_markers: dict | None = None,
                      deadline: C.StageDeadline | None = None) -> dict:
    from . import aab as AAB

    started = time.monotonic()
    apk = Path(apk)
    if cov_markers is None:
        cov_markers = {"notes": []}
    c = C.as_config(cfg)
    # The caller's stamp is the whole stage's budget: it is shared by apktool,
    # jadx, and every scan loop, so no child or phase re-derives a fresh one.
    # A deadline already spent before the first child means nothing ran.
    dl = deadline
    if dl is not None and dl.expired():
        raise C.StageTimeout(
            "static stage deadline already exhausted before analysis started")
    aab_meta: dict | None = None
    scan_apk = apk
    if AAB.is_aab(apk):
        scan_apk, aab_meta = AAB.resolve_aab_if_needed(apk, cfg=c, write_marker=False)
    else:
        aab_meta = AAB.resolve_aab_meta(apk, cfg=c)
    canonical_apk = Path(str(aab_meta["source_aab"])) if aab_meta and aab_meta.get("source_aab") else apk
    # Archive-level size gate before any decode/decompile or workdir
    # resolution: with ``scan.max_apk_bytes_strict`` the stage is refused here
    # (the pipeline records the target ``not_run``), otherwise the gate warns
    # and analysis continues.  Plain APK inputs only — the .aab path is
    # bounded by its own extraction caps.
    if not AAB.is_aab(canonical_apk):
        apk_size_gate(canonical_apk, c)
    if include_sdk_sources is None:
        effective_sdk_scan = C.config_bool(c, "scan.include_sdk_scan", False)
    else:
        effective_sdk_scan = bool(include_sdk_sources)

    apk_sha256 = ""
    if canonical_apk.is_file():
        try:
            apk_sha256 = C.sha256_file(canonical_apk)
        except OSError:
            apk_sha256 = ""

    cc = C.cache_config(cfg=c)
    cache_enabled = (
        bool(cc["enabled"])
        and bool(apk_sha256)
        and int(cc["max_entries"]) != 0
        and int(cc["max_bytes"]) != 0
    )
    incremental_enabled = cache_enabled and bool(cc.get("incremental_enabled")) and not skip_decompile
    tool_versions = C.resolve_tool_versions(cfg=c, tools=("apktool", "jadx"))
    analyzer_ver = static_analyzer_version()
    scan_cfg_digest = _scan_config_digest(c, include_sdk_scan=effective_sdk_scan)
    cache_key = C.compute_cache_key(
        apk_sha256=apk_sha256 or "none",
        tool_versions=tool_versions,
        analyzer_version=analyzer_ver,
    )
    cache_root = C.cache_dir(cfg=c)
    base = C.workdir_for(canonical_apk, cfg=c)
    stem_dir = C.work_dir(cfg=c) / C.slugify(canonical_apk.stem)
    resolved_apk = str(canonical_apk.resolve())
    # A directory last used for a *different* APK (different path or different
    # APK content hash at the same path) must not lend us its inventory,
    # decoded/decompiled trees, or package name: wipe the stale artefacts and
    # fall back to the stem dir so the package is re-learned from this APK's
    # own manifest (and results land under the new package's slug).
    prev_path = ""
    if (base / "apk.path").exists():
        prev_path = (base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
    base_path_mismatch = bool(prev_path and prev_path != resolved_apk)
    base_hash_mismatch = _stale_hash_mismatch(base, apk_sha256)
    if base_path_mismatch or base_hash_mismatch:
        _wipe_stale_work_dir(
            base,
            cfg=c,
            prev_path=(prev_path or resolved_apk),
            unlink_marker=True,
            unlink_static=base_hash_mismatch,
        )
        if base != stem_dir:
            base = stem_dir
    if stem_dir != base and _stale_hash_mismatch(stem_dir, apk_sha256):
        stem_prev = ""
        if (stem_dir / "apk.path").exists():
            stem_prev = (stem_dir / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
        _wipe_stale_work_dir(
            stem_dir,
            cfg=c,
            prev_path=(stem_prev or resolved_apk),
            unlink_marker=True,
            unlink_static=True,
        )
    inv = C.read_json(base / "inventory.json") or C.read_json(stem_dir / "inventory.json") or {}
    inv_digest_now = _inv_cache_digest(inv)
    if incremental_enabled:
        static_path = base / "static.json"
        if static_path.is_file() and not static_path.is_symlink():
            existing_static = C.read_json(static_path)
            if C.is_incremental_hit(
                existing_static,
                apk_sha256=apk_sha256,
                cache_key=cache_key,
                scan_config_digest=scan_cfg_digest,
                inv_digest=inv_digest_now,
            ):
                C.log(f"incremental hit for {canonical_apk.name} ({apk_sha256[:12]}...); skipping static analysis")
                out = dict(existing_static)
                prev_cache = dict(out.get("cache") or {})
                prev_cache.update({
                    "enabled": True,
                    "incremental_enabled": True,
                    "incremental_hit": True,
                    "hit": True,
                    "reused_decode": True,
                    "reused_decompile": True,
                    "reused_findings": True,
                    "key": cache_key,
                    "scan_config_digest": scan_cfg_digest,
                    "inv_digest": inv_digest_now,
                    "reason": "incremental_hit",
                })
                out["cache"] = prev_cache
                _record_static_manifest(
                    base,
                    apk_sha256=apk_sha256,
                    started=started,
                    cfg=c,
                    cache_info=prev_cache,
                    tool_versions=tool_versions,
                )
                return out
    cached_hit = None
    if cache_enabled and not skip_decompile:
        cached_hit = _lookup_and_restore_cache(
            cache_root=cache_root,
            cache_key=cache_key,
            apk_sha256=apk_sha256,
            tool_versions=tool_versions,
            analyzer_ver=analyzer_ver,
        )
    pkg = inv.get("package")
    if not pkg and cached_hit is not None:
        cached_pkg = str(cached_hit["meta"].get("package") or "").strip()
        if cached_pkg and not cached_pkg.startswith("unknown."):
            pkg = cached_pkg
            inv = {**inv, "package": pkg}
    ap = None
    if not pkg and aab_meta and aab_meta.get("package"):
        pkg = str(aab_meta["package"]).strip() or None
        if pkg:
            inv = {**inv, "package": pkg}
    if not pkg and cached_hit is None:
        # decode first, learn package from the manifest, then populate inventory
        if dl is not None:
            dl.check("decoding resources with apktool")
        decoded0 = decode(scan_apk, base / "apktool", **_deadline_kw(dl))
        if decoded0 is None and "decode" not in cov_markers:
            cov_markers["decode"] = "failed"
            if aab_meta:
                _unpack_aab_fallback_assets(scan_apk, base / "apktool")
        ap = decoded0 or base / "apktool"
        md0 = parse_manifest(ap / "AndroidManifest.xml")
        pkg = md0.get("package_attr")
        if pkg:
            inv = {**inv, "package": pkg}
            new_base = C.work_dir(cfg=c) / C.slugify(pkg)
            if new_base != base:
                nb_prev = ""
                if (new_base / "apk.path").exists():
                    nb_prev = (new_base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
                nb_path_mismatch = bool(nb_prev and nb_prev != resolved_apk)
                nb_hash_mismatch = _stale_hash_mismatch(new_base, apk_sha256)
                if nb_path_mismatch or nb_hash_mismatch:
                    _wipe_stale_work_dir(
                        new_base,
                        cfg=c,
                        prev_path=(nb_prev or resolved_apk),
                        unlink_marker=True,
                        unlink_static=nb_hash_mismatch,
                    )
                    inv = {"package": pkg}
                new_base.mkdir(parents=True, exist_ok=True)
                if ap and ap.exists() and not (new_base / "apktool").exists():
                    try:
                        shutil.move(str(ap), str(new_base / "apktool"))
                        ap = new_base / "apktool"
                    except Exception:
                        old_ap = ap
                        decoded = decode(scan_apk, new_base / "apktool", **_deadline_kw(dl))
                        if decoded is not None and old_ap != decoded and old_ap.exists():
                            shutil.rmtree(old_ap, ignore_errors=True)
                        ap = decoded or (new_base / "apktool")
                base = new_base
    slug = C.slugify(pkg or canonical_apk.stem)
    base = C.work_dir(cfg=c) / slug
    base.mkdir(parents=True, exist_ok=True)
    prev_path = ""
    if (base / "apk.path").exists():
        prev_path = (base / "apk.path").read_text(encoding="utf-8", errors="replace").strip()
    fin_path_mismatch = bool(prev_path and prev_path != resolved_apk)
    fin_hash_mismatch = _stale_hash_mismatch(base, apk_sha256)
    if fin_path_mismatch or fin_hash_mismatch:
        _wipe_stale_work_dir(
            base,
            cfg=c,
            prev_path=(prev_path or resolved_apk),
            unlink_marker=False,
            unlink_static=fin_hash_mismatch,
        )
        inv = {}
        # The inventory-derived package belongs to the previous APK too;
        # without this reset the fresh manifest's package is ignored below
        # and this run's results are mis-attributed to the old package.
        if cached_hit is None:
            pkg = None
            ap = None
    if aab_meta and aab_meta.get("extract_dir"):
        scan_apk, aab_meta = AAB.migrate_aab_extract(aab_meta, base, cfg=c)
    (base / "apk.path").write_text(resolved_apk, encoding="utf-8")
    C.update_work_index(canonical_apk, base, cfg=c)
    # full inventory (certs, badging) is required by the report stage.
    # One-directional edge: ``inventory`` reaches its manifest parser through
    # the ``static_manifest`` leaf, so it never imports this facade back and
    # the old ``static`` <-> ``inventory`` lazy-import cycle stays dissolved.
    if not inv.get("cert") or (apk_sha256 and inv.get("sha256") and inv.get("sha256") != apk_sha256):
        from . import inventory as INV

        try:
            full = INV.inventory(canonical_apk if AAB.is_aab(canonical_apk) else scan_apk, cfg=c)
            inv = full or inv
        except Exception as exc:
            C.warn(f"inventory unavailable: {exc}")

    reused_decode = False
    reused_decompile = False

    if cached_hit is not None:
        meta = cached_hit["meta"]
        if not _restore_cached_trees(cached_hit["entry_dir"], base, meta):
            C.warn(
                f"static cache entry ({cache_key[:16]}...) unavailable during restore; "
                "falling back to cold analysis"
            )
            cached_hit = None

    if cached_hit is not None:
        meta = cached_hit["meta"]
        if not pkg:
            pkg = str(meta.get("package") or "") or None
        if meta.get("decode_status") == "ok" or (base / "apktool" / "AndroidManifest.xml").is_file():
            cov_markers["decode"] = "ok"
            reused_decode = True
        else:
            cov_markers["decode"] = meta.get("decode_status", "ok")
            reused_decode = True

        dec_state = str(meta.get("decompile_status") or "ok")
        cov_markers["decompile"] = dec_state
        if meta.get("decompile_error_files"):
            cov_markers["decompile_error_files"] = meta["decompile_error_files"]
        if meta.get("decompile_notes"):
            cov_markers["notes"].extend(meta["decompile_notes"])
        reused_decompile = True

        if stem_dir != base and stem_dir.exists():
            try:
                stem_dir.rmdir()
            except OSError:
                pass

        inv_digest_now = _inv_cache_digest(inv)
        if (
            meta.get("scan_config_digest") == scan_cfg_digest
            and meta.get("inv_digest") == inv_digest_now
            and str(base.resolve()) == str(meta.get("base_dir") or "")
        ):
            cached_static = copy.deepcopy(cached_hit["static"])
            # Re-establish the identity invariant on restore: the entry was
            # written post-relocation at this very base (checked above), so this
            # is a no-op today, but a cache entry from an older build - or a
            # future change to what is serialised here - must not be able to put
            # an absolute work path back into evidence_sha256/finding_id.
            cached_static["findings"] = relocate_work_paths(
                cached_static.get("findings") or [], base
            )
            cache_info = {
                "enabled": True,
                "hit": True,
                "reused_decode": True,
                "reused_decompile": True,
                "reused_findings": True,
                "key": cache_key,
                "scan_config_digest": scan_cfg_digest,
                "inv_digest": inv_digest_now,
                "tool_versions": tool_versions,
                "analyzer_version": analyzer_ver,
                "reason": "cache_hit",
            }
            cached_static["apk"] = str(canonical_apk)
            if pkg:
                cached_static["package"] = pkg
            if inv.get("sha256") and not cached_static.get("hash"):
                cached_static["hash"] = inv.get("sha256")
            cached_static["cache"] = cache_info
            cached_static["generated_at"] = C.now_iso()
            out = C.redact_data(cached_static)
            C.write_json(base / "static.json", out)
            if isinstance(out.get("component_graph"), dict):
                C.write_json(base / "component_graph.json", out["component_graph"])
            framework_out = out.get("framework") or detect_framework(base / "apktool")
            C.write_json(base / "inventory.json", C.redact_data({**inv, "package": out.get("package", pkg), "framework": framework_out}))
            _record_static_manifest(
                base,
                apk_sha256=apk_sha256,
                started=started,
                cfg=c,
                cache_info=cache_info,
                tool_versions=tool_versions,
            )
            C.log(
                f"static cache hit ({cache_key[:16]}...): skipped decode+decompile, "
                f"reused {len(out.get('findings') or [])} finding(s)"
            )
            return out

        # Scan config, inventory, or base path changed: reuse decoded/decompiled trees
        # cleanly without re-running apktool or jadx, then refresh findings.
        ap = base / "apktool"
        jd = base / "jadx"
        C.log(f"static cache hit ({cache_key[:16]}...): skipped decode+decompile, re-scanning cached trees")
    else:
        if not ap or not (base / "apktool").exists():
            if dl is not None:
                dl.check("decoding resources with apktool")
            decoded1 = decode(scan_apk, base / "apktool", **_deadline_kw(dl))
            if decoded1 is not None:
                cov_markers["decode"] = "ok"
            elif "decode" not in cov_markers:
                cov_markers["decode"] = "failed"
                if aab_meta:
                    _unpack_aab_fallback_assets(scan_apk, base / "apktool")
            ap = decoded1 or base / "apktool"
        else:
            ap = base / "apktool"
            if cov_markers.get("decode") != "failed":
                cov_markers["decode"] = "ok"
            elif aab_meta:
                _unpack_aab_fallback_assets(scan_apk, ap)
        if stem_dir != base and stem_dir.exists():
            try:
                stem_dir.rmdir()
            except OSError:
                pass
        jd = base / "jadx"

    md = parse_manifest(ap / "AndroidManifest.xml")
    if md.get("unparsed"):
        cov_markers["manifest_unparsed"] = True
        cov_markers["notes"].append("AndroidManifest.xml could not be parsed cleanly")
    if not pkg:
        pkg = md.get("package_attr") or f"unknown.{slug}"
    # SDK fallback from aapt badging when decoded manifest omits uses-sdk
    badging = (inv.get("badging") or {}).get("lines", {})
    if md.get("sdk") and not md["sdk"].get("targetSdkVersion") and badging.get("targetSdkVersion"):
        md["sdk"]["targetSdkVersion"] = badging["targetSdkVersion"][0]
    if md.get("sdk") and not md["sdk"].get("minSdkVersion") and badging.get("sdkVersion"):
        md["sdk"]["minSdkVersion"] = badging["sdkVersion"][0]
    netcfg = _netcfg_findings(ap / "res" if (ap / "res").exists() else ap)
    framework = detect_framework(ap)
    C.log(f"framework: {framework['name']}"
           + (f" ({framework['language']}, via {', '.join(framework['evidence'])})"
              if framework.get("evidence") else ""))
    findings: list[RM.Finding] = []
    if cached_hit is None:
        if not skip_decompile:
            # One shared deadline across apktool and jadx: whatever the decode
            # consumed is gone from it, so a spent budget never starts jadx.
            # The per-tool partition below stays as the secondary guard.
            if dl is not None:
                dl.check("decompiling with jadx")
            dec_res = decompile(scan_apk, jd, **_deadline_kw(dl))
            if dec_res is None and "decompile" not in cov_markers:
                cov_markers["decompile"] = "failed"
        else:
            cov_markers["decompile"] = "skipped"
    src = jd / "sources"
    java_root = src if src.exists() else jd
    java_files = [
        p for p in java_root.rglob("*.java")
        if p.is_file() and not p.is_symlink()
        and not (p.name == "R.java" or p.name.startswith("R$") or p.name == "BuildConfig.java")
    ] if java_root.exists() else []
    kt_files = [
        p for p in java_root.rglob("*.kt")
        if p.is_file() and not p.is_symlink()
        and not (p.name in ("R.kt", "BuildConfig.kt") or p.name.startswith("R$"))
    ] if java_root.exists() else []
    has_java_surface = bool(java_files or kt_files)
    has_smali_surface = ap.exists() and any(p.is_file() for p in ap.rglob("*.smali"))
    pin_code_roots: list[Path] = []
    if has_java_surface:
        pin_code_roots.append(java_root)
    if has_smali_surface:
        pin_code_roots.append(ap)
    # targetSdkVersion gates platform-specific rules (e.g. RECEIVER_NOT_EXPORTED)
    try:
        target_sdk = int(str(md.get("sdk", {}).get("targetSdkVersion") or 0) or 0)
    except ValueError:
        target_sdk = 0
    findings += manifest_findings(
        md,
        netcfg,
        src if src.exists() else None,
        inv=inv,
        cfg=c,
        code_roots=pin_code_roots,
    )
    framework_finding = _framework_finding(framework)
    if framework_finding:
        findings.append(framework_finding)
    paths_finding = _paths_finding(ap, md)
    if paths_finding:
        findings.append(paths_finding)
    backup_finding = _backup_rules_finding(ap, md)
    if backup_finding:
        findings.append(backup_finding)
        hardened = backup_finding.extra.get("backup_hardening") == "hardened"
        for f in findings:
            if f.rule_id == "MANIFEST-ALLOWBACKUP":
                f.extra["backup_exclusions_configured"] = hardened
                f.extra["backup_hardening"] = "hardened" if hardened else "unrestricted"
                if hardened:
                    # Only the explicit android:allowBackup="true" finding carries
                    # medium severity; the informational not-declared context must
                    # not be raised when the backup rules harden the transports.
                    if f.severity == "medium":
                        f.severity = "low"
                    f.evidence += f" (backup restricted to an <include> allowlist in {backup_finding.location})"
                else:
                    f.evidence += (
                        f" (custom backup rules in {backup_finding.location} do not restrict the "
                        f"backup to an allowlist; data outside the rules remains extractable)"
                    )
    signing_finding = _signing_scheme_finding(inv)
    if signing_finding:
        findings.append(signing_finding)
    # The component/permission graph and the WebView trust-boundary model both
    # walk and re-read the decompiled sources, so build them once here and hand
    # the WebView model to scan_code instead of scanning the tree three times.
    if c.get("scan.graph_enabled", True):
        C.log("building component reachability graph")
    component_graph = build_component_graph(
        md,
        ap=ap,
        java_src=(java_root if has_java_surface else None),
        cfg=c,
    )
    findings += graph_findings(md, graph=component_graph, cfg=c)
    if has_java_surface:
        C.log("analyzing WebView surfaces")
        webview_trust = analyze_webview_surfaces(
            java_root,
            app_package=pkg or "",
            extra_skip=list(c.get("scan.skip_thirdparty_paths", []) or []),
            include_sdk_sources=effective_sdk_scan,
            component_graph=component_graph,
        )
    else:
        webview_trust = {"entries": [], "by_class": {}, "summary": {"surfaces": 0, "by_verdict": {}}}
    if has_java_surface:
        cov_markers["code_engine"] = "jadx"
        if cov_markers.get("decompile") == "skipped":
            cov_markers["decompile"] = "reused"
        code_findings = scan_code(
            java_root,
            target_sdk=target_sdk or None,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
            cfg=c,
            webview_model=webview_trust,
            coverage=cov_markers,
            **_deadline_kw(dl),
        )
        findings += code_findings
        undecompiled_smali = _find_undecompiled_smali(ap, java_root)
        if undecompiled_smali:
            smali_cov: dict = {}
            smali_extra = scan_smali(
                ap,
                app_package=pkg or "",
                include_sdk_sources=effective_sdk_scan,
                cfg=c,
                files=undecompiled_smali,
                coverage=smali_cov,
                target_sdk=target_sdk or None,
                **_deadline_kw(dl),
            )
            # The partial-smali fallback scans into its own sink; a deadline
            # interruption recorded there must reach the stage's coverage or
            # an incomplete code surface would read as a completed one.
            smali_interrupted = smali_cov.get("interrupted")
            if isinstance(smali_interrupted, str) and smali_interrupted:
                cov_markers.setdefault("interrupted", smali_interrupted)
            # The same holds for oversized-source skips: a smali class skipped
            # by the per-file read cap is a named gap, so its count, cap value
            # and bounded path list fold into the stage block additively (the
            # code scan above may already have recorded its own).
            _merge_partial_smali_coverage(cov_markers, smali_cov)
            if smali_extra:
                cov_markers["code_engine"] = "jadx+smali"
                cov_markers["fallback"] = "partial_smali"
                cov_markers["partial_smali_files"] = len(undecompiled_smali)
                if "code_rules_total" in smali_cov:
                    cov_markers["code_rules_total"] = smali_cov["code_rules_total"]
                    cov_markers["code_rules_smali_covered"] = smali_cov["code_rules_smali_covered"]
                    cov_markers["code_rules_skipped_fallback"] = smali_cov["code_rules_skipped_fallback"]
                cov_markers["notes"].append(
                    f"scanned {len(undecompiled_smali)} undecompiled smali class(es) omitted from jadx output"
                )
                findings += _merge_partial_smali(code_findings, smali_extra, cfg=c)
    else:
        # jadx produced no Java sources (protected APK or decompile failure);
        # fall back to apktool smali so code coverage is not silently lost.
        C.warn(f"no decompiled Java sources under {java_root}; scanning smali instead")
        cov_markers["code_engine"] = "smali"
        cov_markers["fallback"] = "smali"
        cov_markers["notes"].append("jadx produced no Java sources; fell back to smali scan")
        smali_findings = scan_smali(
            ap,
            app_package=pkg or "",
            include_sdk_sources=effective_sdk_scan,
            cfg=c,
            coverage=cov_markers,
            target_sdk=target_sdk or None,
            **_deadline_kw(dl),
        )
        findings += smali_findings
        if cov_markers.get("code_rules_total"):
            cov_markers["notes"].append(
                f"smali fallback covers {cov_markers.get('code_rules_smali_covered', 0)}/"
                f"{cov_markers['code_rules_total']} code rules "
                f"({cov_markers.get('code_rules_skipped_fallback', 0)} Java-AST/Kotlin rules skipped)"
            )
        if not smali_findings:
            C.warn("smali scan produced nothing either; code-level rules did not run")
            cov_markers["smali_empty"] = True
            cov_markers["notes"].append("smali fallback produced no findings; code-level coverage may be incomplete")
    # Focused flow evidence joins the reachability graph with the decompiled
    # component classes (built once, like the graph and the WebView model).
    focused_flows = build_focused_flows(
        java_root if has_java_surface else None,
        app_package=pkg or "",
        extra_skip=list(c.get("scan.skip_thirdparty_paths", []) or []),
        include_sdk_sources=effective_sdk_scan,
        component_graph=component_graph,
    )
    findings += flow_findings(focused_flows, cfg=c)
    # The code rules are in `findings` now, so a CHAIN-* rule can supersede the
    # base rule's occurrences at the same call site.
    _fold_chain_overlaps(findings, component_graph)
    # Pass the coverage sink explicitly so native and resource scan statements
    # are recorded for every caller, not only when the ambient contextvar is set.
    findings += scan_native(ap / "lib", cfg=c, coverage=cov_markers, **_deadline_kw(dl))
    findings += scan_resources(ap, cfg=c, coverage=cov_markers, **_deadline_kw(dl))
    findings += scan_crossplatform(ap, framework=framework, cfg=c, coverage=cov_markers,
                                   **_deadline_kw(dl))
    declared_perms = extract_declared_permissions(md, inv.get("badging"))
    if md.get("unparsed") and not declared_perms:
        C.warn("manifest unparsed and no badging permissions available; skipping permission reachability gating")
    else:
        annotate_permission_reachability(findings, declared_perms)
    annotate_component_reachability(findings, component_graph)
    annotate_webview_findings(findings, webview_trust)
    modulate_reachability_severity(findings)
    # A scan loop that stopped between units records the fact itself; the
    # partial findings collected before the deadline are kept and persisted
    # below, and the stage records ``timeout`` instead of a clean ``ok``.
    interrupted = cov_markers.get("interrupted")
    if isinstance(interrupted, str) and interrupted:
        cov_markers.setdefault("notes", []).append(
            f"static analysis stopped early: {interrupted}")
    # flat dicts
    flat = [f.as_dict() for f in findings]
    for f in flat:
        f.update(f.pop("extra", {}) or {})
    # Identity must not depend on where the work directory happens to live, so
    # absolute work paths are relocated to their in-tree form before hashing.
    flat = relocate_work_paths(flat, base)
    flat = SC.adapt_findings(C.redact_data(flat), engine="static", apk_sha256=str(inv.get("sha256") or ""))
    if aab_meta:
        cov_markers["input_format"] = "aab"
        cov_markers["aab_mode"] = aab_meta.get("mode")
        cov_markers["split_dynamic_limited"] = bool(aab_meta.get("split_dynamic_limited"))
        if aab_meta.get("limitation"):
            cov_markers.setdefault("notes", []).append(str(aab_meta["limitation"]))
    # Deduplicate notes preserving order.
    cov_markers["notes"] = list(dict.fromkeys(cov_markers.get("notes") or []))

    if not cache_enabled:
        cache_reason = "disabled" if not cc["enabled"] or int(cc["max_entries"]) == 0 or int(cc["max_bytes"]) == 0 else "no_apk_file"
    elif skip_decompile:
        cache_reason = "skip_decompile"
    elif cached_hit is not None:
        cache_reason = "cache_hit_artefacts_rescan"
    else:
        cache_reason = "cold_miss"

    cache_info = {
        "enabled": cache_enabled,
        "hit": bool(cached_hit is not None),
        "reused_decode": reused_decode,
        "reused_decompile": reused_decompile,
        "reused_findings": False,
        "key": cache_key,
        "scan_config_digest": scan_cfg_digest,
        "inv_digest": _inv_cache_digest(inv),
        "tool_versions": tool_versions,
        "analyzer_version": analyzer_ver,
        "reason": cache_reason,
    }
    out = json.loads(json.dumps(C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "package": pkg, "apk": str(canonical_apk), "hash": inv.get("sha256") or apk_sha256 or None,
        "framework": framework,
        "include_sdk_scan": effective_sdk_scan,
        "manifest": md, "netcfg": netcfg, "findings": flat,
        "component_graph": component_graph,
        "focused_flows": focused_flows,
        "webview_trust": webview_trust,
        "counts": _tally(flat),
        "coverage": cov_markers,
        "cache": cache_info,
        "generated_at": C.now_iso(),
    }), default=str))
    C.write_json(base / "static.json", out)
    C.write_json(base / "component_graph.json", out["component_graph"])
    C.write_json(base / "inventory.json", C.redact_data({**inv, "package": pkg, "framework": framework}))

    if interrupted:
        # The partial artefact above is persisted on purpose: an explicitly
        # incomplete scan must never masquerade as a completed one.  Raise
        # only after static.json records the interruption, and before the
        # cache store (partial findings must not be cached as complete) and
        # the stage marker (the orchestrator records ``timeout``).
        raise C.StageTimeout(str(interrupted))

    if cache_enabled and not skip_decompile and (ap / "AndroidManifest.xml").is_file():
        decompile_notes = [
            n for n in (cov_markers.get("notes") or [])
            if "jadx partial decompilation" in n
        ]
        _store_static_cache(
            cache_root=cache_root,
            cache_key=cache_key,
            cfg=c,
            out=out,
            base=base,
            meta_extra={
                "apk_sha256": apk_sha256,
                "package": pkg,
                "tool_versions": tool_versions,
                "analyzer_version": analyzer_ver,
                "scan_config_digest": scan_cfg_digest,
                "inv_digest": _inv_cache_digest(inv),
                "base_dir": str(base.resolve()),
                "decode_status": cov_markers.get("decode", "ok"),
                "decompile_status": cov_markers.get("decompile", "ok"),
                "decompile_error_files": cov_markers.get("decompile_error_files", 0),
                "decompile_notes": decompile_notes,
            },
        )

    _record_static_manifest(
        base,
        apk_sha256=apk_sha256,
        started=started,
        cfg=c,
        cache_info=cache_info,
        tool_versions=tool_versions,
    )
    return out

__all__ = [
    "NAT", "shutil",
    "ANALYZER_VERSION",
    "CROSSPLATFORM_RULE_META",
    "CRYPTO_LEGACY_NON_SECURITY_KEYWORDS",
    "DEFAULT_MAX_ASSIGNMENTS",
    "DEFAULT_MAX_DEPTH",
    "DEFAULT_MAX_FLOW_HOPS",
    "DEFAULT_MAX_SCAN_CHARS",
    "DEFAULT_MAX_STATEMENTS",
    "DEFAULT_TAINT_MAX_HOPS",
    "DEFAULT_TAINT_MAX_STATEMENTS",
    "FLOWS_SCHEMA_VERSION",
    "GRAPH_SCHEMA_VERSION",
    "Assignment",
    "BalancedSpan",
    "LineIndex",
    "MethodSpan",
    "ScopeIndex",
    "ScopedFrame",
    "NS",
    "WEBVIEW_RULE_IDS",
    "XPLAT_CHUNK_BYTES",
    "XPLAT_CONFIG_MAX_BYTES",
    "XPLAT_MAX_DECOMPRESSED_BYTES",
    "XPLAT_MAX_FILE_BYTES",
    "XPLAT_MAX_TOTAL_BYTES",
    "XPLAT_MAX_TOTAL_DECOMPRESSED_BYTES",
    "XPLAT_MAX_WEB_FILES",
    "XPLAT_MAX_XABA_ENTRIES",
    "decompress_xalz",
    "lz4_decompress_block",
    "parse_assemblies_manifest",
    "_EXTERNAL_STAGE_RECORDER",
    "_NATIVE_MAX_BYTES",
    "_analyse_apk_impl",
    "_backup_rules_finding",
    "_evidence_locations_cap",
    "_extract_java_kotlin_context",
    "_extract_smali_context",
    "_fold_chain_overlaps",
    "_framework_finding",
    "_get_secrets_config",
    "_has_code_pinning",
    "_has_flag_secure",
    "_mk",
    "_netcfg_findings",
    "_paths_finding",
    "_signing_scheme_finding",
    "analyse_apk",
    "analyze_webview_surfaces",
    "annotate_component_reachability",
    "annotate_permission_reachability",
    "annotate_webview_findings",
    "apk_size_gate",
    "build_component_graph",
    "build_focused_flows",
    "build_scope_index",
    "classify_webview_url",
    "debuggable_state",
    "decode",
    "decompile",
    "detect_framework",
    "extract_assignments",
    "extract_balanced_brace",
    "extract_balanced_paren",
    "extract_declared_permissions",
    "extract_enclosing_class_span",
    "extract_enclosing_method",
    "extract_enclosing_method_chain",
    "extract_method_body",
    "extract_param_list",
    "find_matching_delimiter",
    "find_top_level_assignment_op",
    "flow_findings",
    "line_number_at",
    "method_chain_from_index",
    "prepare_views",
    "relocate_work_paths",
    "graph_findings",
    "taint_context_for_match",
    "taint_engine_settings",
    "inspect_hermes_header",
    "inspect_il2cpp_metadata",
    "inspect_xamarin_blob",
    "is_launcher_exempt",
    "is_launcher_filter",
    "is_release_build",
    "manifest_findings",
    "max_apk_bytes",
    "modulate_reachability_severity",
    "parse_manifest",
    "scan_code",
    "scan_crossplatform",
    "scan_native",
    "scan_resources",
    "scan_smali",
    "static_analyzer_version",
]
