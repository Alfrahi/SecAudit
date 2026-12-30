"""Static-stage internals: content-addressed cache keying, artefact
hashing/verification, run/budget recording, and result tallies."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import threading
import time
from pathlib import Path

from . import common as C
from . import rules_code as RC
from . import rules_manifest as RM

from .static_common import _EXTERNAL_STAGE_RECORDER



# --------------------------------------------------------------------------
# Content-addressed artefact cache & analyzer versioning
# --------------------------------------------------------------------------

def _rules_digest() -> str:
    """Compute a short deterministic fingerprint over active static rule tables.

    This digest keys the static artefact cache, so it hashes only the
    fields that shape emitted findings (ids, severity/confidence, glob,
    regex, SDK gate, taint opt-in) plus the classification tables the scan
    consults.  Prose/metadata that cannot change a cached finding (title,
    note, MASVS/CWE prose, RULE_META remediation) is excluded on purpose:
    including it would invalidate every cached artefact on a wording-only
    edit.  ``assessment_context._rules_digest()`` intentionally hashes the
    full tables instead, because run identity must track any corpus change
    that can shape a report.
    """
    code_sig = [
        (
            r.get("id", ""),
            r.get("severity", ""),
            r.get("confidence", ""),
            r.get("glob", ""),
            r.get("regex", ""),
            r.get("min_target_sdk"),
            # The taint-aware opt-in changes what evidence an opted-in rule
            # carries when the engine is enabled; a warm cache must not keep
            # serving pre-opt-in findings without it.
            bool(r.get("taint", False)),
        )
        for r in (RC.RULES + RC.NATIVE_RULES + RC.SMALI_RULES)
    ]
    manifest_sig = [
        (k, (v or {}).get("severity", ""), (v or {}).get("confidence", ""))
        for k, v in sorted(RM.MANIFEST_RULES.items())
    ]
    raw = json.dumps(
        {
            "code": code_sig,
            "manifest": manifest_sig,
            "skip_packages": sorted(RC.SKIP_PACKAGES),
            "positive": sorted(RC.POSITIVE),
            "permission_requirements": [
                [rule_id, list(perms), gate]
                for rule_id, (perms, gate) in sorted(RC.PERMISSION_REQUIREMENTS.items())
            ],
            "platform_prefixes": sorted(RC.PLATFORM_PREFIXES),
            "thirdparty_prefixes": sorted(RC.THIRDPARTY_PREFIXES),
            "secret_public_patterns": [
                [name, pattern]
                for name, pattern in sorted(RC.SECRET_PUBLIC_PATTERNS.items())
            ],
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    ).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:12]


# Bumped whenever the analyzer's own output shape changes (for example the
# native_scan coverage statement), so a warm cache cannot serve an artefact
# written by the previous behaviour.  1.3 relocates work-directory paths out of
# finding evidence/location before hashing, which changes the emitted evidence
# text and therefore evidence_sha256/finding_id; ``_rules_digest`` cannot see
# that, because it only covers the rule tables.  1.4 changes output shape in
# ways the rule digest also cannot see: graph smali fact locations gained
# their smali-root prefix, chain folds keep truncated-sample base findings
# with rewritten evidence, and merged partial-smali findings carry recomputed
# occurrence prose.  1.5 adds the focused component-to-sink flow pass: a new
# CHAIN-* finding family and the ``focused_flows`` model in static.json that
# the rule digest cannot see.  1.7 adds the per-file source read cap: the
# coverage block now always carries ``source_files_skipped_cap`` and
# ``source_max_file_bytes`` (plus a bounded skip list when a file was
# skipped), so a warm cache from the previous shape would serve an artefact
# that silently omits the oversized-source statement.
ANALYZER_VERSION = "static/1.7"


def static_analyzer_version() -> str:
    """Return the version identifier included in static artefact cache keys."""
    return f"{ANALYZER_VERSION}+{C.package_version()}+{_rules_digest()}"


def _effective_source_file_cap(c: C.Config) -> int:
    """The per-file source read cap exactly as the scan will apply it.

    Resolves through ``static_scan_code._max_source_file_bytes`` so the cache
    key can never disagree with the reader: a malformed entry hashes the
    defaulted cap the scan actually uses (the lazy import keeps the analyse
    module importable without the scan modules)."""
    from .static_scan_code import _max_source_file_bytes
    return _max_source_file_bytes(c)


def _scan_config_digest(c: C.Config, *, include_sdk_scan: bool) -> str:
    """Hash scan configuration knobs that affect rule execution or finding output."""
    payload = {
        "include_sdk_scan": bool(include_sdk_scan),
        "native_enabled": bool(c.get("native.enabled", True)),
        "skip_thirdparty_paths": list(c.get("scan.skip_thirdparty_paths", []) or []),
        "thirdparty_weight": c.get("scan.thirdparty_weight", 0.5),
        "sdk_findings_cap": c.get("scan.sdk_findings_cap", 20),
        # Deciding which sources are read at all: a cap change must invalidate
        # the full-reuse path so findings and the coverage block are re-derived
        # under the configured cap instead of served from the cached artefact.
        # The value goes through the same validation the scan applies, so a
        # malformed entry hashes the effective (defaulted) cap instead of
        # crashing here or hashing a value the reader would reject.
        "max_source_file_bytes": _effective_source_file_cap(c),
        "secrets": dict(c.get("scan.secrets", {}) or {}),
        "crossplatform": dict(c.get("scan.crossplatform", {}) or {}),
        # Opt-in taint engine: enabled/bounds changes alter the additive
        # evidence opted-in rules carry, so the full-reuse path must not
        # serve a cached artefact computed under different settings.
        "taint_analysis": dict(c.get("scan.taint_analysis", {}) or {}),
        # Context-aware suppression alters downgrades and allowlist skips.
        "suppression": dict(c.get("scan.suppression", {}) or {}),
        "graph_enabled": bool(c.get("scan.graph_enabled", True)),
        "graph_max_nodes": c.get("scan.graph_max_nodes", 500),
        "graph_max_edges": c.get("scan.graph_max_edges", 2000),
        "evidence_locations": C.evidence_locations_cap(cfg=c),
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _inv_cache_digest(inv: dict) -> str:
    """Hash inventory properties used by manifest/signing rules."""
    payload = {
        "sha256": str(inv.get("sha256") or ""),
        "package": str(inv.get("package") or ""),
        "cert": inv.get("cert") or {},
        "badging": inv.get("badging") or {},
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _tree_file_hashes(entry_dir: Path) -> tuple[dict[str, str], bool]:
    """Hash every regular file in cached ``apktool/`` and ``jadx/`` trees."""
    hashes: dict[str, str] = {}
    for sub in ("apktool", "jadx"):
        root = entry_dir / sub
        if root.is_symlink():
            return hashes, True
        if not root.is_dir():
            continue
        for cur_root, dirs, files in os.walk(root, followlinks=False):
            cur = Path(cur_root)
            for dname in sorted(dirs):
                if (cur / dname).is_symlink():
                    return hashes, True
            for fname in sorted(files):
                fp = cur / fname
                if fp.is_symlink():
                    return hashes, True
                if fp.is_file():
                    hashes[fp.relative_to(entry_dir).as_posix()] = C.sha256_file(fp)
    return dict(sorted(hashes.items())), False


def _cache_artefact_hashes(entry_dir: Path) -> dict[str, str]:
    """Compute SHA-256 digests for integrity-checked files inside a cache entry."""
    hashes: dict[str, str] = {}
    for rel in ("static.json", "apktool/AndroidManifest.xml", "tree.sha256"):
        p = entry_dir / rel
        if p.is_file():
            hashes[rel] = C.sha256_file(p)
    return hashes


def _verify_cache_trees(entry_dir: Path, cache_key: str) -> bool:
    """Verify every file under cached ``apktool/`` and ``jadx/`` matches ``tree.sha256``."""
    manifest = C.read_json(entry_dir / "tree.sha256")
    if not isinstance(manifest, dict) or any(
        not isinstance(k, str) or not isinstance(v, str) for k, v in manifest.items()
    ):
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (tree.sha256); invalidating")
        return False
    actual, saw_symlink = _tree_file_hashes(entry_dir)
    if saw_symlink:
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (symlink); invalidating")
        return False
    if set(actual.keys()) != set(manifest.keys()):
        C.warn(f"static cache integrity check failed for {cache_key[:16]}... (tree file set); invalidating")
        return False
    for rel, expected_digest in manifest.items():
        if actual.get(rel) != expected_digest:
            C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
            return False
    return True


def _lookup_and_restore_cache(
    *,
    cache_root: Path,
    cache_key: str,
    apk_sha256: str,
    tool_versions: dict[str, str],
    analyzer_ver: str,
) -> dict | None:
    """Validate and load a cached entry under ``cache_lock`` without modifying app dir yet."""
    entry_dir = cache_root / cache_key
    with C.cache_lock(cache_root):
        meta_path = entry_dir / "meta.json"
        if not meta_path.is_file():
            return None
        meta = C.read_json(meta_path)
        if not isinstance(meta, dict):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        if (
            meta.get("apk_sha256") != apk_sha256
            or meta.get("tool_versions") != tool_versions
            or meta.get("analyzer_version") != analyzer_ver
            or meta.get("decompile_status") == "skipped"
        ):
            return None

        art_hashes = meta.get("artefact_hashes")
        if (
            not isinstance(art_hashes, dict)
            or "static.json" not in art_hashes
            or "tree.sha256" not in art_hashes
        ):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        resolved_entry = entry_dir.resolve()
        for rel, expected_digest in art_hashes.items():
            rel_s = str(rel)
            rel_p = Path(rel_s)
            if not rel_s or rel_p.is_absolute() or ".." in rel_p.parts:
                C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
                shutil.rmtree(entry_dir, ignore_errors=True)
                return None
            f = entry_dir / rel_p
            cur_p = entry_dir
            symlink_parent = False
            for part in rel_p.parts[:-1]:
                cur_p = cur_p / part
                if cur_p.is_symlink():
                    symlink_parent = True
                    break
            try:
                inside_entry = f.resolve().is_relative_to(resolved_entry)
            except OSError:
                inside_entry = False
            if (
                symlink_parent
                or f.is_symlink()
                or not inside_entry
                or not f.is_file()
                or C.sha256_file(f) != expected_digest
            ):
                C.warn(f"static cache integrity check failed for {cache_key[:16]}... ({rel}); invalidating")
                shutil.rmtree(entry_dir, ignore_errors=True)
                return None

        if not _verify_cache_trees(entry_dir, cache_key):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        if meta.get("has_apktool") and not (entry_dir / "apktool" / "AndroidManifest.xml").is_file():
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None
        if meta.get("has_jadx") and not (entry_dir / "jadx" / "sources").is_dir():
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        static_doc = C.read_json(entry_dir / "static.json")
        if not isinstance(static_doc, dict) or not isinstance(static_doc.get("findings"), list):
            shutil.rmtree(entry_dir, ignore_errors=True)
            return None

        C.touch_cache_entry(entry_dir)
        return {"entry_dir": entry_dir, "meta": meta, "static": static_doc}


def _restore_cached_trees(entry_dir: Path, base: Path, meta: dict) -> bool:
    """Copy missing decoded/decompiled trees from cache entry into ``base``."""
    need_ap = bool(meta.get("has_apktool"))
    need_jd = bool(meta.get("has_jadx"))
    with C.cache_lock(entry_dir.parent):
        if not entry_dir.is_dir():
            return False
        cached_ap = entry_dir / "apktool"
        dest_ap = base / "apktool"
        if need_ap and not (dest_ap / "AndroidManifest.xml").is_file():
            if not cached_ap.is_dir() or not (cached_ap / "AndroidManifest.xml").is_file():
                return False
            if dest_ap.exists():
                shutil.rmtree(dest_ap, ignore_errors=True)
            shutil.copytree(cached_ap, dest_ap, symlinks=False, dirs_exist_ok=True)
        cached_jd = entry_dir / "jadx"
        dest_jd = base / "jadx"
        if need_jd and not (dest_jd / "sources").is_dir():
            if not cached_jd.is_dir() or not (cached_jd / "sources").is_dir():
                return False
            if dest_jd.exists():
                shutil.rmtree(dest_jd, ignore_errors=True)
            shutil.copytree(cached_jd, dest_jd, symlinks=False, dirs_exist_ok=True)
    if need_ap and not (base / "apktool" / "AndroidManifest.xml").is_file():
        return False
    if need_jd and not (base / "jadx" / "sources").is_dir():
        return False
    return True


def _store_static_cache(
    *,
    cache_root: Path,
    cache_key: str,
    cfg: C.Config,
    out: dict,
    base: Path,
    meta_extra: dict,
) -> None:
    """Atomically write decoded/decompiled trees and static results into ``work/.cache/<key>/``."""
    cache_root.mkdir(parents=True, exist_ok=True)
    stage_dir = cache_root / f".tmp_{cache_key}_{os.getpid()}_{threading.get_ident()}"
    shutil.rmtree(stage_dir, ignore_errors=True)
    stage_dir.mkdir(parents=True, exist_ok=True)
    try:
        src_ap = base / "apktool"
        has_apktool = False
        if (src_ap / "AndroidManifest.xml").is_file():
            shutil.copytree(src_ap, stage_dir / "apktool", symlinks=True, dirs_exist_ok=True)
            has_apktool = True

        src_jd = base / "jadx"
        has_jadx = False
        if meta_extra.get("decompile_status") in ("ok", "partial") and (src_jd / "sources").is_dir():
            shutil.copytree(src_jd, stage_dir / "jadx", symlinks=True, dirs_exist_ok=True)
            has_jadx = True

        C._atomic_write_json(stage_dir / "static.json", out)
        tree_hashes, saw_symlink = _tree_file_hashes(stage_dir)
        if saw_symlink:
            raise ValueError("refusing to cache tree containing symbolic links")
        C._atomic_write_json(stage_dir / "tree.sha256", tree_hashes)
        art_hashes = _cache_artefact_hashes(stage_dir)
        size_bytes = C._cache_tree_size(stage_dir)
        cc = C.cache_config(cfg=cfg)
        max_bytes = int(cc["max_bytes"])
        if max_bytes > 0 and size_bytes > max_bytes:
            C.warn(
                f"skipping static cache store ({cache_key[:16]}...): "
                f"entry size {size_bytes}B exceeds max_bytes {max_bytes}B"
            )
            shutil.rmtree(stage_dir, ignore_errors=True)
            return

        with C.cache_lock(cache_root):
            lru_ns = C._next_lru_ns(cache_root)
            meta = {
                "schema_version": "1.0",
                "cache_key": cache_key,
                "has_apktool": has_apktool,
                "has_jadx": has_jadx,
                "artefact_hashes": art_hashes,
                "size_bytes": size_bytes,
                "created_at": C.now_iso(),
                "last_accessed_at": C.now_iso(),
                "last_accessed_ns": lru_ns,
                **meta_extra,
            }
            C._atomic_write_json(stage_dir / "meta.json", C.redact_data(meta))
            dest = cache_root / cache_key
            trash = None
            if dest.exists():
                trash = cache_root / f".tmp_old_{cache_key}_{os.getpid()}_{threading.get_ident()}"
                shutil.rmtree(trash, ignore_errors=True)
                os.replace(str(dest), str(trash))
            os.replace(str(stage_dir), str(dest))
            if trash and trash.exists():
                shutil.rmtree(trash, ignore_errors=True)
            C._evict_cache_lru_unlocked(
                cache_root,
                max_entries=int(cc["max_entries"]),
                max_bytes=max_bytes,
                preserve={cache_key},
            )
    except Exception as exc:
        C.warn(f"could not store static cache entry ({cache_key[:16]}...): {exc}")
        shutil.rmtree(stage_dir, ignore_errors=True)


def _is_sha256_hex(val: object) -> bool:
    return isinstance(val, str) and bool(re.fullmatch(r"[0-9a-fA-F]{64}", val.strip()))


def _stale_hash_mismatch(dir_path: Path, apk_sha256: str) -> bool:
    if not apk_sha256:
        return False
    d_inv = C.read_json(dir_path / "inventory.json") or {}
    d_stat = C.read_json(dir_path / "static.json") or {}
    prev_sha = d_inv.get("sha256") or d_stat.get("hash") or ""
    return _is_sha256_hex(prev_sha) and str(prev_sha).strip().lower() != apk_sha256.lower()


def _wipe_stale_work_dir(
    dir_path: Path,
    *,
    cfg: C.Config,
    prev_path: str | None = None,
    unlink_marker: bool = True,
    unlink_static: bool = False,
) -> None:
    shutil.rmtree(dir_path / "apktool", ignore_errors=True)
    shutil.rmtree(dir_path / "jadx", ignore_errors=True)
    (dir_path / "inventory.json").unlink(missing_ok=True)
    if unlink_static:
        (dir_path / "static.json").unlink(missing_ok=True)
        (dir_path / "component_graph.json").unlink(missing_ok=True)
    if unlink_marker:
        (dir_path / "apk.path").unlink(missing_ok=True)
    if prev_path:
        C.remove_work_index_entry(prev_path, slug=dir_path.name, workdir=C.work_dir(cfg=cfg), cfg=cfg)


def _record_static_manifest(
    base: Path,
    *,
    apk_sha256: str,
    started: float,
    cfg: C.Config,
    cache_info: dict,
    tool_versions: dict[str, str],
) -> None:
    if _EXTERNAL_STAGE_RECORDER.get():
        return
    duration = round(max(0.0, time.monotonic() - started), 6)
    budget = C.stage_budget("static", cfg=cfg, default=1800.0)
    artefacts = ["static.json", "inventory.json"]
    if (base / "component_graph.json").is_file():
        artefacts.append("component_graph.json")
    art_hashes = C.hash_stage_artefacts(base, artefacts)
    if apk_sha256:
        art_hashes["apk"] = apk_sha256
    C.record_stage_status(
        base,
        "static",
        "ok",
        artefacts=artefacts,
        duration_sec=duration,
        budget_sec=budget,
        budget_exceeded=bool(budget is not None and duration > budget),
        cache=cache_info,
        tool_versions=tool_versions,
        artefact_hashes=art_hashes,
        cfg=cfg,
    )


def _tally(flat: list[dict]) -> dict:
    t: dict = {}
    for f in flat:
        sev = f.get("severity", "info")
        t[sev] = t.get(sev, 0) + 1
    return t
