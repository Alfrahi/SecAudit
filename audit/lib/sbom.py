"""SBOM export: CycloneDX 1.5 (primary) and SPDX 2.3 serialisers.

The SCA stage already maintains an unconditional ``dependencies`` inventory
(bundled jar/aar/so artifacts with Maven coordinates and SHA-1 where
discoverable).  This module turns that inventory - plus DEX library
fingerprinting for applications whose dependencies ship as bytecode rather
than as archives - into standard-format software bills of materials:

* CycloneDX 1.5 JSON is the **primary** serialisation (broadest tool support).
* SPDX 2.3 JSON is emitted alongside it.  The major-version decision
  (2.3 vs 3.0) is recorded here: 2.3 is the mature, widely consumed tag
  whose JSON schema is stable, while 3.0's JSON profile is still young; the
  2.3 shape is also the one the vendored schema validates.

Every document is validated against the official schema vendored under
``audit/schemas/`` before anything is written, and every string that reaches
a document (dependency metadata and the app name/version) passes through
``common.redact()``/``redact_data`` *before* the document is built, so the
validated document is exactly the one written.  An invalid document
is never persisted: the caller gets an exception and records an honest
stage failure instead of emitting a malformed artefact.

DEX fingerprinting is string-signature based: a small table of well-known
library path markers is matched inside ``classes*.dex`` entries.  Names are
trustworthy (a marker is a package path unique to a library); versions are
only reported when a version-bearing string was actually observed, so the
SBOM never invents a version for a DEX-only component.
"""
from __future__ import annotations

import copy
import json
import re
import time
import urllib.parse
import uuid
import zipfile
from pathlib import Path
from typing import Any

import jsonschema

from . import common as C

# Format decisions recorded at implementation time (see module docstring).
CDX_SPEC_VERSION = "1.5"
CDX_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "cyclonedx-1.5.schema.json"
SPDX_VERSION = "SPDX-2.3"
SPDX_SCHEMA = Path(__file__).resolve().parent.parent / "schemas" / "spdx-2.3.schema.json"

CDX_FILENAME = "sbom.cdx.json"
SPDX_FILENAME = "sbom.spdx.json"

# Bounded reads: DEX fingerprinting never trusts archive metadata for sizes.
MAX_DEX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_DEX_TOTAL_BYTES = 128 * 1024 * 1024
MAX_DEX_ENTRIES = 40

# Library markers recognized inside DEX string tables.  ``name`` is what the
# SBOM reports; ``group``/``artifact`` are Maven coordinates when the marker
# unambiguously identifies one upstream project (used to build a purl).
# ``version_re`` is a bytes regex applied to the same DEX payload; a version
# is only recorded when this matches, so an unmatched library keeps an empty
# version rather than a guessed one.
DEX_SIGNATURES: tuple[dict[str, Any], ...] = (
    {"marker": b"Lcom/google/gson/", "name": "gson",
     "group": "com.google.code.gson", "artifact": "gson"},
    {"marker": b"Lokhttp3/", "name": "okhttp3",
     "group": "com.squareup.okhttp3", "artifact": "okhttp3",
     # Two- or three-component versions with an optional pre-release suffix
     # (4.12, 4.12.0, 5.0.0-RC1); only an observed string is ever reported.
     "version_re": rb"okhttp/(\d+\.\d+(?:\.\d+)?(?:-[0-9A-Za-z.-]+)?)"},
    {"marker": b"Lcom/squareup/okhttp/", "name": "okhttp (v2)",
     "group": "com.squareup.okhttp", "artifact": "okhttp"},
    {"marker": b"Lretrofit2/", "name": "retrofit2",
     "group": "com.squareup.retrofit2", "artifact": "retrofit"},
    {"marker": b"Lcom/squareup/picasso/", "name": "picasso",
     "group": "com.squareup.picasso", "artifact": "picasso"},
    {"marker": b"Lcom/bumptech/glide/", "name": "glide",
     "group": "com.github.bumptech.glide", "artifact": "glide"},
    {"marker": b"Lorg/greenrobot/eventbus/", "name": "eventbus",
     "group": "org.greenrobot", "artifact": "eventbus"},
    {"marker": b"Lio/realm/", "name": "realm-android",
     "group": "io.realm", "artifact": "realm-android"},
    {"marker": b"Lio/flutter/", "name": "flutter",
     "group": "dev.flutter", "artifact": "flutter"},
    {"marker": b"Lcom/facebook/react/", "name": "react-native",
     "group": "com.facebook.react", "artifact": "react-native"},
)


class SbomValidationError(ValueError):
    """Raised when a built SBOM document fails schema validation."""


def _sbom_cfg(cfg: C.Config | dict | None) -> dict:
    sbom_cfg = (C.as_config(cfg).get("sbom") or {})
    return sbom_cfg if isinstance(sbom_cfg, dict) else {}


def _cfg_flag(cfg: C.Config | dict | None, key: str, default: bool) -> bool:
    val = _sbom_cfg(cfg).get(key, default)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _dex_bounds(
    cfg: C.Config | dict | None,
    max_entry_bytes: int | None,
    max_total_bytes: int | None,
    max_entries: int | None,
) -> tuple[int, int, int]:
    """Resolve DEX scan bounds: explicit argument, else config, else default.

    ``sbom.dex_max_entry_bytes``, ``sbom.dex_max_total_bytes`` and
    ``sbom.dex_max_entries`` tune the caps for callers that do not pass them
    explicitly; a malformed value falls back to the module default.
    """
    sbom_cfg = _sbom_cfg(cfg)

    def _num(key: str, arg: int | None, default: int, ceiling: int = 1 << 40) -> int:
        if arg is not None and not isinstance(arg, bool):
            return max(1, min(ceiling, arg))
        raw = sbom_cfg.get(key)
        if raw is None or isinstance(raw, bool):
            return default
        try:
            parsed = int(raw)
        except (TypeError, ValueError):
            return default
        return max(1, min(ceiling, parsed))

    return (
        _num("dex_max_entry_bytes", max_entry_bytes, MAX_DEX_ENTRY_BYTES),
        _num("dex_max_total_bytes", max_total_bytes, MAX_DEX_TOTAL_BYTES),
        _num("dex_max_entries", max_entries, MAX_DEX_ENTRIES),
    )


def _utc_now() -> str:
    """RFC 3339 UTC timestamp (``Z`` suffix) for SBOM consumers."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def fingerprint_dex(
    apk: Path,
    *,
    cfg: C.Config | dict | None = None,
    max_entry_bytes: int | None = None,
    max_total_bytes: int | None = None,
    max_entries: int | None = None,
) -> tuple[list[dict], dict]:
    """Identify libraries inside an APK's DEX files by string signature.

    Returns ``(dependencies, coverage)``.  Each dependency carries the same
    shape the SCA stage produces (fileName/group/artifact/version/sha1/
    identifiers) plus ``source="dex-fingerprint"`` so consumers can tell
    apart archive-derived inventory from bytecode marker evidence.  SHA-1 is
    empty: a DEX marker identifies a library inside a merged bytecode blob,
    not a standalone file.  ``coverage`` records how much was scanned and
    whether any cap truncated the scan, so an incomplete fingerprint is never
    presented as a complete one.

    Memory safety: the APK's zip metadata is untrusted, so the caps are
    enforced on the bytes actually decompressed (each entry is read with a
    hard byte ceiling, never by trusting the declared ``file_size``), and an
    entry that fails to decompress (unsupported compression, encryption,
    corrupt deflate stream) is skipped with a truthful ``coverage`` reason
    instead of aborting the scan.  Scan bounds resolve in order: explicit
    keyword argument, else ``sbom.dex_max_*`` config, else module default.
    """
    max_entry_bytes, max_total_bytes, max_entries = _dex_bounds(
        cfg, max_entry_bytes, max_total_bytes, max_entries,
    )
    deps: list[dict] = []
    coverage = {"entries_scanned": 0, "bytes_scanned": 0, "truncated": False,
                "reason": ""}
    issues: list[str] = []
    try:
        with zipfile.ZipFile(apk) as z:
            dex_names = sorted(n for n in z.namelist() if n.endswith(".dex"))
            total = 0
            for name in dex_names:
                if coverage["entries_scanned"] >= max_entries:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {max_entries} dex entries")
                    break
                # Read at most one byte past the entry cap: a decompression
                # bomb cannot allocate more than the ceiling before it is
                # detected, and an entry that fails to open or decompress
                # (unsupported compression, encryption, corrupt stream) is
                # skipped rather than aborting the scan.
                try:
                    with z.open(name) as fh:
                        data = fh.read(max_entry_bytes + 1)
                except Exception as exc:
                    coverage["truncated"] = True
                    issues.append(C.redact(
                        f"skipped {name}: unreadable dex entry ({type(exc).__name__})"
                    ))
                    continue
                if len(data) > max_entry_bytes:
                    coverage["truncated"] = True
                    issues.append(C.redact(
                        f"skipped {name}: decompresses past {max_entry_bytes} byte entry cap"
                    ))
                    continue
                if total + len(data) > max_total_bytes:
                    coverage["truncated"] = True
                    issues.append(
                        f"stopped after {total} bytes: {max_total_bytes} byte total cap"
                    )
                    break
                total += len(data)
                coverage["entries_scanned"] += 1
                coverage["bytes_scanned"] = total
                for sig in DEX_SIGNATURES:
                    if sig["marker"] not in data:
                        continue
                    version = ""
                    version_re = sig.get("version_re")
                    if version_re:
                        m = re.search(version_re, data)
                        if m:
                            version = m.group(1).decode("ascii", errors="replace")
                    deps.append(_marker_dependency(sig, version))
    except (zipfile.BadZipFile, OSError) as exc:
        coverage["truncated"] = True
        coverage["reason"] = C.redact(f"cannot read DEX entries: {exc}")
        return [], coverage

    if coverage["truncated"]:
        coverage["reason"] = "; ".join(issues)
    else:
        coverage["reason"] = (f"completed: {coverage['entries_scanned']} dex file(s), "
                              f"{coverage['bytes_scanned']} bytes")
    deps = dedupe_dependencies(deps)
    return deps, coverage


def _marker_dependency(sig: dict[str, Any], version: str) -> dict:
    group = str(sig.get("group") or "")
    artifact = str(sig.get("artifact") or sig["name"])
    file_name = f"{C.slugify(artifact)}-{version}.dex" if version else f"{C.slugify(artifact)}.dex"
    identifiers: list[str] = []
    if group and artifact:
        identifiers.append(
            f"pkg:maven/{group}/{artifact}@{version}" if version
            else f"pkg:maven/{group}/{artifact}"
        )
    return {
        "fileName": file_name,
        "group": group,
        "artifact": artifact,
        "version": version,
        "sha1": "",
        "identifiers": identifiers,
        "source": "dex-fingerprint",
    }


def _dependency_key(dep: dict) -> tuple[str, str]:
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    file_name = str(dep.get("fileName") or "").strip()
    source = str(dep.get("source") or "").strip()
    if group and artifact:
        # Version is deliberately excluded from the key: a versioned archive
        # entry and a versionless DEX marker for the same coordinates are the
        # same library and must merge (dedupe_dependencies decides when two
        # *known* versions are genuinely different components).
        return ("maven", f"{group}:{artifact}")
    if source in ("ios-framework", "cocoapods", "swift-package-manager") and artifact:
        return ("ios", artifact.lower())
    if file_name:
        return ("file", file_name)
    return ("name", artifact or file_name or "unknown")


def _merge_dependency(kept: dict, dep: dict) -> None:
    """Merge ``dep`` into ``kept`` without discarding known coordinates or hashes."""
    kept_version = str(kept.get("version") or "").strip()
    incoming_version = str(dep.get("version") or "").strip()
    if not kept_version and incoming_version:
        kept["version"] = incoming_version
        kept_version = incoming_version

    if not str(kept.get("sha1") or "").strip() and str(dep.get("sha1") or "").strip():
        kept["sha1"] = dep["sha1"]

    kept_source = str(kept.get("source") or "").strip()
    incoming_source = str(dep.get("source") or "").strip()
    if kept_source == "dex-fingerprint" and incoming_source != "dex-fingerprint":
        if dep.get("fileName"):
            kept["fileName"] = dep["fileName"]
        if incoming_source:
            kept["source"] = incoming_source
        elif str(dep.get("sha1") or "").strip():
            kept.pop("source", None)
    elif kept_source == "ios-framework" and incoming_source in ("cocoapods", "swift-package-manager"):
        kept["source"] = incoming_source

    merged_ids: list[str] = []
    for src_ids in (kept.get("identifiers") or [], dep.get("identifiers") or []):
        if not isinstance(src_ids, list):
            continue
        for ident in src_ids:
            text = str(ident).strip()
            if text and text not in merged_ids:
                merged_ids.append(text)
    group = str(kept.get("group") or dep.get("group") or "").strip()
    artifact = str(kept.get("artifact") or dep.get("artifact") or "").strip()
    if group and artifact and kept_version:
        bare_purl = f"pkg:maven/{group}/{artifact}"
        versioned_purl = f"{bare_purl}@{kept_version}"
        if versioned_purl not in merged_ids:
            merged_ids.append(versioned_purl)
        merged_ids = [i for i in merged_ids if i != bare_purl]
    elif not group and merged_ids:
        # Prefer authoritative package-manager PURLs (cocoapods/swift) over generic bundle IDs.
        def _purl_priority(p: str) -> int:
            if p.startswith(("pkg:cocoapods/", "pkg:swift/")):
                return 0
            if p.startswith("pkg:generic/"):
                return 2
            return 1
        merged_ids.sort(key=_purl_priority)
    if merged_ids:
        kept["identifiers"] = merged_ids


def dedupe_dependencies(dependencies: list[dict]) -> list[dict]:
    """Collapse duplicate inventory entries into one component per library.

    A DEX marker and an extracted jar can both describe the same library, so
    duplicates merge: an unknown version is filled in from whichever source
    knows it.  Two entries that both carry a *concrete* version stay separate
    when those versions differ, because an APK can genuinely bundle two
    versions of one library and an SBOM must not hide either one.
    """
    out: list[dict] = []
    by_key: dict[tuple[str, str], list[int]] = {}
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        key = _dependency_key(dep)
        incoming_version = str(dep.get("version") or "").strip()
        merged = False
        for pos in by_key.get(key, []):
            kept = out[pos]
            kept_version = str(kept.get("version") or "").strip()
            if kept_version and incoming_version and kept_version != incoming_version:
                continue  # genuinely different versions: separate components
            _merge_dependency(kept, dep)
            merged = True
            break
        if not merged:
            by_key.setdefault(key, []).append(len(out))
            out.append(copy.deepcopy(dep))
    return out


_CVE_CONF_RANK = {"confirmed": 3, "likely": 2, "potential": 1}


def _advisory_keys(f: dict) -> list[str]:
    """Return normalized uppercase advisory identifiers for deduplication."""
    keys: list[str] = []
    for field in ("cve", "advisory_id", "osv_id"):
        val = str(f.get(field) or "").strip().upper()
        if val and val not in keys:
            keys.append(val)
    for alias in (f.get("aliases") or []):
        if isinstance(alias, str):
            val = alias.strip().upper()
            if val and val not in keys:
                keys.append(val)
    return keys


def _norm_dep_name(f: dict) -> str:
    dep = str(f.get("dependency") or "").strip()
    if not dep:
        return ""
    if "/" in dep or "\\" in dep:
        return Path(dep.replace("\\", "/")).name.lower()
    return dep.lower()


def _finding_sources(f: dict) -> list[str]:
    out: list[str] = []
    raw_sources = f.get("sources")
    if isinstance(raw_sources, (list, tuple, set)):
        for s in raw_sources:
            text = str(s or "").strip()
            if text and text not in out:
                out.append(text)
    raw_src = str(f.get("source") or "").strip()
    if raw_src:
        for part in raw_src.split("+"):
            part = part.strip()
            if part and part not in out:
                out.append(part)
    return out


def _merge_cve_finding(kept: dict, dup: dict) -> None:
    """Merge a duplicate advisory report into the kept finding, worst-case wins.

    Severity, confidence and CVSS keep the strongest observation, and
    identifiers (aliases, CWEs, references) and engine provenance are unioned,
    so merging can never silently lower severity or lose source attribution.
    """
    kept_sev = str(kept.get("severity") or "").lower()
    dup_sev = str(dup.get("severity") or "").lower()
    if C.SEV_ORDER.get(dup_sev, 0) > C.SEV_ORDER.get(kept_sev, 0):
        kept["severity"] = dup_sev
    if not str(kept.get("version") or "").strip() and str(dup.get("version") or "").strip():
        kept["version"] = dup["version"]
    try:
        if float(dup.get("cvss") or 0) > float(kept.get("cvss") or 0):
            kept["cvss"] = dup["cvss"]
    except (TypeError, ValueError):
        pass
    kept_conf = str(kept.get("confidence") or "").lower()
    dup_conf = str(dup.get("confidence") or "").lower()
    if _CVE_CONF_RANK.get(dup_conf, 0) > _CVE_CONF_RANK.get(kept_conf, 0):
        kept["confidence"] = dup["confidence"]
    if not str(kept.get("evidence") or "").strip() and str(dup.get("evidence") or "").strip():
        kept["evidence"] = dup["evidence"]
    if not str(kept.get("osv_id") or "").strip() and str(dup.get("osv_id") or "").strip():
        kept["osv_id"] = dup["osv_id"]
    kept_cve = str(kept.get("cve") or "").strip()
    dup_cve = str(dup.get("cve") or "").strip()
    if dup_cve.upper().startswith("CVE-") and not kept_cve.upper().startswith("CVE-"):
        kept["cve"] = dup_cve

    kept_rule = str(kept.get("rule_id") or "").strip()
    dup_rule = str(dup.get("rule_id") or "").strip()
    also = [str(a).strip() for a in (kept.get("also_reported_as") or []) if str(a).strip()]
    if dup_rule == "SCA-CVE" and kept_rule and kept_rule != "SCA-CVE":
        if kept_rule not in also:
            also.append(kept_rule)
        kept["rule_id"] = "SCA-CVE"
    elif dup_rule and kept_rule and dup_rule != kept_rule and dup_rule not in also:
        also.append(dup_rule)
    for a in (dup.get("also_reported_as") or []):
        text = str(a).strip()
        if text and text != kept.get("rule_id") and text not in also:
            also.append(text)
    if also:
        kept["also_reported_as"] = sorted(set(also))

    merged_sources = sorted(set(_finding_sources(kept)) | set(_finding_sources(dup)))
    if merged_sources:
        kept["source"] = "+".join(merged_sources)
        if len(merged_sources) > 1 or isinstance(kept.get("sources"), list) or isinstance(dup.get("sources"), list):
            kept["sources"] = merged_sources

    for field in ("aliases", "cwes", "references"):
        dup_vals = dup.get(field)
        if not isinstance(dup_vals, list):
            continue
        kept_vals = kept.get(field)
        if not isinstance(kept_vals, list):
            kept_vals = []
            kept[field] = kept_vals
        for v in dup_vals:
            if v not in kept_vals:
                kept_vals.append(v)


def dedupe_cves(findings: list[dict]) -> list[dict]:
    """Collapse duplicate known-vulnerability findings, merging worst case.

    Two engines can report the same advisory for the same component (for
    example dependency-check and OSV).  Matching checks all advisory ids
    (``cve``, ``advisory_id``, ``osv_id``, ``aliases``) paired with the
    normalized dependency name and version; a report whose component version
    is unknown merges into the versioned report of the same advisory +
    component, and duplicate evidence is unioned rather than discarded (see
    ``_merge_cve_finding``).  Findings without an advisory id are never
    deduped this way.  Order is preserved, so the result is deterministic.
    """
    out: list[dict] = []
    by_component: dict[tuple[str, str], list[int]] = {}
    exact: dict[tuple[str, str, str], int] = {}

    def _index_finding(idx: int, item: dict, dep_norm: str) -> None:
        ver = str(item.get("version") or "").strip()
        for adv in _advisory_keys(item):
            ck = (adv, dep_norm)
            bucket = by_component.setdefault(ck, [])
            if idx not in bucket:
                bucket.append(idx)
            if ver:
                exact[ck + (ver,)] = idx

    for f in findings:
        if not isinstance(f, dict):
            continue
        adv_keys = _advisory_keys(f)
        if not adv_keys:
            out.append(copy.deepcopy(f))
            continue
        dep = _norm_dep_name(f)
        version = str(f.get("version") or "").strip()
        pos = None
        if version:
            for adv in adv_keys:
                pos = exact.get((adv, dep, version))
                if pos is not None:
                    break
            if pos is None:
                # A versioned report merges into a versionless report of the
                # same component (which then inherits the version), but never
                # into a report of a *different* known version.
                for adv in adv_keys:
                    for candidate in by_component.get((adv, dep), []):
                        if not str(out[candidate].get("version") or "").strip():
                            pos = candidate
                            break
                    if pos is not None:
                        break
        else:
            # An unknown-version report matches any versionless report, and
            # merges into a versioned one only when exactly one version has
            # been reported: with several versions in play the advisory cannot
            # be attributed to any of them, so it stays separate.
            seen_cands: list[int] = []
            for adv in adv_keys:
                for idx in by_component.get((adv, dep), []):
                    if idx not in seen_cands:
                        seen_cands.append(idx)
            versioned = [
                i for i in seen_cands
                if str(out[i].get("version") or "").strip()
            ]
            if len(versioned) == 1:
                pos = versioned[0]
            elif not versioned and seen_cands:
                pos = seen_cands[0]
        if pos is not None:
            _merge_cve_finding(out[pos], f)
            _index_finding(pos, out[pos], dep)
            continue
        out.append(copy.deepcopy(f))
        _index_finding(len(out) - 1, out[-1], dep)
    return out


def _encode_purl_part(value: str) -> str:
    return urllib.parse.quote(value, safe=".-_~")


def _purl_for(dep: dict) -> str:
    """Return a whitespace-free package-url for one inventory entry, or '' when impossible."""
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    if group and artifact:
        base = f"pkg:maven/{_encode_purl_part(group)}/{_encode_purl_part(artifact)}"
        if version:
            return f"{base}@{_encode_purl_part(version)}"
    for ident in dep.get("identifiers") or []:
        text = re.sub(r"\s+", "%20", str(ident).strip())
        if text.startswith("pkg:"):
            return text
    if group and artifact:
        return f"pkg:maven/{_encode_purl_part(group)}/{_encode_purl_part(artifact)}"
    file_name = str(dep.get("fileName") or "").strip()
    if file_name:
        return f"pkg:generic/{_encode_purl_part(C.slugify(file_name))}"
    return ""


def _bom_ref_for(dep: dict, purl: str) -> str:
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    if group and artifact:
        ref = f"pkg:maven/{group}/{artifact}" + (f"@{version}" if version else "")
    elif purl:
        ref = purl
    else:
        ref = f"secaudit:dep:{C.slugify(str(dep.get('fileName') or artifact or 'unknown'))}"
    return ref


def _sha1_hash_content(dep: dict) -> dict | None:
    sha1 = str(dep.get("sha1") or "").strip().lower()
    if sha1 and re.fullmatch(r"[0-9a-f]{40}", sha1):
        return {"alg": "SHA-1", "content": sha1}
    return None


def _cdx_component(dep: dict) -> dict:
    """Build one CycloneDX component from an inventory entry."""
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    version = str(dep.get("version") or "").strip()
    file_name = str(dep.get("fileName") or "").strip()
    name = artifact or file_name or "unknown"
    purl = _purl_for(dep)
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": _bom_ref_for(dep, purl),
        "name": name,
    }
    if group:
        component["group"] = group
    if version:
        component["version"] = version
    if purl:
        component["purl"] = purl
    hashes = _sha1_hash_content(dep)
    if hashes:
        component["hashes"] = [hashes]
    source = str(dep.get("source") or "").strip()
    properties: list[dict[str, str]] = []
    if source:
        properties.append({"name": "secaudit:origin", "value": source})
    if file_name and file_name != name:
        # Provenance: which extracted archive (or dex blob) proved the component.
        properties.append({"name": "secaudit:fileName", "value": file_name})
    if properties:
        component["properties"] = properties
    return component


def build_cyclonedx(
    dependencies: list[dict],
    *,
    name: str = "",
    version: str = "",
    apk_sha256: str = "",
    timestamp: str | None = None,
    serial_number: str | None = None,
) -> dict:
    """Serialize the dependency inventory as a CycloneDX 1.5 document.

    The audited application itself is the BOM's ``metadata.component`` with
    its APK SHA-256; every inventory entry becomes a library component.
    ``serial_number`` may be supplied for reproducibility in tests; production
    callers get a fresh RFC-4122 UUID per generation.
    """
    components = [_cdx_component(d) for d in dependencies if isinstance(d, dict)]

    # bom-ref values must be unique within a BOM; disambiguate deterministically.
    seen_refs: dict[str, int] = {}
    for component in components:
        ref = component["bom-ref"]
        if ref in seen_refs:
            seen_refs[ref] += 1
            component["bom-ref"] = f"{ref}#{seen_refs[ref]}"
        else:
            seen_refs[ref] = 1

    app_component: dict[str, Any] = {
        "type": "application",
        "bom-ref": "secaudit:application",
        "name": name or "unknown",
    }
    if version:
        app_component["version"] = version
    if apk_sha256 and re.fullmatch(r"[0-9a-f]{64}", apk_sha256.lower()):
        app_component["hashes"] = [{"alg": "SHA-256", "content": apk_sha256.lower()}]

    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": CDX_SPEC_VERSION,
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            # RFC 3339 UTC: SBOM consumers validate `metadata.timestamp`
            # against the CycloneDX date-time format.
            "timestamp": timestamp or _utc_now(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "SecAudit",
                        "version": C.package_version(),
                    }
                ]
            },
            "component": app_component,
        },
    }
    if components:
        doc["components"] = components
    return doc


def _spdx_ref_id(index: int, dep: dict) -> str:
    """Deterministic, schema-valid SPDXRef id (letters, digits, dot, dash)."""
    base = dep.get("artifact") or dep.get("fileName") or "package"
    slug = re.sub(r"[^A-Za-z0-9.-]+", "-", str(base)).strip("-") or "package"
    return f"SPDXRef-Package-{index}-{slug[:48]}"


def build_spdx(
    dependencies: list[dict],
    *,
    name: str = "",
    version: str = "",
    apk_sha256: str = "",
    created: str | None = None,
    document_namespace: str | None = None,
) -> dict:
    """Serialize the dependency inventory as an SPDX 2.3 JSON document.

    SPDX requires every package to carry a download location and license
    fields; unknown values are expressed with the specification's
    ``NOASSERTION`` convention rather than invented.  ``document_namespace``
    may be supplied for reproducibility in tests.
    """
    created_at = created or _utc_now()
    # SPDX requires the namespace to uniquely identify the document.  With an
    # APK hash the identity is content-based; without one (an APK whose
    # inventory was never built) a timestamp + random suffix keeps two
    # same-named apps from colliding.
    if apk_sha256:
        identity = apk_sha256[:16]
    else:
        identity = (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
                    + "-" + uuid.uuid4().hex[:12])
    namespace = document_namespace or (
        f"https://secaudit.local/sbom/{C.slugify(name or 'unknown')}/{identity}"
    )
    tool_creator = f"Tool: SecAudit-{C.package_version()}"

    root_ref = "SPDXRef-ROOT-PACKAGE"
    packages = [{
        "SPDXID": root_ref,
        "name": name or "unknown",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        **({"versionInfo": version} if version else {}),
    }]

    relationships: list[dict[str, str]] = [{
        "spdxElementId": "SPDXRef-DOCUMENT",
        "relatedSpdxElement": root_ref,
        "relationshipType": "DESCRIBES",
    }]

    component_index = 0
    for dep in dependencies:
        if not isinstance(dep, dict):
            continue
        component_index += 1
        ref = _spdx_ref_id(component_index, dep)
        dep_version = str(dep.get("version") or "").strip()
        package: dict[str, Any] = {
            "SPDXID": ref,
            "name": str(dep.get("artifact") or dep.get("fileName") or "unknown"),
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
            **({"versionInfo": dep_version} if dep_version else {}),
        }
        group = str(dep.get("group") or "").strip()
        if group:
            package["supplier"] = f"Organization: {group}"
        purl = _purl_for(dep)
        if purl:
            package["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]
        sha1 = str(dep.get("sha1") or "").strip().lower()
        if sha1 and re.fullmatch(r"[0-9a-f]{40}", sha1):
            package["checksums"] = [{"algorithm": "SHA1", "checksumValue": sha1}]
        source = str(dep.get("source") or "").strip()
        if source:
            package["sourceInfo"] = f"SecAudit inventory origin: {source}"
        packages.append(package)
        relationships.append({
            "spdxElementId": root_ref,
            "relatedSpdxElement": ref,
            "relationshipType": "CONTAINS",
        })

    return {
        "spdxVersion": SPDX_VERSION,
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name or "unknown",
        "documentNamespace": namespace,
        "creationInfo": {
            "created": created_at,
            "creators": [tool_creator],
        },
        "packages": packages,
        "relationships": relationships,
    }


_VALIDATOR_CACHE: dict[str, Any] = {}


def _validator_for(schema_path: Path):
    """Compile (and cache) a jsonschema validator for a vendored schema file.

    Format checking is enabled: the SBOM schemas constrain timestamps and
    other typed fields with ``format``, and a document that violates them
    would be rejected by strict downstream consumers even though plain
    validation passes.
    """
    key = str(schema_path)
    validator = _VALIDATOR_CACHE.get(key)
    if validator is None:
        schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
        validator_cls = jsonschema.validators.validator_for(schema)
        validator_cls.check_schema(schema)
        validator = validator_cls(schema, format_checker=jsonschema.FormatChecker())
        _VALIDATOR_CACHE[key] = validator
    return validator


def validate_cyclonedx(doc: Any) -> list[str]:
    """Validate a CycloneDX document against the vendored 1.5 schema."""
    errors = sorted(_validator_for(CDX_SCHEMA).iter_errors(doc),
                    key=lambda e: list(e.path))
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors]


def validate_spdx(doc: Any) -> list[str]:
    """Validate an SPDX document against the vendored 2.3 schema."""
    errors = sorted(_validator_for(SPDX_SCHEMA).iter_errors(doc),
                    key=lambda e: list(e.path))
    return [f"{'.'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors]


def _app_metadata(base: Path, apk: Path | None = None) -> dict:
    """Application name/version/SHA-256 from the inventory, with sane fallbacks.

    The SHA-256 is resolved the same way the SCA stage resolves it: the
    inventory hash when present, otherwise a direct hash of the APK bytes.
    Deriving it identically in both stages is what makes an SCA inventory
    usable when the inventory stage was skipped.
    """
    inv = C.read_json(base / "inventory.json") or {}
    if not isinstance(inv, dict):
        inv = {}
    badging = inv.get("badging") if isinstance(inv.get("badging"), dict) else {}
    lines = badging.get("lines") if isinstance(badging.get("lines"), dict) else {}
    firsts = badging.get("firsts") if isinstance(badging.get("firsts"), dict) else {}
    pkg_line = (lines.get("package") or [""])[0]
    m = re.search(r"versionName='([^']+)'", pkg_line)
    version = m.group(1) if m else ""
    if not version:
        # aapt keeps versionName on the package line; the badging "firsts"
        # map is the structured fallback when the line shape differs.
        version = str(firsts.get("versionName") or "")
    if not version:
        # iOS inventory stores CFBundleShortVersionString / CFBundleVersion here.
        version = str(inv.get("version_name") or inv.get("version") or "")
    sha256 = str(inv.get("sha256") or "")
    if not sha256 and apk is not None:
        try:
            sha256 = C.sha256_file(apk)
        except OSError:
            sha256 = ""
    return {
        "name": str(inv.get("package") or base.name or "unknown"),
        "version": version,
        "sha256": sha256,
    }


def _no_fingerprint_coverage(reason: str, *, truncated: bool = False) -> dict[str, Any]:
    """Coverage record for a scan that did not run (same shape as a real one).

    ``truncated`` marks a scan that was attempted but did not complete (as
    opposed to one deliberately skipped or disabled), so the stage surfaces a
    warning for incomplete inventory.
    """
    return {"performed": False, "entries_scanned": 0, "bytes_scanned": 0,
            "truncated": truncated, "reason": reason}


_IOS_FW_PLIST_RE = re.compile(
    r"^Payload/[^/]+\.app/Frameworks/([^/]+\.framework)/Info\.plist$"
)
_POD_ENTRY_RE = re.compile(
    r"""^\s{1,4}-\s+["']?([^"'\s(:]+)(?:/[^"'\s(:]+)?["']?\s*\(([^()\s=<>~!]+)\)["']?:?\s*$"""
)


def _swift_purl(identity: str, location: str, version: str) -> str:
    slug = C.slugify(identity or "swift-package")
    ns_parts: list[str] = []
    pkg_name = slug
    if location:
        parsed = urllib.parse.urlsplit(location)
        host = (parsed.hostname or "").strip().lower()
        path_parts = [p for p in parsed.path.split("/") if p]
        if path_parts and path_parts[-1].endswith(".git"):
            path_parts[-1] = path_parts[-1][:-4]
        if host and len(path_parts) >= 2:
            ns_parts = [host, *path_parts[:-1]]
            pkg_name = path_parts[-1]
        elif path_parts:
            pkg_name = path_parts[-1]
    enc_name = _encode_purl_part(pkg_name)
    if ns_parts:
        enc_ns = "/".join(_encode_purl_part(p) for p in ns_parts)
        base = f"pkg:swift/{enc_ns}/{enc_name}"
    else:
        base = f"pkg:swift/{enc_name}"
    return f"{base}@{_encode_purl_part(version)}" if version else base


def _parse_podfile_lock(blob: bytes, rel_path: str) -> list[dict]:
    text = blob.decode("utf-8", errors="replace")
    deps: list[dict] = []
    seen_pods: set[tuple[str, str]] = set()
    in_pods = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not raw_line.startswith(" ") and stripped.endswith(":"):
            in_pods = stripped == "PODS:"
            continue
        if not in_pods:
            continue
        # Only parse top-level pod lines (`  - Name (1.2.3)`), skip nested transitive lines (`    - Dep`).
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent > 2:
            continue
        m = _POD_ENTRY_RE.match(raw_line)
        if not m:
            continue
        pod_name = m.group(1).strip()
        version = m.group(2).strip()
        key = (pod_name, version)
        if not pod_name or key in seen_pods:
            continue
        seen_pods.add(key)
        purl = (
            f"pkg:cocoapods/{_encode_purl_part(pod_name)}@{_encode_purl_part(version)}"
            if version
            else f"pkg:cocoapods/{_encode_purl_part(pod_name)}"
        )
        deps.append({
            "fileName": rel_path,
            "group": "",
            "artifact": pod_name,
            "version": version,
            "sha1": "",
            "identifiers": [purl],
            "source": "cocoapods",
        })
    return deps


def _parse_package_resolved(blob: bytes, rel_path: str) -> list[dict]:
    try:
        doc = json.loads(blob.decode("utf-8", errors="replace"))
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    raw_pins = doc.get("pins")
    if not isinstance(raw_pins, list) and isinstance(doc.get("object"), dict):
        raw_pins = doc["object"].get("pins")
    if not isinstance(raw_pins, list):
        return []
    deps: list[dict] = []
    for pin in raw_pins:
        if not isinstance(pin, dict):
            continue
        state = pin.get("state") if isinstance(pin.get("state"), dict) else {}
        identity = str(pin.get("identity") or pin.get("package") or "").strip()
        location = str(pin.get("location") or pin.get("repositoryURL") or "").strip()
        version = str(state.get("version") or "").strip()
        if not version:
            rev = str(state.get("revision") or "").strip()
            if rev:
                version = rev[:12]
        if not identity and location:
            identity = Path(location.rstrip("/")).stem
        if not identity:
            continue
        purl = _swift_purl(identity, location, version)
        deps.append({
            "fileName": rel_path,
            "group": "",
            "artifact": identity,
            "version": version,
            "sha1": "",
            "identifiers": [purl],
            "source": "swift-package-manager",
        })
    return deps


def _read_zip_bounded(zf: zipfile.ZipFile, info: zipfile.ZipInfo, cap: int) -> bytes:
    if info.file_size > cap:
        raise ValueError(f"ZIP entry {info.filename!r} exceeds cap ({info.file_size} > {cap})")
    with zf.open(info, "r") as fh:
        data = fh.read(cap + 1)
    if len(data) > cap:
        raise ValueError(f"ZIP entry {info.filename!r} expanded past {cap} bytes")
    return data


def fingerprint_ipa(
    ipa_path: Path,
    cfg: C.Config | dict | None = None,
    *,
    max_entries: int | None = None,
    max_entry_bytes: int | None = None,
    max_total_bytes: int | None = None,
) -> tuple[list[dict], dict[str, Any]]:
    """Inspect bundled iOS frameworks and CocoaPods/SPM manifests inside an ``.ipa``.

    Extracts ``Frameworks/*.framework/Info.plist`` components (plus framework binary
    SHA-1 when within cap) and ``Podfile.lock`` / ``Manifest.lock`` / ``Package.resolved``
    entries under strict zip-bomb bounds.
    """
    import hashlib
    import plistlib
    from pathlib import PurePosixPath

    c = C.as_config(cfg) if cfg is not None else C.load_config()
    eff_entry_bytes, eff_total_bytes, eff_entries = _dex_bounds(
        c, max_entry_bytes, max_total_bytes, max_entries
    )

    coverage: dict[str, Any] = {
        "performed": True,
        "entries_scanned": 0,
        "bytes_scanned": 0,
        "truncated": False,
        "reason": "",
    }
    deps: list[dict] = []
    issues: list[str] = []

    try:
        with zipfile.ZipFile(ipa_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > 50_000:
                coverage["truncated"] = True
                coverage["reason"] = f"IPA entry count {len(infos)} exceeds 50000 cap"
                return [], coverage
            by_name: dict[str, zipfile.ZipInfo] = {}
            app_prefix = ""
            for zi in infos:
                norm = zi.filename.replace("\\", "/").lstrip("/")
                if ".." in PurePosixPath(norm).parts:
                    continue
                by_name[norm] = zi
            plist_cands = sorted(
                n for n in by_name
                if n.startswith("Payload/") and n.endswith(".app/Info.plist") and n.count("/") == 2
            )
            if plist_cands:
                app_prefix = plist_cands[0][: -len("Info.plist")]

            fw_plists = sorted(
                (n, by_name[n]) for n in by_name
                if _IOS_FW_PLIST_RE.match(n) and not by_name[n].is_dir()
            )
            podfiles = sorted(
                (n, by_name[n]) for n in by_name
                if (not app_prefix or n.startswith(app_prefix))
                and Path(n).name in ("Podfile.lock", "Manifest.lock")
                and not by_name[n].is_dir()
            )
            spm_files = sorted(
                (n, by_name[n]) for n in by_name
                if (not app_prefix or n.startswith(app_prefix))
                and Path(n).name == "Package.resolved"
                and not by_name[n].is_dir()
            )

            total_bytes = 0
            scanned = 0
            for norm, info in podfiles + spm_files + fw_plists:
                if scanned >= eff_entries:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_entries} entries")
                    break
                if total_bytes >= eff_total_bytes:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_total_bytes} bytes cap")
                    break
                cap = min(eff_entry_bytes, 2 * 1024 * 1024, max(0, eff_total_bytes - total_bytes))
                if cap <= 0:
                    coverage["truncated"] = True
                    issues.append(f"stopped after {eff_total_bytes} bytes cap")
                    break
                try:
                    blob = _read_zip_bounded(zf, info, cap)
                except ValueError as exc:
                    coverage["truncated"] = True
                    issues.append(C.redact(str(exc)))
                    continue
                total_bytes += len(blob)
                scanned += 1
                coverage["entries_scanned"] = scanned
                coverage["bytes_scanned"] = total_bytes

                rel = norm[len(app_prefix):] if app_prefix and norm.startswith(app_prefix) else norm
                fname = Path(norm).name
                if fname in ("Podfile.lock", "Manifest.lock"):
                    deps.extend(_parse_podfile_lock(blob, rel))
                    continue
                if fname == "Package.resolved":
                    deps.extend(_parse_package_resolved(blob, rel))
                    continue

                m_fw = _IOS_FW_PLIST_RE.match(norm)
                if not m_fw:
                    continue
                try:
                    plist = plistlib.loads(blob)
                except Exception:
                    continue
                if not isinstance(plist, dict):
                    continue
                fw_dir = m_fw.group(1)
                fw_stem = fw_dir[: -len(".framework")]
                bundle_id = str(plist.get("CFBundleIdentifier") or "").strip()
                artifact = str(plist.get("CFBundleName") or plist.get("CFBundleExecutable") or fw_stem).strip()
                version = str(
                    plist.get("CFBundleShortVersionString") or plist.get("CFBundleVersion") or ""
                ).strip()
                exe_name = str(plist.get("CFBundleExecutable") or fw_stem).strip()
                sha1 = ""
                if exe_name and "/" not in exe_name and "\\" not in exe_name and ".." not in PurePosixPath(exe_name).parts:
                    bin_name = f"{norm[:-len('Info.plist')]}{exe_name}"
                    bin_zi = by_name.get(bin_name)
                    if bin_zi is not None and not bin_zi.is_dir():
                        rem = min(eff_entry_bytes, max(0, eff_total_bytes - total_bytes))
                        if rem > 0 and bin_zi.file_size <= rem:
                            try:
                                bin_blob = _read_zip_bounded(zf, bin_zi, rem)
                                sha1 = hashlib.sha1(bin_blob).hexdigest()
                                total_bytes += len(bin_blob)
                                coverage["bytes_scanned"] = total_bytes
                            except ValueError:
                                pass
                if bundle_id.startswith("org.cocoapods."):
                    base_purl = f"pkg:cocoapods/{_encode_purl_part(fw_stem)}"
                else:
                    base_purl = f"pkg:generic/{_encode_purl_part(bundle_id or fw_stem)}"
                purl = f"{base_purl}@{_encode_purl_part(version)}" if version else base_purl
                deps.append({
                    "fileName": rel,
                    "group": "",
                    "artifact": artifact,
                    "version": version,
                    "sha1": sha1,
                    "identifiers": [purl],
                    "source": "ios-framework",
                })
    except (zipfile.BadZipFile, OSError) as exc:
        coverage["truncated"] = True
        coverage["reason"] = C.redact(f"cannot read IPA entries: {exc}")
        return [], coverage

    if coverage["truncated"]:
        coverage["reason"] = "; ".join(issues)
    else:
        coverage["reason"] = (
            f"completed: {coverage['entries_scanned']} iOS metadata file(s), "
            f"{coverage['bytes_scanned']} bytes"
        )
    deps = dedupe_dependencies(deps)
    return deps, coverage


def export_sbom(apk: Path, cfg: C.Config | dict | None = None,
                workdir: Path | str | None = None) -> dict:
    """Build, validate, and write this app's SBOM documents.

    Dependencies come from the SCA stage's inventory (``sca.json``) plus DEX
    fingerprinting (Android) or bundled framework/CocoaPods/SPM inspection
    (iOS ``.ipa``).  An SCA inventory is only
    used when it was produced for *this* APK: the stage records the APK
    SHA-256 it scanned, and a stale or foreign inventory would otherwise
    attribute another build's dependencies to this app.

    Every document is built from redacted inputs, validated against the
    official vendored schema, and only then written; a validation failure
    raises ``SbomValidationError`` so the caller records an honest stage
    failure instead of persisting a malformed artefact.
    """
    c = C.as_config(cfg)
    if not _cfg_flag(c, "enabled", True):
        raise C.StageUnavailable("SBOM export disabled by config")
    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise FileNotFoundError(f"target APK not found: {apk}")
    write_spdx = _cfg_flag(c, "spdx", True)
    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    meta = _app_metadata(base, apk=apk_path)
    inv_doc = C.read_json(base / "inventory.json") or {}
    is_ios = apk_path.suffix.lower() == ".ipa" or (
        isinstance(inv_doc, dict) and str(inv_doc.get("platform") or "").lower() == "ios"
    )

    dependencies: list[dict] = []
    sca_ran = False
    sca_fp_cov: dict | None = None
    sca = C.read_json(base / "sca.json")
    if isinstance(sca, dict):
        deps = sca.get("dependencies")
        if isinstance(deps, list):
            recorded_sha = str(sca.get("apk_sha256") or "").strip().lower()
            app_sha = str(meta.get("sha256") or "").strip().lower()
            if recorded_sha and app_sha and recorded_sha == app_sha:
                dependencies = [d for d in deps if isinstance(d, dict)]
                sca_ran = True
                raw_cov = sca.get("dex_fingerprint_coverage")
                if isinstance(raw_cov, dict):
                    sca_fp_cov = raw_cov
            elif deps:
                C.warn(
                    f"sbom: sca.json inventory is not tied to this APK "
                    f"(recorded sha256 {recorded_sha or 'missing'}, app {app_sha or 'missing'}); "
                    f"excluding {len(deps)} inventoried entr(y/ies) from the SCA stage"
                )

    fingerprinting_coverage: dict[str, Any] = _no_fingerprint_coverage(
        "disabled by config")
    if is_ios:
        if _cfg_flag(c, "include_dex_fingerprints", True):
            try:
                fingerprints, fingerprinting_coverage = fingerprint_ipa(apk_path, cfg=c)
                fingerprinting_coverage["performed"] = True
                dependencies = dedupe_dependencies(dependencies + fingerprints)
            except Exception as exc:
                fingerprinting_coverage = _no_fingerprint_coverage(
                    C.redact(f"iOS framework fingerprinting failed: {type(exc).__name__}"),
                    truncated=True,
                )
    elif _cfg_flag(c, "include_dex_fingerprints", True):
        if sca_ran and any(
                str(d.get("source") or "") == "dex-fingerprint"
                for d in dependencies):
            # The SCA stage already fingerprinted this APK's DEX files and
            # its inventory carried the results: re-decompressing every
            # classes*.dex entry here would only duplicate that work, while
            # preserving any truncation flag recorded by SCA.
            if sca_fp_cov and sca_fp_cov.get("truncated"):
                reason = C.redact(str(sca_fp_cov.get("reason") or "SCA DEX scan truncated"))
                fingerprinting_coverage = _no_fingerprint_coverage(
                    f"reused incomplete dex fingerprints from SCA ({reason})",
                    truncated=True,
                )
            else:
                fingerprinting_coverage = _no_fingerprint_coverage(
                    "reused dex fingerprints from the SCA stage inventory")
        else:
            try:
                fingerprints, fingerprinting_coverage = fingerprint_dex(apk_path, cfg=c)
                fingerprinting_coverage["performed"] = True
                dependencies = dedupe_dependencies(dependencies + fingerprints)
            except Exception as exc:  # defensive: never abort SBOM for fingerprinting
                fingerprinting_coverage = _no_fingerprint_coverage(
                    C.redact(f"fingerprinting failed: {type(exc).__name__}"),
                    truncated=True,
                )

    # Redact before building: every string that reaches either document
    # (dependency metadata and the app name/version) passes the redaction
    # boundary first, so bom-ref values derive from redacted inputs and the
    # validated document is byte-for-byte the document that is written.
    dependencies = C.redact_data(dependencies)
    app_name = C.redact(str(meta["name"]))
    app_version = C.redact(str(meta["version"]))
    cdx_doc = build_cyclonedx(
        dependencies, name=app_name, version=app_version,
        apk_sha256=meta["sha256"],
    )
    spdx_doc = build_spdx(
        dependencies, name=app_name, version=app_version,
        apk_sha256=meta["sha256"],
    ) if write_spdx else None

    for label, doc, validator in (("CycloneDX", cdx_doc, validate_cyclonedx),
                                  ("SPDX", spdx_doc, validate_spdx)):
        if doc is None:
            continue
        errors = validator(doc)
        if errors:
            raise SbomValidationError(
                f"{label} SBOM failed schema validation: "
                + "; ".join(errors[:5])
                + (f" (+{len(errors) - 5} more)" if len(errors) > 5 else "")
            )

    out = {
        "components": len(dependencies),
        "cdx": str(base / CDX_FILENAME),
        "spdx": str(base / SPDX_FILENAME) if write_spdx else "",
        "sca_ran": sca_ran,
        "apk_sha256": meta["sha256"],
        "fingerprinting": fingerprinting_coverage,
    }

    C.write_json(base / CDX_FILENAME, cdx_doc)
    if spdx_doc is not None:
        C.write_json(base / SPDX_FILENAME, spdx_doc)
    else:
        (base / SPDX_FILENAME).unlink(missing_ok=True)
    return out