"""Native library (.so) analysis for ELF hardening and JNI exports."""
from __future__ import annotations

import re
from pathlib import Path

from . import common as C
from . import native as NAT
from . import rules_code as RC
from . import rules_manifest as RM

from .static_common import _cov_sink, _effective_cfg, _evidence_locations_cap



# Native libraries are neither decompiled nor covered by manifest rules; the
# read cap lives in the ELF parser so scanner and parser always agree.
_NATIVE_MAX_BYTES = NAT.NATIVE_MAX_BYTES

# Evidence entries recorded per (printable string run, rule): every distinct
# match is counted toward the finding's occurrences, but a single run carrying
# an unreasonable number of distinct matches records only the first fragments
# individually and the remainder as one aggregate entry, so a crafted blob
# cannot amplify scanner memory without bound.
_MAX_MATCH_ENTRIES_PER_STRING = 64


def _ascii_strings(data: bytes, min_len: int = 8) -> list[str]:
    """Printable ASCII runs, the same heuristic `strings(1)` applies."""
    return [m.group().decode("ascii", "replace")
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]


_THIRD_PARTY_RUNTIME_LIBS: tuple[tuple[str, str], ...] = (
    ("libc++_shared", "ndk-runtime"),
    ("libc++_static", "ndk-runtime"),
    ("libstdc++", "ndk-runtime"),
    ("libgnustl_shared", "ndk-runtime"),
    ("libflutter", "flutter"),
    ("libhermes", "react-native"),
    ("libreactnative", "react-native"),
    ("libreactnativejni", "react-native"),
    ("libfbjni", "react-native"),
    ("libfolly", "react-native"),
    ("libjsi", "react-native"),
    ("libyoga", "react-native"),
    ("libglog", "react-native"),
    ("libjsc", "react-native"),
    ("libmonodroid", "xamarin"),
    ("libmonosgen", "xamarin"),
    ("libxamarin", "xamarin"),
    ("libunity", "unity"),
    ("libil2cpp", "unity"),
    ("libconscrypt", "conscrypt"),
    ("libcronet", "chromium-cronet"),
    ("libsqlcipher", "sqlcipher"),
    ("libsqlite", "sqlite"),
    ("librealm", "realm"),
    ("libv8", "v8-runtime"),
    ("libcrypto", "openssl"),
    ("libssl", "openssl"),
)


def _classify_native_origin(filename: str, *, unity_present: bool = False) -> tuple[str, str]:
    """Classify known NDK/cross-platform runtime .so libraries as SDK origin."""
    lower = Path(str(filename or "")).name.lower()
    if lower == "libmain.so":
        return ("sdk", "unity") if unity_present else ("app", "")
    for prefix, sdk_pkg in _THIRD_PARTY_RUNTIME_LIBS:
        if (
            lower == f"{prefix}.so"
            or lower.startswith((f"{prefix}-", f"{prefix}."))
            or re.match(rf"^{re.escape(prefix)}\d*\.so$", lower)
            or re.match(rf"^{re.escape(prefix)}_(?:jni|openjdk_jni|shared|static|runtime|plugin|android)\.so$", lower)
        ):
            return "sdk", sdk_pkg
    return "app", ""


def _native_coverage_skeleton(libs_total: int, *, native_enabled: bool) -> dict:
    """Coverage block for the native scan, stated even when nothing was scanned."""
    return {
        "libraries_total": libs_total,
        "libraries_scanned": 0,
        "libraries_skipped_cap": 0,
        "libraries_read_errors": 0,
        "libraries_parse_errors": 0,
        "max_bytes": _NATIVE_MAX_BYTES,
        "elf_enabled": native_enabled,
        "elf_parsed": 0,
        "elf_non_elf": 0,
        "elf_unresolved_symbols": 0,
    }


def _record_zero_library_coverage(cov: dict, *, native_enabled: bool,
                                  marker: str, decode_failed: bool) -> None:
    """Record the native coverage statement for a scan that found no libraries.

    A failed apktool decode cannot prove the APK ships no native code, so that
    case is flagged ``libraries_unknown`` instead of claiming a zero count.
    """
    native_cov = _native_coverage_skeleton(0, native_enabled=native_enabled)
    native_cov[marker] = True
    if decode_failed:
        native_cov["libraries_unknown"] = True
        cov.setdefault("notes", []).append(
            "native scan could not confirm the bundled libraries because apktool decode failed"
        )
    cov["native_scan"] = native_cov


def scan_native(lib_dir: Path, cfg: C.Config | dict | None = None,
                *, coverage: dict | None = None,
                deadline: C.StageDeadline | None = None) -> list[RM.Finding]:
    """Scan bundled native libraries for ELF hardening, JNI exports, and literal indicators."""
    cov = _cov_sink(coverage)
    c = _effective_cfg(cfg)
    native_enabled = bool(c.get("native.enabled", True))
    if not lib_dir or not lib_dir.exists():
        # State the honest fact instead of leaving no trace: this APK bundled
        # no native library tree, so no native rule ran at all.
        if cov is not None:
            _record_zero_library_coverage(
                cov, native_enabled=native_enabled, marker="no_library_dir",
                decode_failed=bool(cov.get("decode") == "failed"),
            )
        return []
    libs: list[Path] = []
    # rglob itself cannot see into an unsearchable subtree (a chmod-000
    # directory yields no entries on every supported version - verified) —
    # a library inside one is invisible to discovery entirely, not merely
    # unrecorded.  Everything below is about entries rglob *does* yield.
    for p in lib_dir.rglob("*.so"):
        try:
            regular = p.is_file()
        except OSError:
            # A non-ignored stat error raises out of is_file() on every
            # supported version alike (3.11, 3.12 and 3.13 - verified
            # EACCES on all three through a symlink into an unsearchable
            # directory).  Treat the entry as present and let the
            # per-library stat below record the failure with its in-tree
            # path, so an unstatable library reaches read_errors instead
            # of crashing discovery.
            regular = True
        if regular:
            libs.append(p)
    libs.sort()
    if not libs:
        # A real but empty lib/ tree: the scan ran and found no libraries.
        if cov is not None:
            _record_zero_library_coverage(
                cov, native_enabled=native_enabled, marker="no_libraries",
                decode_failed=bool(cov.get("decode") == "failed"),
            )
        return []
    hits: dict[tuple[str, str, str], list[dict]] = {}
    skipped_cap: list[str] = []
    read_errors: list[str] = []
    parse_errors: list[str] = []
    non_elf_libraries: list[str] = []
    path_fallbacks: list[str] = []
    elf_parsed = 0
    elf_unresolved_symbols = 0
    deadline_interrupted = False
    libs_processed = 0
    present_names = {p.name.lower() for p in libs}
    unity_present = any(
        n in ("libunity.so", "libil2cpp.so") or n.startswith(("libunity-", "libil2cpp-"))
        for n in present_names
    )
    for lib in libs:
        # Between-units cancellation: a spent stage deadline leaves the
        # remaining libraries unscanned and recorded as such in coverage.
        if deadline is not None and deadline.expired():
            deadline_interrupted = True
            break
        # Resolve the in-tree label first (pure path arithmetic, no I/O) so every
        # error list below — stat, cap, read, parse — names the library the same
        # way and stays unambiguous across ABIs.
        try:
            rel = str(lib.relative_to(lib_dir.parent))
        except ValueError:
            # A path outside the lib tree (symlink or unusual layout): fall back
            # to the bare name so a library is never dropped from coverage.
            rel = lib.name
            path_fallbacks.append(rel)
        try:
            oversized = lib.stat().st_size > _NATIVE_MAX_BYTES
        except OSError:
            read_errors.append(rel)
            continue
        if oversized:
            C.warn(f"skipping {lib.name}: larger than {_NATIVE_MAX_BYTES} bytes")
            skipped_cap.append(rel)
            continue
        try:
            data = lib.read_bytes()
        except OSError:
            # Read before analysis so a library that cannot be read is never
            # counted as scanned and can never contribute findings.
            read_errors.append(rel)
            continue
        if native_enabled:
            # ELF analysis is isolated so a malformed/corrupt header is recorded
            # as a parse error without aborting literal scanning: the bytes are
            # still read and scanned for hardcoded secrets/endpoints even when
            # the ELF structure is unusable.
            try:
                elf_info = NAT.parse_elf(lib, max_bytes=_NATIVE_MAX_BYTES, root_dir=lib_dir)
                if elf_info is not None:
                    elf_parsed += 1
                    if elf_info.has_dynamic and not elf_info.symbols_resolved:
                        elf_unresolved_symbols += 1
                    for hit in NAT.evaluate_elf(elf_info):
                        n_origin, n_sdk = _classify_native_origin(lib.name, unity_present=unity_present)
                        hits.setdefault((hit["rule_id"], n_origin, n_sdk), []).append({
                            "lib": rel,
                            "string": hit["snippet"],
                            "abi": hit["abi"],
                            "detail": hit["detail"],
                            "facts": hit["facts"],
                        })
                else:
                    non_elf_libraries.append(rel)
            except Exception as exc:  # struct.error / ValueError etc. from a malformed ELF
                C.warn(f"skipping {lib.name}: failed to parse native library ({exc})")
                parse_errors.append(rel)
        n_origin, n_sdk = _classify_native_origin(lib.name, unity_present=unity_present)
        for s in _ascii_strings(data):
            for entry in RC.NATIVE_COMPILED:
                # Every distinct match inside one printable string run is its
                # own occurrence with its own evidence fragment; a fragment
                # repeated verbatim within the same run adds no distinct
                # evidence and is counted once.  The fragment is carried on the
                # hit only when the run matched more than once, so single-match
                # snippets keep rendering the full string.
                frags: list[str] = []
                seen_frags: set[str] = set()
                overflow = 0
                for m in entry["regex_c"].finditer(s):
                    frag = m.group(0)
                    if frag in seen_frags:
                        continue
                    seen_frags.add(frag)
                    if len(frags) < _MAX_MATCH_ENTRIES_PER_STRING:
                        frags.append(frag)
                    else:
                        overflow += 1
                if not frags:
                    continue
                for frag in frags:
                    hit = {"lib": rel, "string": s}
                    if len(frags) > 1:
                        hit["match"] = frag
                    hits.setdefault((entry["id"], n_origin, n_sdk), []).append(hit)
                if overflow:
                    # Remaining distinct matches are counted, not dropped;
                    # the aggregate entry renders the shared string.
                    hits.setdefault((entry["id"], n_origin, n_sdk), []).append(
                        {"lib": rel, "string": s, "count": overflow}
                    )
        libs_processed += 1
    if cov is not None:
        native_cov = _native_coverage_skeleton(len(libs), native_enabled=native_enabled)
        # Each library is exactly one of: cap-skipped, read-error, processed
        # (a parse-error library's bytes were still read and string-scanned),
        # or — only when the deadline stopped the loop — left unprocessed.
        # Counting the processed libs keeps ``libraries_scanned`` truthful on
        # an interrupted run instead of crediting libraries never opened.
        native_cov.update({
            "libraries_scanned": libs_processed,
            "libraries_skipped_cap": len(skipped_cap),
            "libraries_read_errors": len(read_errors),
            "libraries_parse_errors": len(parse_errors),
            "elf_parsed": elf_parsed,
            "elf_non_elf": len(non_elf_libraries),
            "elf_unresolved_symbols": elf_unresolved_symbols,
        })
        if deadline_interrupted:
            native_cov["libraries_unscanned_deadline"] = (
                len(libs) - libs_processed - len(skipped_cap) - len(read_errors))
            cov.setdefault("interrupted", (
                "stage deadline exceeded while scanning native libraries "
                f"({libs_processed}/{len(libs)} processed)"))
        if cov.get("decode") == "failed":
            native_cov["libraries_unknown"] = True
            cov.setdefault("notes", []).append(
                "native scan library count may be incomplete because apktool decode failed"
            )
        if skipped_cap:
            native_cov["skipped_libraries"] = skipped_cap
            cov.setdefault("notes", []).append(
                f"native scan skipped {len(skipped_cap)} library/libraries exceeding {_NATIVE_MAX_BYTES} bytes cap: {', '.join(skipped_cap)}"
            )
        if read_errors:
            native_cov["read_error_libraries"] = read_errors
            cov.setdefault("notes", []).append(
                f"native scan could not read {len(read_errors)} library/libraries: {', '.join(read_errors)}"
            )
        if parse_errors:
            native_cov["parse_error_libraries"] = parse_errors
            cov.setdefault("notes", []).append(
                f"native scan could not parse {len(parse_errors)} library/libraries "
                f"(ELF structure unsupported or malformed): {', '.join(parse_errors)}"
            )
        if non_elf_libraries:
            native_cov["non_elf_libraries"] = non_elf_libraries
            cov.setdefault("notes", []).append(
                f"native scan skipped ELF hardening on {len(non_elf_libraries)} non-ELF or truncated .so file(s): "
                f"{', '.join(non_elf_libraries)}"
            )
        if path_fallbacks:
            native_cov["path_fallback_libraries"] = path_fallbacks
            cov.setdefault("notes", []).append(
                f"native scan located {len(path_fallbacks)} library/libraries outside the lib tree "
                f"and reported them by bare name: {', '.join(path_fallbacks)}"
            )
        if elf_unresolved_symbols:
            cov.setdefault("notes", []).append(
                f"native scan could not resolve symbols for {elf_unresolved_symbols} ELF library/libraries; symbol-based hardening checks were skipped"
            )
        cov["native_scan"] = native_cov
    def _loc_text(ln: dict) -> str:
        # Literal-rule hits that matched more than once inside one string run
        # carry their matched fragment; render that instead of the shared
        # surrounding string so each location shows distinct evidence.
        return str(ln.get("match") or ln["string"])

    out: list[RM.Finding] = []
    for (rule_id, n_origin, n_sdk), locs in hits.items():
        rule = next((r for r in RC.NATIVE_RULES if r["id"] == rule_id), None)
        if rule is None:
            C.warn(f"skipping unknown native rule_id: {rule_id}")
            continue
        meta = RC.RULE_META.get(rule_id, {})
        libs_hit = sorted({ln["lib"] for ln in locs})
        first = C.redact(_loc_text(locs[0]))[:300]
        cap = _evidence_locations_cap(cfg=c)
        is_elf_rule = any("facts" in ln for ln in locs)
        if is_elf_rule:
            abis = sorted({str(ln["abi"]) for ln in locs if ln.get("abi")})
            elf_facts = [ln["facts"] for ln in locs[:cap] if "facts" in ln]
            evidence = C.redact(
                f"{len(locs)} library binary(ies) across ABI(s) {', '.join(abis)}: "
                f"{locs[0]['detail']}; impact: {rule.get('note', '')}"
            )
            loc_items = [
                {
                    "file": ln["lib"],
                    "abi": ln.get("abi", ""),
                    "snippet": C.redact(ln["string"])[:200],
                    "facts": ln.get("facts", {}),
                }
                for ln in locs[:cap]
            ]
            extra_payload = {
                "occurrences": len(locs),
                "libraries": libs_hit,
                "abis": abis,
                "elf_facts": elf_facts,
                "locations": loc_items,
                "locations_truncated": len(locs) > cap,
                "engine": "native",
                "origin": n_origin,
                **({"sdk_package": n_sdk} if n_sdk else {}),
            }
        else:
            # Literal occurrences are counted per match, not per evidence
            # entry: an overflow aggregate entry stands in for the matches
            # beyond the per-string evidence bound.
            occurrences = sum(int(ln.get("count", 1)) for ln in locs)
            evidence = (f"{occurrences} literal(s) in {len(libs_hit)} library(ies); "
                        f"impact: {rule.get('note', '')}")
            extra_payload = {
                "occurrences": occurrences,
                "libraries": libs_hit,
                "locations": [{"file": ln["lib"], "snippet": C.redact(_loc_text(ln))[:200]}
                              for ln in locs[:cap]],
                "locations_truncated": len(locs) > cap,
                "engine": "native",
                "origin": n_origin,
                **({"sdk_package": n_sdk} if n_sdk else {}),
            }
        out.append(RM.Finding(
            rule_id=rule_id,
            title=rule["title"],
            severity=rule["severity"],
            masvs=rule["masvs"],
            confidence=rule["confidence"],
            evidence=evidence,
            location=libs_hit[0],
            snippet=first,
            cwe=rule.get("cwe", ""),
            description=rule.get("note", ""),
            impact=rule.get("note", ""),
            remediation=meta.get("remediation", ""),
            verify=meta.get("verify", ""),
            origin=n_origin,
            sdk_package=n_sdk,
            positive=(rule_id in RC.POSITIVE),
            locations_truncated=(len(locs) > cap),
            extra=extra_payload,
        ))
    return out
