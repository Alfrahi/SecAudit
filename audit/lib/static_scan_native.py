"""Native library (.so) analysis for ELF hardening and JNI exports."""
from __future__ import annotations

import re
from pathlib import Path

from . import common as C
from . import native as NAT
from . import rules_code as RC
from . import rules_manifest as RM

from .static_common import _cov_sink, _evidence_locations_cap



# Native libraries are neither decompiled nor covered by manifest rules; cap
# the read so a huge .so cannot exhaust memory.
_NATIVE_MAX_BYTES = 96 * 1024 * 1024


def _ascii_strings(data: bytes, min_len: int = 8) -> list[str]:
    """Printable ASCII runs, the same heuristic `strings(1)` applies."""
    return [m.group().decode("ascii", "replace")
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data)]


def scan_native(lib_dir: Path, cfg: C.Config | dict | None = None,
                *, coverage: dict | None = None) -> list[RM.Finding]:
    """Scan bundled native libraries for ELF hardening, JNI exports, and literal indicators."""
    if not lib_dir or not lib_dir.exists():
        return []
    c = C.as_config(cfg)
    native_enabled = bool(c.get("native.enabled", True))
    libs = sorted(p for p in lib_dir.rglob("*.so") if p.is_file())
    if not libs:
        return []
    hits: dict[str, list[dict]] = {}
    skipped_cap: list[str] = []
    read_errors: list[str] = []
    parse_errors: list[str] = []
    elf_parsed = 0
    elf_unresolved_symbols = 0
    for lib in libs:
        try:
            if lib.stat().st_size > _NATIVE_MAX_BYTES:
                C.warn(f"skipping {lib.name}: larger than {_NATIVE_MAX_BYTES} bytes")
                skipped_cap.append(lib.name)
                continue
            rel = str(lib.relative_to(lib_dir.parent))
        except OSError:
            read_errors.append(lib.name)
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
                        hits.setdefault(hit["rule_id"], []).append({
                            "lib": rel,
                            "string": hit["snippet"],
                            "abi": hit["abi"],
                            "detail": hit["detail"],
                            "facts": hit["facts"],
                        })
            except Exception as exc:  # struct.error / ValueError etc. from a malformed ELF
                C.warn(f"skipping {lib.name}: failed to parse native library ({exc})")
                parse_errors.append(rel)
        try:
            data = lib.read_bytes()
        except OSError:
            read_errors.append(lib.name)
            continue
        for s in _ascii_strings(data):
            for entry in RC.NATIVE_COMPILED:
                if entry["regex_c"].search(s):
                    hits.setdefault(entry["id"], []).append({"lib": rel, "string": s})
    cov = _cov_sink(coverage)
    if cov is not None:
        native_cov: dict = {
            "libraries_total": len(libs),
            "libraries_scanned": len(libs) - len(skipped_cap) - len(read_errors),
            "libraries_skipped_cap": len(skipped_cap),
            "libraries_read_errors": len(read_errors),
            "libraries_parse_errors": len(parse_errors),
            "max_bytes": _NATIVE_MAX_BYTES,
            "elf_enabled": native_enabled,
            "elf_parsed": elf_parsed,
            "elf_unresolved_symbols": elf_unresolved_symbols,
        }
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
        if elf_unresolved_symbols:
            cov.setdefault("notes", []).append(
                f"native scan could not resolve symbols for {elf_unresolved_symbols} ELF library/libraries; symbol-based hardening checks were skipped"
            )
        cov["native_scan"] = native_cov
    out: list[RM.Finding] = []
    for rule_id, locs in hits.items():
        rule = next((r for r in RC.NATIVE_RULES if r["id"] == rule_id), None)
        if rule is None:
            C.warn(f"skipping unknown native rule_id: {rule_id}")
            continue
        meta = RC.RULE_META.get(rule_id, {})
        libs_hit = sorted({l["lib"] for l in locs})
        first = C.redact(locs[0]["string"])[:300]
        cap = _evidence_locations_cap(cfg=c)
        is_elf_rule = any("facts" in l for l in locs)
        if is_elf_rule:
            abis = sorted({str(l["abi"]) for l in locs if l.get("abi")})
            elf_facts = [l["facts"] for l in locs[:cap] if "facts" in l]
            evidence = C.redact(
                f"{len(locs)} library binary(ies) across ABI(s) {', '.join(abis)}: "
                f"{locs[0]['detail']}; impact: {rule.get('note', '')}"
            )
            loc_items = [
                {
                    "file": l["lib"],
                    "abi": l.get("abi", ""),
                    "snippet": C.redact(l["string"])[:200],
                    "facts": l.get("facts", {}),
                }
                for l in locs[:cap]
            ]
            extra_payload = {
                "occurrences": len(locs),
                "libraries": libs_hit,
                "abis": abis,
                "elf_facts": elf_facts,
                "locations": loc_items,
                "locations_truncated": len(locs) > cap,
                "engine": "native",
            }
        else:
            evidence = (f"{len(locs)} literal(s) in {len(libs_hit)} library(ies); "
                        f"impact: {rule.get('note', '')}")
            extra_payload = {
                "occurrences": len(locs),
                "libraries": libs_hit,
                "locations": [{"file": l["lib"], "snippet": C.redact(l["string"])[:200]}
                              for l in locs[:cap]],
                "locations_truncated": len(locs) > cap,
                "engine": "native",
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
            positive=(rule_id in RC.POSITIVE),
            locations_truncated=(len(locs) > cap),
            extra=extra_payload,
        ))
    return out
