"""iOS IPA inventory & static analysis runner writing standard SecAudit artefacts."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .. import assessment_context as AC
from .. import common as C
from .. import schema as SC
from .. import static_crossplatform as SX
from . import ipa as IPA
from . import macho as MACHO


def _hash_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def inventory_ipa(ipa_path: Path, cfg: C.Config | dict | None = None) -> tuple[Path, dict[str, Any]]:
    """Inspect ``ipa_path`` metadata safely and write ``inventory.json``."""
    c = C.as_config(cfg)
    p = Path(ipa_path)
    parsed = IPA.inspect_ipa(p)
    plist = parsed["info_plist"]
    bundle_id = str(plist.get("CFBundleIdentifier") or f"unknown.{C.slugify(p.stem)}").strip()
    slug = C.slugify(bundle_id)
    wd = C.work_dir(cfg=c) / slug
    wd.mkdir(parents=True, exist_ok=True)
    (wd / "apk.path").write_text(str(p.resolve()), encoding="utf-8")
    C.update_work_index(p, slug, cfg=c)

    inv = {
        "schema_version": SC.SCHEMA_VERSION,
        "platform": "ios",
        "artifact_path": str(p.resolve()),
        "package": bundle_id,
        "bundle_id": bundle_id,
        "app_name": str(plist.get("CFBundleDisplayName") or plist.get("CFBundleName") or p.stem),
        "version_name": str(plist.get("CFBundleShortVersionString") or "?"),
        "version_code": str(plist.get("CFBundleVersion") or "?"),
        "min_os_version": str(plist.get("MinimumOSVersion") or ""),
        "executable": str(plist.get("CFBundleExecutable") or ""),
        "sha256": _hash_sha256(p),
        "framework": parsed["framework"],
        "archive_entries": parsed["entries"],
    }
    # The identity anchor for this work directory, exactly like the Android
    # inventory stage records it: every other stage artefact and the report
    # loader compare against this block.
    ident = AC.TargetIdentity(
        canonical_path=str(p.resolve()),
        sha256=str(inv["sha256"]),
        effective_sha256=str(inv["sha256"]),
        format="ipa",
        package=bundle_id,
        display_path=p.name,
    )
    if ident.sha256:
        inv["assessment"] = AC.assessment_block(base=wd, target=ident, cfg=c)
    inv_clean = C.redact_data(inv)
    C.write_json(wd / "inventory.json", inv_clean)
    return wd, inv_clean


def analyse_ipa(
    ipa_path: Path,
    cfg: C.Config | dict | None = None,
    *,
    run_optional_tools: bool | None = None,
) -> dict[str, Any]:
    """Run bounded static iOS inspection across main/sub-bundles and write ``static.json``."""
    c = C.as_config(cfg)
    eff_optional_tools = (
        C.config_bool(c, "ios.enable_optional_tools", False)
        if run_optional_tools is None
        else bool(run_optional_tools)
    )
    p = Path(ipa_path)
    wd, inv = inventory_ipa(p, cfg=c)
    bundle_id = inv["package"]

    parsed = IPA.inspect_ipa(p)
    plist = parsed["info_plist"]
    plist_loc = f"{parsed['app_prefix']}Info.plist"
    raw_findings: list[dict[str, Any]] = []

    raw_findings.extend(IPA.plist_findings(plist, location=plist_loc, bundle_role="app"))

    prov_ents = parsed.get("provision_entitlements") or {}
    if prov_ents:
        raw_findings.extend(
            IPA.entitlement_findings(
                prov_ents,
                location=f"{parsed['app_prefix']}embedded.mobileprovision",
            )
        )

    def _summarize_macho(m_info: MACHO.MachoInfo, rel: str) -> dict[str, Any]:
        return {
            "path": rel,
            "arch": m_info.arch,
            "is_64bit": m_info.is_64bit,
            "has_pie": m_info.has_pie,
            "cryptid": m_info.cryptid,
            "has_canary": m_info.has_canary,
            "has_arc": m_info.has_arc,
            "symbols_resolved": m_info.symbols_resolved,
            "imports_resolved": m_info.imports_resolved,
            "exports_resolved": m_info.exports_resolved,
            "unsafe_imports": m_info.unsafe_imports,
            "slice_offset": m_info.slice_offset,
            "slice_size": m_info.slice_size,
            **(
                {"entitlement_keys": sorted(str(k) for k in m_info.entitlements)}
                if m_info.entitlements
                else {}
            ),
        }

    cov: dict[str, Any] = {
        "code_engine": "ios-ipa",
        "notes": [],
        **(parsed.get("subbundles_coverage") or {}),
    }
    macho_summary: dict[str, Any] = {}
    macho_bytes = parsed.get("macho_bytes") or b""
    macho_rel = parsed.get("macho_rel") or plist.get("CFBundleExecutable") or "main-binary"
    main_cov: dict[str, Any] = {"path": macho_rel, "status": "skipped", "encrypted": False}
    if not macho_bytes:
        main_cov["reason"] = str(
            parsed.get("macho_skip_reason") or "main Mach-O binary not read from the archive"
        )
        cov["notes"].append(f"Main Mach-O binary not analysed: {main_cov['reason']}")
    else:
        m_info = MACHO.parse_macho(macho_bytes)
        if m_info is None:
            if len(macho_bytes) > MACHO.MACHO_MAX_BYTES:
                main_cov["reason"] = (
                    f"main binary exceeds the Mach-O parser cap "
                    f"({len(macho_bytes)} > {MACHO.MACHO_MAX_BYTES} bytes)"
                )
                macho_summary = {
                    "path": macho_rel,
                    "parse_status": "skipped",
                    "parse_reason": main_cov["reason"],
                }
            else:
                main_cov["status"] = "error"
                main_cov["reason"] = (
                    "unrecognized Mach-O structure (invalid magic, truncated header, "
                    "or no parsable FAT slice)"
                )
                macho_summary = {
                    "path": macho_rel,
                    "parse_status": "error",
                    "parse_reason": main_cov["reason"],
                }
            cov["notes"].append(f"Main Mach-O binary coverage gap: {main_cov['reason']}")
        else:
            main_cov["status"] = "parsed"
            main_cov["encrypted"] = bool(
                m_info.has_encryption_info and m_info.cryptid not in (None, 0)
            )
            raw_findings.extend(MACHO.evaluate_macho(m_info, rel_path=macho_rel, bundle_role="app"))
            if main_cov["encrypted"]:
                cov["string_rules_skipped_encrypted"] = True
                cov["notes"].append(
                    f"Main Mach-O binary is FairPlay-encrypted (cryptid={m_info.cryptid}); "
                    "Mach-O string/ObjC-selector rules skipped"
                )
            # Code-signature entitlements are evaluated on their own: a present
            # provisioning profile never suppresses them, and when both sources
            # exist their divergence is reported explicitly.
            signed_ents = m_info.entitlements or {}
            if signed_ents:
                raw_findings.extend(
                    IPA.entitlement_findings(
                        signed_ents,
                        location=f"{macho_rel}#LC_CODE_SIGNATURE",
                    )
                )
            if prov_ents and signed_ents:
                raw_findings.extend(
                    IPA.entitlement_profile_mismatch_findings(
                        prov_ents,
                        signed_ents,
                        location=macho_rel,
                        prov_location=f"{parsed['app_prefix']}embedded.mobileprovision",
                        signed_location=f"{macho_rel}#LC_CODE_SIGNATURE",
                    )
                )
            macho_summary = _summarize_macho(m_info, macho_rel)
    cov["main_binary"] = main_cov

    # Evaluate embedded PlugIns/*.appex extensions (Info.plist, entitlements, Mach-O)
    ext_summaries: list[dict[str, Any]] = []
    for ext in parsed.get("app_extensions") or []:
        ext_loc = str(ext.get("location") or "")
        ext_plist = ext.get("info_plist") or {}
        if ext_plist:
            raw_findings.extend(
                IPA.plist_findings(ext_plist, location=f"{ext_loc}/Info.plist", bundle_role="extension")
            )
        ext_ents = ext.get("entitlements") or {}
        if ext_ents:
            raw_findings.extend(
                IPA.entitlement_findings(ext_ents, location=f"{ext_loc}/embedded.mobileprovision")
            )
        ext_sum: dict[str, Any] = {
            "name": ext.get("name", ""),
            "extension_point": ext.get("extension_point", ""),
            "path": ext.get("macho_rel", ""),
            "skipped_reason": ext.get("skipped_reason", ""),
        }
        ext_bytes = ext.get("macho_bytes") or b""
        if ext_bytes:
            ext_info = MACHO.parse_macho(ext_bytes)
            ext_m_rel = str(ext.get("macho_rel") or ext_loc)
            if ext_info is None:
                ext_sum["parse_status"] = "error"
                ext_sum["parse_reason"] = "unrecognized Mach-O structure (invalid magic or truncated header)"
                cov["notes"].append(f"Extension Mach-O {ext_m_rel} could not be parsed")
            else:
                raw_findings.extend(MACHO.evaluate_macho(ext_info, rel_path=ext_m_rel, bundle_role="extension"))
                ext_signed = ext_info.entitlements or {}
                if ext_signed:
                    raw_findings.extend(
                        IPA.entitlement_findings(
                            ext_signed,
                            location=f"{ext_m_rel}#LC_CODE_SIGNATURE",
                        )
                    )
                if ext_ents and ext_signed:
                    raw_findings.extend(
                        IPA.entitlement_profile_mismatch_findings(
                            ext_ents,
                            ext_signed,
                            location=ext_m_rel,
                            prov_location=f"{ext_loc}/embedded.mobileprovision",
                            signed_location=f"{ext_m_rel}#LC_CODE_SIGNATURE",
                        )
                    )
                ext_sum.update(_summarize_macho(ext_info, ext_m_rel))
        ext_summaries.append(ext_sum)

    # Evaluate embedded Frameworks/*.framework (Mach-O hardening & Info.plist)
    fw_summaries: list[dict[str, Any]] = []
    for fw in parsed.get("frameworks") or []:
        fw_loc = str(fw.get("location") or "")
        fw_plist = fw.get("info_plist") or {}
        if fw_plist:
            raw_findings.extend(
                IPA.plist_findings(fw_plist, location=f"{fw_loc}/Info.plist", bundle_role="framework")
            )
        fw_sum: dict[str, Any] = {
            "name": fw.get("name", ""),
            "path": fw.get("macho_rel", ""),
            "skipped_reason": fw.get("skipped_reason", ""),
        }
        fw_bytes = fw.get("macho_bytes") or b""
        if fw_bytes:
            fw_info = MACHO.parse_macho(fw_bytes)
            fw_m_rel = str(fw.get("macho_rel") or fw_loc)
            if fw_info is None:
                fw_sum["parse_status"] = "error"
                fw_sum["parse_reason"] = "unrecognized Mach-O structure (invalid magic or truncated header)"
                cov["notes"].append(f"Framework Mach-O {fw_m_rel} could not be parsed")
            else:
                raw_findings.extend(MACHO.evaluate_macho(fw_info, rel_path=fw_m_rel, bundle_role="framework"))
                fw_sum.update(_summarize_macho(fw_info, fw_m_rel))
        fw_summaries.append(fw_sum)

    # Evaluate PrivacyInfo.xcprivacy manifests across main app and SDKs
    for pm in parsed.get("privacy_manifests") or []:
        raw_findings.extend(
            IPA.privacy_manifest_findings(pm.get("manifest") or {}, location=str(pm.get("location") or "PrivacyInfo.xcprivacy"))
        )
    if not parsed.get("has_main_privacy_manifest"):
        raw_findings.append(IPA.missing_privacy_manifest_finding(location=plist_loc))

    # Surface bundled Capacitor/Cordova native bridge plugins
    cap_plugins = parsed.get("capacitor_plugins") or []
    if cap_plugins:
        assets = parsed.get("bundle_assets") or {}
        cap_loc = next(
            (k for k in ("capacitor.config.json", "assets/capacitor.config.json", "www/cordova_plugins.js", "public/cordova_plugins.js") if k in assets),
            plist_loc,
        )
        raw_findings.extend(IPA.capacitor_plugin_findings(cap_plugins, location=cap_loc))

    # Reuse cross-platform bundle visibility if the IPA ships a React Native / Flutter / Unity / Xamarin / Cordova / Capacitor bundle
    extracted_dir = wd / "ipa_assets"
    if parsed.get("bundle_assets") or parsed["framework"].get("opaque"):
        import shutil
        from pathlib import PurePosixPath

        shutil.rmtree(extracted_dir, ignore_errors=True)
        extracted_dir.mkdir(parents=True, exist_ok=True)
        for rel_asset, blob in (parsed.get("bundle_assets") or {}).items():
            pure = PurePosixPath(str(rel_asset).replace("\\", "/").lstrip("/"))
            if not pure.parts or ".." in pure.parts:
                continue
            dest = (extracted_dir / Path(*pure.parts)).resolve()
            if not dest.is_relative_to(extracted_dir.resolve()):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(blob)
        for xf in SX.scan_crossplatform(extracted_dir, framework=parsed["framework"], cfg=c, coverage=cov):
            raw_findings.append(xf.as_dict())

    optional_tools: dict[str, Any] = {}
    if eff_optional_tools:
        optional_tools["ipsw"] = MACHO.run_ipsw_info(p, cfg=c)
        if macho_bytes:
            tmp_bin = (extracted_dir / Path(macho_rel).name).resolve()
            if tmp_bin.is_relative_to(extracted_dir.resolve()):
                tmp_bin.parent.mkdir(parents=True, exist_ok=True)
                tmp_bin.write_bytes(macho_bytes)
                optional_tools["rizin"] = MACHO.run_rizin_macho(tmp_bin, cfg=c)

    norm_findings = SC.adapt_findings(C.redact_data(raw_findings), engine="static")
    # The target identity block ties this static result to the .ipa it
    # inspected, so the loader and the coverage tables can refuse a result
    # produced for another build of the same bundle.
    assessment = AC.assessment_block(wd, apk=p, cfg=c)
    out = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "platform": "ios",
        "package": bundle_id,
        "artifact": str(p.resolve()),
        "framework": parsed["framework"],
        "macho": macho_summary,
        "sub_bundles": {
            "app_extensions": ext_summaries,
            "frameworks": fw_summaries,
            "privacy_manifests": [pm.get("location") for pm in (parsed.get("privacy_manifests") or [])],
            "capacitor_plugins": cap_plugins,
        },
        "coverage": cov,
        "findings": norm_findings,
        "assessment": assessment,
        **({"optional_tools": optional_tools} if optional_tools else {}),
    })
    C.write_json(wd / "static.json", out)
    return out
