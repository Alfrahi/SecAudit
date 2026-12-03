"""iOS IPA inventory & static analysis runner writing standard SecAudit artefacts."""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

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
    inv_clean = C.redact_data(inv)
    C.write_json(wd / "inventory.json", inv_clean)
    return wd, inv_clean


def analyse_ipa(
    ipa_path: Path,
    cfg: C.Config | dict | None = None,
    *,
    run_optional_tools: bool = False,
) -> dict[str, Any]:
    """Run bounded static iOS inspection and write ``work/<bundle-slug>/static.json``."""
    c = C.as_config(cfg)
    p = Path(ipa_path)
    wd, inv = inventory_ipa(p, cfg=c)
    bundle_id = inv["package"]

    parsed = IPA.inspect_ipa(p)
    plist = parsed["info_plist"]
    plist_loc = f"{parsed['app_prefix']}Info.plist"
    raw_findings: list[dict[str, Any]] = []

    raw_findings.extend(IPA.plist_findings(plist, location=plist_loc))

    prov_ents = parsed.get("provision_entitlements") or {}
    if prov_ents:
        raw_findings.extend(
            IPA.entitlement_findings(
                prov_ents,
                location=f"{parsed['app_prefix']}embedded.mobileprovision",
            )
        )

    macho_summary: dict[str, Any] = {}
    macho_bytes = parsed.get("macho_bytes") or b""
    macho_rel = parsed.get("macho_rel") or plist.get("CFBundleExecutable") or "main-binary"
    if macho_bytes:
        m_info = MACHO.parse_macho(macho_bytes)
        if m_info is not None:
            raw_findings.extend(MACHO.evaluate_macho(m_info, rel_path=macho_rel))
            # If code signature embedded entitlements differ or mobileprovision absent, evaluate those too
            if m_info.entitlements and not prov_ents:
                raw_findings.extend(
                    IPA.entitlement_findings(
                        m_info.entitlements,
                        location=f"{macho_rel}#LC_CODE_SIGNATURE",
                    )
                )
            macho_summary = {
                "path": macho_rel,
                "arch": m_info.arch,
                "is_64bit": m_info.is_64bit,
                "has_pie": m_info.has_pie,
                "cryptid": m_info.cryptid,
                "has_canary": m_info.has_canary,
                "has_arc": m_info.has_arc,
                "symbols_resolved": m_info.symbols_resolved,
                "unsafe_imports": m_info.unsafe_imports,
            }

    # Reuse cross-platform bundle visibility if the IPA ships a React Native / Flutter / Unity bundle
    cov: dict[str, Any] = {"code_engine": "ios-ipa", "notes": []}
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
    if run_optional_tools:
        optional_tools["ipsw"] = MACHO.run_ipsw_info(p, cfg=c)
        if macho_bytes:
            tmp_bin = wd / "ipa_assets" / Path(macho_rel).name
            tmp_bin.parent.mkdir(parents=True, exist_ok=True)
            tmp_bin.write_bytes(macho_bytes)
            optional_tools["rizin"] = MACHO.run_rizin_macho(tmp_bin, cfg=c)

    norm_findings = SC.adapt_findings(C.redact_data(raw_findings), engine="static")
    out = C.redact_data({
        "schema_version": SC.SCHEMA_VERSION,
        "platform": "ios",
        "package": bundle_id,
        "artifact": str(p.resolve()),
        "framework": parsed["framework"],
        "macho": macho_summary,
        "coverage": cov,
        "findings": norm_findings,
        **({"optional_tools": optional_tools} if optional_tools else {}),
    })
    C.write_json(wd / "static.json", out)
    return out
