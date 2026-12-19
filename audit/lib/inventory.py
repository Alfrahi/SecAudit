"""APK inventory: hashes, signer certificate, manifest-level metadata."""
from __future__ import annotations

import re
import time
from pathlib import Path

from . import common as C


def apksigner_bin(cfg: C.Config | dict | None = None) -> str | None:
    return C.find_sdk_tool("apksigner", cfg=cfg)


def aapt_bin(cfg: C.Config | dict | None = None) -> str | None:
    return C.find_sdk_tool("aapt", cfg=cfg) or C.find_sdk_tool("aapt2", cfg=cfg)


def keytool_bin(cfg: C.Config | dict | None = None) -> str | None:
    jdk_keytool = Path(C.java_bin(cfg=cfg)).parent / "keytool"
    if jdk_keytool.exists():
        return str(jdk_keytool)
    return C.which("keytool")


def _parse_badging(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if not line.startswith(("package:", "uses-permission:", "application-label",
                                "launchable-activity:", "native-code:", "sdkVersion",
                                "targetSdkVersion", "uses-feature", "application:")):
            continue
        key = line.split(":", 1)[0]
        val = line.split(":", 1)[1].strip()
        # aapt quotes scalar values (targetSdkVersion:'34').  Keep package and
        # uses-permission lines verbatim (consumers regex out name='...'), but
        # store the SDK/version scalars unquoted so int() consumers work.
        if key in ("sdkVersion", "targetSdkVersion", "versionName", "versionCode"):
            val = val.strip("'\"")
        out.setdefault(key, []).append(val)
    # first occurrence fields
    firsts: dict = {}
    for key in ("package", "launchable-activity", "application-label", "native-code",
                "sdkVersion", "targetSdkVersion", "versionName", "versionCode"):
        vals = out.get(key)
        firsts[key] = vals[0] if vals else None
    return {"lines": out, "firsts": firsts}


def _cert_info(apk: Path, cfg: C.Config | dict | None = None, *, deadline: float | None = None) -> dict:
    tool = apksigner_bin(cfg=cfg)
    if tool:
        cmd = [tool, "verify", "--verbose", "--print-certs", str(apk)]
        p = C.run(cmd, deadline=deadline)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            certs = re.findall(r"Signer #\d+ certificate DN:\s*(.+)", txt)
            schemes = re.findall(r"Verified using (v[^\n:]+):\s*true", txt, re.I)
            # A SHA-256 digest is exactly 64 hex characters; a shorter run,
            # or a longer run (e.g. a SHA-512 line), is truncated or
            # malformed tool output and must not be recorded.
            sha256 = re.findall(r"Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})(?![0-9a-fA-F])", txt)
            dates = re.findall(r"^(-?\w+ \w+ \d+ \d+:\d+:\d+ [A-Z]+ \d+)$", txt, re.M)
            all_schemes = " ".join(schemes).lower()
            return {
                "signer_dn": [c.strip() for c in certs],
                "schemes": schemes,
                "v1_only": bool("v1" in all_schemes and not any(k in all_schemes for k in ("v2", "v3", "v4"))),
                "date_lines": dates[:6],
                # Lower-cased for a canonical form; apksigner prints lowercase
                # hex today, and the keytool fallback normalises likewise.
                "sha256_cert": sha256[0].lower() if sha256 else "",
                "raw_tail": txt[-600:],
                "source": "apksigner",
            }

    # Fallback: keytool from JDK
    kt = keytool_bin(cfg=cfg)
    if kt:
        cmd = [kt, "-printcert", "-jarfile", str(apk)]
        p = C.run(cmd, deadline=deadline)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            owner = re.findall(r"Owner:\s*(.+)", txt)
            validity = re.findall(r"Valid from:\s*(.+)", txt)
            # keytool prints the digest as colon-separated hex groups; the
            # separators are stripped, the result must be exactly 64 hex
            # characters, and the case is normalised - both paths then record
            # the same canonical lowercase form.
            sha256 = [d.replace(":", "").lower() for d in re.findall(r"SHA256:\s*([0-9A-Fa-f:]+)", txt)
                      if re.fullmatch(r"[0-9A-Fa-f]{64}", d.replace(":", ""))]
            # Detect APK Signing Block v2/v3 magic bytes
            has_sig_block = False
            try:
                magic = b"APK Sig Block 42"
                with open(apk, "rb") as fh:
                    overlap = b""
                    while chunk := fh.read(65536):
                        if magic in (overlap + chunk):
                            has_sig_block = True
                            break
                        overlap = chunk[-len(magic):]
            except Exception:
                pass
            schemes = ["v1 (JAR)"]
            if has_sig_block:
                schemes.append("v2+ (APK Sig Block)")
            return {
                "signer_dn": [o.strip() for o in owner],
                "schemes": schemes,
                "v1_only": not has_sig_block,
                "date_lines": [v.strip() for v in validity],
                "sha256_cert": sha256[0] if sha256 else "",
                "raw_tail": txt[-600:],
                "source": "keytool",
            }

    return {"error": "neither apksigner nor keytool found"}


def _owns_decoded_manifest(dir_path: Path, apk_path: str, apk_sha256: str) -> bool:
    """True when *dir_path*'s decoded manifest belongs to the APK being read.

    A sibling work directory can hold another app's apktool tree (two targets
    under one work/), and borrowing its AndroidManifest.xml would attribute
    this APK's package name - and overwrite that app's inventory.json and
    apk.path marker - to the wrong app.  The stem directory is named after
    this APK's own file, so it is trusted; every other directory must prove
    ownership through its marker or a matching content hash.
    """
    marker = dir_path / "apk.path"
    if marker.is_file():
        try:
            return marker.read_text(errors="replace").strip() == apk_path
        except OSError:
            return False
    inv = C.read_json(dir_path / "inventory.json")
    if isinstance(inv, dict) and inv.get("sha256"):
        return inv.get("sha256") == apk_sha256
    return False


def inventory(apk: Path, cfg: C.Config | dict | None = None) -> dict:
    from . import aab as AAB

    apk = Path(apk)
    c = C.as_config(cfg)
    aab_meta: dict | None = None
    scan_apk = apk
    if AAB.is_aab(apk):
        scan_apk, aab_meta = AAB.resolve_aab_if_needed(apk, cfg=c)
    else:
        aab_meta = AAB.resolve_aab_meta(apk, cfg=c)

    canonical_apk = Path(str(aab_meta["source_aab"])) if aab_meta and aab_meta.get("source_aab") else apk
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=c, default=120) or 120)))
    deadline = time.monotonic() + float(budget_sec)
    data = {
        "file": str(canonical_apk),
        "name": canonical_apk.name,
        "size_bytes": canonical_apk.stat().st_size,
        "sha256": C.sha256_file(canonical_apk),
        "generated_at": C.now_iso(),
    }
    if aab_meta:
        data["input_format"] = "aab"
        data["source_aab"] = str(canonical_apk)
        data["aab_mode"] = aab_meta.get("mode")
        data["aab_sha256"] = aab_meta.get("aab_sha256")
        data["scan_apk_sha256"] = C.sha256_file(scan_apk) if scan_apk.is_file() else ""
        data["cert_source"] = "extracted_apk"
        data["split_dynamic_limited"] = bool(aab_meta.get("split_dynamic_limited"))
        if aab_meta.get("limitation"):
            data["aab_limitation"] = aab_meta["limitation"]
    aapt = aapt_bin(c)
    if aapt:
        p = C.run([aapt, "dump", "badging", str(scan_apk)], deadline=deadline)
        if p.returncode == 0:
            data["badging"] = _parse_badging(p.stdout)
        else:
            data["badging_error"] = (p.stderr or p.stdout or "")[-300:]
    if not data.get("badging"):
        stem_slug = C.slugify(canonical_apk.stem)
        wd = C.work_dir(cfg=c)
        resolved_apk = str(canonical_apk.resolve())
        cands = [wd / stem_slug / "apktool" / "AndroidManifest.xml"]
        if wd.is_dir():
            for d in sorted(wd.iterdir()):
                if d.is_dir() and not d.name.startswith("."):
                    cands.append(d / "apktool" / "AndroidManifest.xml")
        for cand in cands:
            # Only this APK's own stem dir may lend a manifest unconditionally;
            # a sibling work directory must prove it belongs to this APK, or its
            # package would be borrowed from another app's decode.
            cand_dir = cand.parents[1]
            if not cand.exists():
                continue
            if cand_dir.name != stem_slug and not _owns_decoded_manifest(
                cand_dir, resolved_apk, data["sha256"]
            ):
                continue
            try:
                # Imported from the owning leaf, never from the ``static``
                # facade: inventory is itself a dependency of ``static``,
                # and reaching back through the facade would re-open the
                # lazy-import cycle (``static`` -> ``inventory`` -> ``static``).
                from .static_manifest import parse_manifest
                mf = parse_manifest(cand)
                pkg_attr = mf.get("package_attr")
                if pkg_attr:
                    sdk = mf.get("sdk", {})
                    lines = {
                        "package": [f"name='{pkg_attr}'"],
                        "sdkVersion": [str(sdk.get("minSdkVersion", ""))] if sdk.get("minSdkVersion") else [],
                        "targetSdkVersion": [str(sdk.get("targetSdkVersion", ""))] if sdk.get("targetSdkVersion") else [],
                    }
                    firsts = {k: v[0] if v else None for k, v in lines.items()}
                    data["badging"] = {"lines": lines, "firsts": firsts}
                    break
            except Exception:
                pass
    data["cert"] = _cert_info(scan_apk, cfg=c, deadline=deadline)
    pkg = _package_of(data) or ((aab_meta.get("package") or None) if aab_meta else None)
    data["package"] = pkg
    # The identity anchor: this block is what every other stage artefact and
    # the report loader compare against when they verify that their evidence
    # was produced for the build this work directory describes.
    try:
        from .assessment_context import TargetIdentity, assessment_block

        ident = TargetIdentity(
            canonical_path=str(canonical_apk),
            sha256=str(data.get("sha256") or ""),
            effective_sha256=str(data.get("scan_apk_sha256") or data.get("sha256") or ""),
            format=str(data.get("input_format") or canonical_apk.suffix.lstrip(".").lower() or "apk"),
            package=str(pkg or ""),
            display_path=canonical_apk.name,
            derivation=(
                "aab_universal"
                if str((aab_meta or {}).get("mode") or "") == "bundletool_universal"
                else ("aab_base_extract" if aab_meta else "original")
            ),
            derived=(
                ({"role": "scan_apk", "sha256": str(data["scan_apk_sha256"])},)
                if data.get("scan_apk_sha256")
                else ()
            ),
        )
        if ident.sha256:
            data["assessment"] = assessment_block(base=None, target=ident, cfg=c)
    except Exception as exc:  # pragma: no cover - identity must never fail inventory
        C.warn(f"could not record target identity: {C.redact(str(exc))[:120]}")
    slug = C.slugify(pkg or canonical_apk.stem)
    outdir = C.work_dir(cfg=c) / slug
    outdir.mkdir(parents=True, exist_ok=True)
    if aab_meta and aab_meta.get("extract_dir"):
        _, aab_meta = AAB.migrate_aab_extract(aab_meta, outdir, cfg=c)
    redacted = C.redact_data(data)
    C.write_json(outdir / "inventory.json", redacted)
    (outdir / "apk.path").write_text(str(canonical_apk.resolve()), encoding="utf-8")
    if pkg:
        C.update_work_index(canonical_apk, outdir, cfg=c)
    return redacted


def _package_of(data: dict) -> str | None:
    b = data.get("badging") or {}
    pkgs = b.get("lines", {}).get("package", [])
    if pkgs:
        m = re.search(r"name='([^']+)'", pkgs[0])
        if m:
            return m.group(1)
    return None


def package_of(apk: Path, cfg: C.Config | dict | None = None) -> str | None:
    """Read the package name straight from the APK via aapt badging.

    Used when no inventory.json exists yet (e.g. a standalone `dynamic` run on
    a fresh work dir) so the stage never falls back to "unknown.<stem>".
    """
    aapt = aapt_bin(cfg)
    if not aapt:
        return None
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=cfg, default=120) or 120)))
    p = C.run([aapt, "dump", "badging", str(apk)], timeout=budget_sec)
    if p.returncode != 0:
        return None
    m = re.search(r"^package: name='([^']+)'", p.stdout or "", re.M)
    return m.group(1) if m else None
