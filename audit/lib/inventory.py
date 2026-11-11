"""APK inventory: hashes, signer certificate, manifest-level metadata."""
from __future__ import annotations

import re
from pathlib import Path

from . import common as C


def apksigner_bin() -> str | None:
    return C.find_sdk_tool("apksigner")


def aapt_bin() -> str | None:
    return C.find_sdk_tool("aapt") or C.find_sdk_tool("aapt2")


def keytool_bin() -> str | None:
    jdk_keytool = Path(C.java_bin()).parent / "keytool"
    if jdk_keytool.exists():
        return str(jdk_keytool)
    return C.which("keytool")


def glob_or_none(pattern: str) -> list[str]:
    import glob as _g

    return sorted(_g.glob(pattern))


def _parse_badging(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if not line.startswith(("package:", "uses-permission:", "application-label",
                                "launchable-activity:", "native-code:", "sdkVersion",
                                "targetSdkVersion", "uses-feature", "application:")):
            continue
        key = line.split(":", 1)[0]
        out.setdefault(key, []).append(line.split(":", 1)[1].strip())
    # first occurrence fields
    firsts: dict = {}
    for key in ("package", "launchable-activity", "application-label", "native-code",
                "sdkVersion", "targetSdkVersion", "versionName", "versionCode"):
        vals = out.get(key)
        firsts[key] = vals[0] if vals else None
    return {"lines": out, "firsts": firsts}


def _cert_info(apk: Path) -> dict:
    tool = apksigner_bin()
    if tool:
        cmd = [tool, "verify", "--verbose", "--print-certs", str(apk)]
        p = C.run(cmd, timeout=120)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            certs = re.findall(r"Signer #\d+ certificate DN:\s*(.+)", txt)
            schemes = re.findall(r"Verified using (v[^\n:]+):\s*true", txt, re.I)
            sha256 = re.findall(r"Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]+)", txt)
            dates = re.findall(r"^(-?\w+ \w+ \d+ \d+:\d+:\d+ [A-Z]+ \d+)$", txt, re.M)
            all_schemes = " ".join(schemes).lower()
            return {
                "signer_dn": [c.strip() for c in certs],
                "schemes": schemes,
                "v1_only": bool("v1" in all_schemes and not any(k in all_schemes for k in ("v2", "v3", "v4"))),
                "date_lines": dates[:6],
                "sha256_cert": sha256[0] if sha256 else "",
                "raw_tail": txt[-600:],
                "source": "apksigner",
            }

    # Fallback: keytool from JDK
    kt = keytool_bin()
    if kt:
        cmd = [kt, "-printcert", "-jarfile", str(apk)]
        p = C.run(cmd, timeout=120)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            owner = re.findall(r"Owner:\s*(.+)", txt)
            validity = re.findall(r"Valid from:\s*(.+)", txt)
            sha256 = re.findall(r"SHA256:\s*([0-9A-Fa-f:]+)", txt)
            # Detect APK Signing Block v2/v3 magic bytes
            has_sig_block = False
            try:
                with open(apk, "rb") as fh:
                    has_sig_block = b"APK Sig Block 42" in fh.read()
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


def inventory(apk: Path) -> dict:
    apk = Path(apk)
    data = {
        "file": str(apk),
        "name": apk.name,
        "size_bytes": apk.stat().st_size,
        "sha256": C.sha256_file(apk),
        "generated_at": C.now_iso(),
    }
    aapt = aapt_bin()
    if aapt:
        p = C.run([aapt, "dump", "badging", str(apk)], timeout=120)
        if p.returncode == 0:
            data["badging"] = _parse_badging(p.stdout)
        else:
            data["badging_error"] = (p.stderr or p.stdout or "")[-300:]
    if not data.get("badging"):
        stem_slug = C.slugify(apk.stem)
        for cand in (
            C.work_dir() / stem_slug / "apktool" / "AndroidManifest.xml",
            *C.work_dir().glob("*/apktool/AndroidManifest.xml"),
        ):
            if cand.exists():
                try:
                    from .static import parse_manifest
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
    data["cert"] = _cert_info(apk)
    pkg = _package_of(data)
    data["package"] = pkg
    slug = C.slugify(pkg or apk.stem)
    outdir = C.work_dir() / slug
    outdir.mkdir(parents=True, exist_ok=True)
    C.write_json(outdir / "inventory.json", data)
    (outdir / "apk.path").write_text(str(apk), encoding="utf-8")
    return data


def _package_of(data: dict) -> str | None:
    b = data.get("badging") or {}
    pkgs = b.get("lines", {}).get("package", [])
    if pkgs:
        m = re.search(r"name='([^']+)'", pkgs[0])
        if m:
            return m.group(1)
    return None


def collect_all() -> list[Path]:
    d = C.apks_dir()
    if not d.exists():
        C.die(f"APK directory not found: {d}")
    found = sorted([p for p in d.iterdir() if p.is_file() and p.suffix.lower() == ".apk"])
    return found
