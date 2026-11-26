"""APK inventory: hashes, signer certificate, manifest-level metadata."""
from __future__ import annotations

import math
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


def _remaining_timeout(deadline: float | None, fallback: int) -> int:
    if deadline is None:
        return max(1, fallback)
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return 1
    return min(max(1, fallback), max(1, math.ceil(remaining)))


def _cert_info(apk: Path, cfg: C.Config | dict | None = None, *, deadline: float | None = None) -> dict:
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=cfg, default=120) or 120)))
    tool = apksigner_bin(cfg=cfg)
    if tool:
        cmd = [tool, "verify", "--verbose", "--print-certs", str(apk)]
        p = C.run(cmd, timeout=_remaining_timeout(deadline, budget_sec))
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
        p = C.run(cmd, timeout=_remaining_timeout(deadline, budget_sec))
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


def inventory(apk: Path, cfg: C.Config | dict | None = None) -> dict:
    apk = Path(apk)
    c = C.as_config(cfg)
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=c, default=120) or 120)))
    deadline = time.monotonic() + float(budget_sec)
    data = {
        "file": str(apk),
        "name": apk.name,
        "size_bytes": apk.stat().st_size,
        "sha256": C.sha256_file(apk),
        "generated_at": C.now_iso(),
    }
    aapt = aapt_bin(c)
    if aapt:
        p = C.run([aapt, "dump", "badging", str(apk)], timeout=_remaining_timeout(deadline, budget_sec))
        if p.returncode == 0:
            data["badging"] = _parse_badging(p.stdout)
        else:
            data["badging_error"] = (p.stderr or p.stdout or "")[-300:]
    if not data.get("badging"):
        stem_slug = C.slugify(apk.stem)
        wd = C.work_dir(cfg=c)
        cands = [wd / stem_slug / "apktool" / "AndroidManifest.xml"]
        if wd.is_dir():
            for d in sorted(wd.iterdir()):
                if d.is_dir() and not d.name.startswith("."):
                    cands.append(d / "apktool" / "AndroidManifest.xml")
        for cand in cands:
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
    data["cert"] = _cert_info(apk, cfg=c, deadline=deadline)
    pkg = _package_of(data)
    data["package"] = pkg
    slug = C.slugify(pkg or apk.stem)
    outdir = C.work_dir(cfg=c) / slug
    outdir.mkdir(parents=True, exist_ok=True)
    redacted = C.redact_data(data)
    C.write_json(outdir / "inventory.json", redacted)
    (outdir / "apk.path").write_text(str(Path(apk).resolve()), encoding="utf-8")
    if pkg:
        C.update_work_index(apk, outdir, cfg=c)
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
