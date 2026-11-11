"""MobSF static analysis via REST API (runs inside the local Docker container).

Only static scanning is used: MobSF's dynamic mode is not driven here, because
the Frida module gives us finer control and a smaller footprint.  MobSF
complements our own rules with its own large static rule set.
"""
from __future__ import annotations

import os
import time
from pathlib import Path

from . import common as C


def _api() -> tuple[str, dict]:
    cfg = C.CONFIG.get("mobsf", {})
    url = cfg.get("api_url", "http://127.0.0.1:8000").rstrip("/")
    # API keys come from .env/environment, falling back to config.json.
    api_key = os.environ.get(cfg.get("api_key_env", "MOBSF_API_KEY"), "") or cfg.get("api_key", "")
    headers = {"Authorization": api_key}
    return url, headers


def _probe() -> bool:
    url, headers = _api()
    try:
        import requests

        r = requests.get(f"{url}/api/v1/scans", headers=headers, params={"page": 1, "page_size": 1}, timeout=15)
        return r.status_code == 200
    except Exception as exc:
        C.warn(f"MobSF not reachable: {exc}")
        return False


def _upload(apk: Path, url: str, headers: dict) -> str | None:
    import requests

    with open(apk, "rb") as fh:
        files = {"file": (apk.name, fh, "application/vnd.android.package-archive")}
        r = requests.post(f"{url}/api/v1/upload", headers=headers, files=files, timeout=600)
    if r.status_code != 200:
        C.warn(f"MobSF upload failed: {r.status_code} {r.text[:200]}")
        return None
    data = r.json()
    return data.get("hash")


def _scan(hash_: str, url: str, headers: dict, scan_type: str = "apk") -> bool:
    import requests

    r = requests.post(f"{url}/api/v1/scan", headers=headers,
                      data={"scan_type": scan_type, "hash": hash_,
                            "file_name": ""}, timeout=1800)
    if r.status_code != 200:
        C.warn(f"MobSF scan failed: {r.status_code} {r.text[:200]}")
        return False
    return True


def _report(hash_: str, url: str, headers: dict) -> dict | None:
    import requests

    r = requests.post(f"{url}/api/v1/report_json", headers=headers,
                      data={"hash": hash_}, timeout=600)
    if r.status_code != 200:
        C.warn(f"MobSF report failed: {r.status_code} {r.text[:200]}")
        return None
    return r.json()


def _normalise(rep: dict) -> list[dict]:
    """Flatten MobSF's report into finding dicts.

    MobSF emits code_analysis as {rule_key: {files: {path: lines},
    metadata: {...}}} keyed by its own rule identifiers.  We keep those
    identifiers so the report can be cross-referenced with our own rules.
    """
    out: list[dict] = []
    sev_rank = {"high": "high", "warning": "medium", "info": "info", "good": "info"}

    def _bucket(bucket):
        if not isinstance(bucket, dict):
            return
        for rule_key, item in (bucket or {}).items():
            if not isinstance(item, dict):
                continue
            meta = item.get("metadata") or {}
            if not meta:
                continue
            sev = sev_rank.get(str(meta.get("severity", "info")).lower(),
                               str(meta.get("severity", "info")).lower())
            files = item.get("files") or {}
            if isinstance(files, dict):
                locs = [{"file": p, "line": 0, "snippet": f"lines {lines}"}
                        for p, lines in sorted(files.items())]
            else:
                locs = [{"file": str(f), "line": 0, "snippet": ""} for f in files]
            out.append({
                "rule_id": f"MOBSF-{rule_key}",
                "title": rule_key.replace("_", " ").strip().capitalize(),
                "severity": sev,
                "masvs": meta.get("masvs") or "",
                "confidence": "likely",
                "evidence": meta.get("description", "")[:400],
                "location": (locs[0]["file"] if locs else ""),
                "snippet": (locs[0]["snippet"] if locs else ""),
                "locations": locs[:10],
                "cwe": (meta.get("cwe") or "").split(":")[0],
                "cvss": meta.get("cvss"),
                "ref": meta.get("ref", ""),
                "source": "mobsf",
            })

    ca = rep.get("code_analysis")
    if isinstance(ca, dict):
        _bucket(ca.get("findings"))
    ba = rep.get("binary_analysis")
    if isinstance(ba, dict):
        _bucket(ba.get("findings"))

    # permissions and interesting structural data
    perms = rep.get("permissions") or {}
    if isinstance(perms, list):
        perms = {p.get("name", ""): p for p in perms if isinstance(p, dict)}
    for name, p in perms.items():
        if not isinstance(p, dict):
            continue
        status = str(p.get("status", "")).lower()
        if "dangerous" in status:
            out.append({
                "rule_id": "MOBSF-PERM",
                "title": f"Dangerous permission: {name}",
                "severity": "low",
                "masvs": "MASVS-PRIVACY-1",
                "confidence": "confirmed",
                "evidence": p.get("description", ""),
                "location": "AndroidManifest.xml",
                "snippet": name,
                "source": "mobsf",
            })

    # MobSF's own component inventory is a useful cross-check on ours
    for key, label in (("exported_activities", "Exported activities"),
                       ("services", "Services"), ("receivers", "Receivers"),
                       ("providers", "Providers"), ("browsable_activities", "Browsable deep links")):
        val = rep.get(key)
        if val is None:
            continue
        if isinstance(val, str):
            val = [v.strip(" []") for v in val.split("', '")]
            val = [v for v in val if v]
        elif isinstance(val, dict):
            val = list(val.keys())
        val = list(val)
        out.append({
            "rule_id": "MOBSF-COMPONENTS",
            "title": f"MobSF component inventory: {label}",
            "severity": "info",
            "masvs": "MASVS-PLATFORM-2",
            "confidence": "confirmed",
            "evidence": "; ".join(str(v) for v in val[:20]) or "none",
            "location": "AndroidManifest.xml",
            "snippet": "",
            "source": "mobsf",
        })
    return out


def run(apks: list[Path]) -> int:
    cfg = C.CONFIG.get("mobsf", {})
    if not cfg.get("enabled"):
        C.info("MobSF disabled in config")
        return 0
    url, headers = _api()
    if not headers.get("Authorization"):
        env_name = cfg.get("api_key_env", "MOBSF_API_KEY")
        C.warn(f"MobSF is enabled but no API key is configured; "
               f"set {env_name} or mobsf.api_key")
        return 1
    if not _probe():
        C.warn("MobSF API unreachable - skipping (is the container running?)")
        return 1
    for apk in apks:
        C.log(f"MobSF upload {apk.name}")
        h = _upload(apk, url, headers)
        if not h:
            continue
        C.log(f"MobSF scan ({h[:16]}...)")
        if not _scan(h, url, headers):
            continue
        rep = _report(h, url, headers)
        base = C.workdir_for(apk)
        base.mkdir(parents=True, exist_ok=True)
        if rep:
            C.write_json(base / "mobsf_raw.json", rep)
            findings = _normalise(rep)
            C.write_json(base / "mobsf.json",
                         {"hash": h, "findings": findings, "generated_at": C.now_iso()})
            C.ok(f"{apk.name}: {len(findings)} MobSF finding(s)")
    return 0
