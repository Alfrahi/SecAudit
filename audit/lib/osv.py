"""OSV (Open Source Vulnerabilities) client and dependency identity extraction.

Queries the OSV batch API (https://api.osv.dev/v1/querybatch) for known
vulnerabilities affecting bundled libraries by exact Maven coordinates.

This integration is opt-in (sca.osv.enabled: false by default) to preserve
the offline-first posture of the toolkit.
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import time
import urllib.parse
import zipfile
from pathlib import Path

from . import common as C

DEFAULT_OSV_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_TIMEOUT_SEC = 10
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_DETAILS = 50
MAX_POM_ENTRY_SIZE = 1024 * 1024
MAX_CLASSES_JAR_SIZE = 25 * 1024 * 1024


def sha1_file(path: Path) -> str:
    """Compute the SHA-1 digest of a file in lowercase hex."""
    h = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def _read_pom_properties(content: str) -> tuple[str | None, str | None, str | None]:
    """Parse groupId, artifactId, and version from pom.properties content."""
    group, artifact, version = None, None, None
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", "!")):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k, v = k.strip(), v.strip()
            if k == "groupId":
                group = v
            elif k == "artifactId":
                artifact = v
            elif k == "version":
                version = v
    return group, artifact, version


def extract_identity(path: Path) -> dict:
    """Extract identity metadata and SHA-1 checksum from a bundled library.

    For .jar and .aar files, attempts to read Maven coordinates from
    META-INF/maven/*/*/pom.properties in deterministic sorted order. For .aar
    files without root pom.properties, inspects the nested classes.jar.
    Zip entries exceeding safe size limits are skipped for robustness.
    For native .so files, computes SHA-1 only.
    """
    path = Path(path)
    file_name = path.name
    sha1 = sha1_file(path)
    group, artifact, version = None, None, None

    lower_name = file_name.lower()
    if lower_name.endswith((".jar", ".aar")):
        try:
            with zipfile.ZipFile(path) as z:
                pom_entries = sorted([
                    n for n in z.namelist()
                    if n.startswith("META-INF/maven/") and n.endswith("pom.properties")
                ])
                for entry_name in pom_entries:
                    zinfo = z.getinfo(entry_name)
                    if zinfo.file_size > MAX_POM_ENTRY_SIZE:
                        continue
                    content = z.read(entry_name)[:65536].decode("utf-8", errors="replace")
                    g, a, v = _read_pom_properties(content)
                    if g and a:
                        group, artifact, version = g, a, v
                        break

                if not (group and artifact) and lower_name.endswith(".aar") and "classes.jar" in z.namelist():
                    czinfo = z.getinfo("classes.jar")
                    if czinfo.file_size <= MAX_CLASSES_JAR_SIZE:
                        classes_data = z.read("classes.jar")
                        with zipfile.ZipFile(io.BytesIO(classes_data)) as cz:
                            nested_poms = sorted([
                                n for n in cz.namelist()
                                if n.startswith("META-INF/maven/") and n.endswith("pom.properties")
                            ])
                            for n in nested_poms:
                                if cz.getinfo(n).file_size <= MAX_POM_ENTRY_SIZE:
                                    content = cz.read(n)[:65536].decode("utf-8", errors="replace")
                                    g, a, v = _read_pom_properties(content)
                                    if g and a:
                                        group, artifact, version = g, a, v
                                        break
        except Exception:
            pass

    identifiers = []
    if group and artifact:
        if version:
            identifiers.append(f"pkg:maven/{group}/{artifact}@{version}")
        else:
            identifiers.append(f"pkg:maven/{group}/{artifact}")

    return {
        "fileName": file_name,
        "group": group,
        "artifact": artifact,
        "version": version,
        "sha1": sha1,
        "identifiers": identifiers,
    }


def build_queries(dependencies: list[dict]) -> tuple[list[dict], list[dict]]:
    """Build OSV querybatch payloads for given dependencies.

    Only dependencies with valid Maven ecosystem coordinates (group, artifact,
    version) produce query items. OSV querybatch schema does not accept raw
    file checksum queries.
    Returns a tuple of (queries, matching_dependencies).
    """
    queries: list[dict] = []
    query_deps: list[dict] = []

    for dep in dependencies:
        group = dep.get("group")
        artifact = dep.get("artifact")
        version = dep.get("version")

        if group and artifact and version:
            queries.append({
                "package": {
                    "ecosystem": "Maven",
                    "name": f"{group}:{artifact}",
                },
                "version": str(version),
            })
            query_deps.append(dep)

    return queries, query_deps


def parse_cvss_vector(vector: str) -> float | None:
    """Calculate CVSS 3.0/3.1 Base Score from a vector string."""
    if not isinstance(vector, str) or not vector.startswith("CVSS:3."):
        return None

    parts = {}
    for item in vector.split("/"):
        if ":" in item:
            k, v = item.split(":", 1)
            parts[k.strip().upper()] = v.strip().upper()

    scope = parts.get("S")
    av = parts.get("AV")
    ac = parts.get("AC")
    pr = parts.get("PR")
    ui = parts.get("UI")
    c = parts.get("C")
    i = parts.get("I")
    a = parts.get("A")

    if not all([scope, av, ac, pr, ui, c, i, a]):
        return None

    av_weights = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    ac_weights = {"L": 0.77, "H": 0.44}
    pr_weights_u = {"N": 0.85, "L": 0.62, "H": 0.27}
    pr_weights_c = {"N": 0.85, "L": 0.68, "H": 0.50}
    ui_weights = {"N": 0.85, "R": 0.62}
    cia_weights = {"N": 0.0, "L": 0.22, "H": 0.56}

    if av not in av_weights or ac not in ac_weights or ui not in ui_weights:
        return None
    if c not in cia_weights or i not in cia_weights or a not in cia_weights:
        return None

    pr_val = pr_weights_c.get(pr) if scope == "C" else pr_weights_u.get(pr)
    if pr_val is None:
        return None

    exploitability = 8.22 * av_weights[av] * ac_weights[ac] * pr_val * ui_weights[ui]
    iss = 1.0 - ((1.0 - cia_weights[c]) * (1.0 - cia_weights[i]) * (1.0 - cia_weights[a]))

    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)

    if impact <= 0:
        return 0.0

    if scope == "U":
        score = min(impact + exploitability, 10.0)
    else:
        score = min(1.08 * (impact + exploitability), 10.0)

    return round(math.ceil(round(score, 5) * 10.0) / 10.0, 1)


def _read_json_response(resp, max_bytes: int) -> dict:
    """Read a response stream up to max_bytes and decode JSON."""
    cl = resp.headers.get("Content-Length") if hasattr(resp, "headers") else None
    if cl and str(cl).isdigit() and int(cl) > max_bytes:
        raise ValueError(f"OSV response Content-Length ({cl}) exceeded max size ({max_bytes} bytes)")

    chunks = []
    total = 0
    if hasattr(resp, "iter_content") and callable(resp.iter_content):
        for chunk in resp.iter_content(chunk_size=65536):
            if not isinstance(chunk, (bytes, bytearray)):
                break
            chunks.append(chunk)
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"OSV response exceeded max size ({max_bytes} bytes)")

    if chunks:
        raw_bytes = b"".join(chunks)
    elif hasattr(resp, "content") and isinstance(resp.content, (bytes, bytearray)):
        raw_bytes = resp.content
    elif hasattr(resp, "text") and isinstance(resp.text, str):
        raw_bytes = resp.text.encode("utf-8")
    else:
        raw_bytes = b""

    if len(raw_bytes) > max_bytes:
        raise ValueError(f"OSV response exceeded max size ({max_bytes} bytes)")

    if not raw_bytes and hasattr(resp, "json") and callable(resp.json):
        return resp.json()

    return json.loads(raw_bytes.decode("utf-8"))


def _fetch_osv(url: str, payload: dict, timeout: int, max_bytes: int) -> dict:
    """Execute HTTPS POST to OSV querybatch with single retry and size cap."""
    import requests

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"refusing non-HTTPS OSV URL: {url}")

    headers = {
        "User-Agent": "sec-audit/1.0",
        "Content-Type": "application/json",
    }

    resp = None
    last_err = None
    ok = False

    for attempt in range(2):
        try:
            resp = requests.post(
                url,
                json=payload,
                headers=headers,
                timeout=timeout,
                stream=True,
                allow_redirects=False,
            )
            if 200 <= resp.status_code < 300:
                ok = True
                break
            else:
                last_err = RuntimeError(f"OSV API returned HTTP {resp.status_code}: {resp.text[:200]}")
                if attempt == 0:
                    time.sleep(0.5)
        except Exception as exc:
            last_err = exc
            if attempt == 0:
                time.sleep(0.5)

    if not ok or resp is None:
        raise RuntimeError(f"OSV request failed: {last_err}")

    return _read_json_response(resp, max_bytes)


def _fetch_vuln_detail(base_url: str, vuln_id: str, timeout: int, max_bytes: int) -> dict | None:
    """Fetch complete vulnerability record for an advisory from OSV API."""
    import requests

    quoted_id = urllib.parse.quote(vuln_id, safe="")
    if "/querybatch" in base_url:
        detail_url = base_url.replace("/querybatch", f"/vulns/{quoted_id}")
    else:
        detail_url = f"{base_url.rstrip('/')}/vulns/{quoted_id}"

    parsed = urllib.parse.urlparse(detail_url)
    if parsed.scheme != "https":
        return None

    headers = {"User-Agent": "sec-audit/1.0"}
    try:
        resp = requests.get(detail_url, headers=headers, timeout=timeout, stream=True, allow_redirects=False)
        if 200 <= resp.status_code < 300:
            return _read_json_response(resp, max_bytes)
    except Exception:
        pass
    return None


def parse_osv_results(data: dict, query_deps: list[dict], details_map: dict | None = None) -> list[dict]:
    """Convert OSV querybatch results into canonical SCA-OSV findings."""
    results = data.get("results") or []
    findings: list[dict] = []
    seen = set()
    details_map = details_map or {}

    for i, res in enumerate(results):
        if not isinstance(res, dict):
            continue
        vulns = res.get("vulns") or []
        dep = query_deps[i] if i < len(query_deps) else {}
        dep_name = dep.get("fileName") or "unknown"
        version = dep.get("version")

        for v in vulns:
            if not isinstance(v, dict):
                continue
            vuln_id = str(v.get("id") or "").strip()
            if not vuln_id:
                continue

            full_v = details_map.get(vuln_id) or v

            dedupe_key = (dep_name, vuln_id)
            if dedupe_key in seen:
                continue
            seen.add(dedupe_key)

            aliases = [str(a).strip() for a in (full_v.get("aliases") or []) if str(a).strip()]
            if vuln_id not in aliases:
                aliases.append(vuln_id)

            if vuln_id.upper().startswith("CVE-"):
                cve = vuln_id
            else:
                cve = next((a for a in aliases if a.upper().startswith("CVE-")), vuln_id)

            db_spec = full_v.get("database_specific") or {}
            db_sev = db_spec.get("severity") if isinstance(db_spec, dict) else None
            sev = None
            note = ""
            cvss_score = None

            if db_sev and isinstance(db_sev, str):
                s = db_sev.strip().lower()
                if "crit" in s:
                    sev = "critical"
                elif "high" in s:
                    sev = "high"
                elif "med" in s or "mod" in s:
                    sev = "medium"
                elif "low" in s:
                    sev = "low"

            severities = full_v.get("severity") or []
            if isinstance(severities, list):
                for s_item in severities:
                    if isinstance(s_item, dict):
                        score_val = s_item.get("score")
                        if isinstance(score_val, (int, float)):
                            cvss_score = float(score_val)
                            break
                        elif isinstance(score_val, str):
                            if score_val.startswith("CVSS:3."):
                                cvss_score = parse_cvss_vector(score_val)
                                if cvss_score is not None:
                                    break
                            else:
                                try:
                                    cvss_score = float(score_val)
                                    break
                                except ValueError:
                                    pass

            if sev is None:
                if cvss_score is not None:
                    sev = ("critical" if cvss_score >= 9.0 else
                           "high" if cvss_score >= 7.0 else
                           "medium" if cvss_score >= 4.0 else "low")
                else:
                    sev = "medium"
                    note = "Severity defaulted to medium (no CVSS/database severity provided by OSV)"

            summary = str(full_v.get("summary") or full_v.get("details") or "").strip()
            evidence = f"{vuln_id}: {summary[:300]}".strip()
            snippet = f"{dep_name} {version}".strip() if version else dep_name
            title = f"{cve} in {dep_name}"

            refs_raw = full_v.get("references") or []
            references = []
            for r in refs_raw:
                if isinstance(r, dict) and r.get("url"):
                    references.append(str(r["url"]))
                elif isinstance(r, str):
                    references.append(r)
            references = references[:5]

            cwes = []
            if isinstance(db_spec, dict) and db_spec.get("cwes"):
                raw_cwes = db_spec["cwes"]
                if isinstance(raw_cwes, list):
                    cwes = [str(c) for c in raw_cwes]
            if not cwes and full_v.get("cwes"):
                raw_cwes = full_v["cwes"]
                if isinstance(raw_cwes, list):
                    cwes = [str(c) for c in raw_cwes]

            finding = {
                "rule_id": "SCA-OSV",
                "title": title,
                "severity": sev,
                "masvs": "MASVS-CODE-3",
                "confidence": "confirmed",
                "evidence": evidence,
                "location": dep_name,
                "dependency": dep_name,
                "snippet": snippet,
                "cvss": cvss_score,
                "cve": cve,
                "cwes": cwes,
                "references": references,
                "version": version,
                "aliases": sorted(set(aliases)),
                "osv_id": vuln_id,
                "source": "osv",
            }
            if note:
                finding["note"] = note
            findings.append(finding)

    return findings


def query_batch(
    dependencies: list[dict],
    cfg: dict | None = None,
    stats: dict | None = None,
) -> list[dict]:
    """Execute OSV batch query for dependencies, enrich with details, and return findings."""
    if cfg is None:
        cfg = (C.CONFIG.get("sca") or {}).get("osv") or {}
    elif isinstance(cfg, (dict, C.Config)) and "sca" in cfg:
        cfg = (cfg.get("sca") or {}).get("osv") or {}

    if stats is not None:
        stats.clear()
        stats.update({
            "queries_count": 0,
            "vuln_ids_count": 0,
            "details_fetched": 0,
            "details_failed": 0,
        })

    if not cfg.get("enabled", False):
        return []

    queries, query_deps = build_queries(dependencies)
    if not queries:
        return []

    if stats is not None:
        stats["queries_count"] = len(queries)

    url = str(cfg.get("url", DEFAULT_OSV_URL))
    timeout = int(cfg.get("timeout_sec", DEFAULT_TIMEOUT_SEC))
    max_bytes = int(cfg.get("max_response_bytes", DEFAULT_MAX_BYTES))
    max_details = int(cfg.get("max_details", DEFAULT_MAX_DETAILS))

    data = _fetch_osv(url, {"queries": queries}, timeout, max_bytes)
    results = data.get("results") or []

    # Check if minimal ID-only objects were returned, requiring detailed record lookups
    vuln_ids = set()
    needs_detail = False
    for res in results:
        if isinstance(res, dict):
            for v in res.get("vulns") or []:
                if isinstance(v, dict) and v.get("id"):
                    vid = v["id"]
                    vuln_ids.add(vid)
                    if not v.get("aliases") and not v.get("summary") and not v.get("database_specific"):
                        needs_detail = True

    details_map = {}
    details_failed = 0
    if needs_detail and vuln_ids:
        sorted_vids = sorted(vuln_ids)
        lookup_vids = sorted_vids[:max_details]
        if len(sorted_vids) > max_details:
            skipped = len(sorted_vids) - max_details
            C.warn(f"OSV detail lookups capped at {max_details}; {skipped} advisory details skipped")
            details_failed += skipped

        for vid in lookup_vids:
            detail = _fetch_vuln_detail(url, vid, timeout, max_bytes)
            if detail:
                details_map[vid] = detail
            else:
                details_failed += 1
                C.warn(f"OSV detail fetch failed for advisory '{vid}'")

    if stats is not None:
        stats["vuln_ids_count"] = len(vuln_ids)
        stats["details_fetched"] = len(details_map)
        stats["details_failed"] = details_failed

    return parse_osv_results(data, query_deps, details_map)
