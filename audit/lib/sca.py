"""SCA: dependency-check known-vulnerability scan.

Three scan strategies, tried in order:
  1. the APK directly (dependency-check >= 6 understands APK files),
  2. every *.jar / *.aar inside the extracted archive tree,
  3. a synthetic project dir with jars copied from the APK.

The report is parsed and normalised into the shared finding dict shape.
"""
from __future__ import annotations

import math
import os
import re
import tempfile
import zipfile
from pathlib import Path

from . import assessment_context as AC
from . import common as C
from . import dependency_reachability as DR
from . import osv
from . import schema as SC



MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 512 * 1024 * 1024
MAX_ENTRY_COUNT = 500


class _EntryCapExceeded(Exception):
    pass


class _TotalCapExceeded(Exception):
    pass


def _dex_fingerprinting_enabled(c: C.Config | dict) -> bool:
    """True unless DEX fingerprinting is explicitly disabled via config.

    The SCA stage's inventory enrichment has its own switch
    (``sca.include_dex_fingerprints``) so it can be tuned independently of
    the SBOM export's own flag.
    """
    val = C.as_config(c).get("sca.include_dex_fingerprints", True)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def _extract_jars(apk: Path, dest: Path) -> list[Path]:
    """Collect everything dependency-check can fingerprint from inside an APK.

    Includes bundled `.aar`/`.jar`, anything under `assets/` (downloaded or
    bundled plugin jars live there), and native `lib/<abi>/*.so` - NVD has CPE
    entries for bundled OpenSSL and other native components.
    """
    jars: list[Path] = []
    dest.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    total_bytes = 0
    with zipfile.ZipFile(apk) as z:
        names = [n for n in z.namelist()
                 if n.endswith((".jar", ".aar"))
                 or ("lib/" in n and n.endswith(".so"))]
        for n in names:
            if len(jars) >= MAX_ENTRY_COUNT:
                C.warn(f"SCA extraction cap reached: maximum {MAX_ENTRY_COUNT} entries")
                break
            if n.startswith(("res/", "META-INF/")) or n.endswith(".apk"):
                continue
            base = Path(n).name
            if "lib/" in n:
                abi = Path(n).parent.name
                file_target_name = f"{abi}_{base}" if abi else base
            else:
                file_target_name = base

            if file_target_name in seen:
                continue
            target = dest / file_target_name
            try:
                info = z.getinfo(n)
                if info.file_size > MAX_ENTRY_BYTES:
                    C.warn(f"skipping {n}: entry size {info.file_size} exceeds {MAX_ENTRY_BYTES} bytes cap")
                    continue
                if total_bytes + info.file_size > MAX_TOTAL_BYTES:
                    C.warn(f"SCA extraction cap reached: total size would exceed {MAX_TOTAL_BYTES} bytes")
                    break

                entry_bytes = 0
                with z.open(n) as src, open(target, "wb") as fh:
                    while chunk := src.read(65536):
                        entry_bytes += len(chunk)
                        if entry_bytes > MAX_ENTRY_BYTES:
                            raise _EntryCapExceeded(f"entry {n} exceeded per-entry size cap during extraction")
                        if total_bytes + entry_bytes > MAX_TOTAL_BYTES:
                            raise _TotalCapExceeded("total SCA extraction exceeded size cap during extraction")
                        fh.write(chunk)
                total_bytes += entry_bytes
                jars.append(target)
                seen.add(file_target_name)
            except _TotalCapExceeded as exc:
                if target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        pass
                C.warn(f"SCA extraction stopped: {exc}")
                break
            except _EntryCapExceeded as exc:
                if target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        pass
                C.warn(f"SCA extraction skipped entry: {exc}")
            except Exception:
                if target.exists():
                    try:
                        target.unlink()
                    except OSError:
                        pass
    return jars


def collect_dependencies(jars: list[Path], dc_report: Path | None = None) -> list[dict]:
    """Build unconditional SBOM dependencies list from extracted artifacts and DC report."""
    deps: list[dict] = []
    by_name: dict[str, dict] = {}

    for j in jars:
        ident = osv.extract_identity(j)
        # Never carry patch/distribution claims from parsed APK/JAR metadata;
        # patch status must come strictly from curated operator/vendor sources.
        ident.pop("patch_evidence", None)
        ident.pop("distribution", None)
        by_name[ident["fileName"]] = ident
        deps.append(ident)

    if dc_report and Path(dc_report).exists():
        import json

        try:
            raw = json.loads(Path(dc_report).read_text(encoding="utf-8"))
            for d in raw.get("dependencies", []):
                fn = d.get("fileName")
                if fn in by_name:
                    target = by_name[fn]
                    dc_ids = d.get("identifiers") or {}
                    pkgs = (dc_ids.get("package") or []) + (dc_ids.get("cpe") or [])
                    for p in pkgs:
                        pid = p.get("id") or p.get("name")
                        if pid and pid not in target["identifiers"]:
                            target["identifiers"].append(pid)
                    if not target.get("version") and d.get("version"):
                        target["version"] = d["version"]
        except Exception:
            pass

    return deps


def _nvd_property_file(key: str) -> str:
    """Write the NVD API key to a throwaway 0600 dependency-check properties file.

    dependency-check (13.x) has no environment channel for the NVD key, and
    its ``--nvdApiKey`` option exposes the value in the process table
    (``/proc/<pid>/cmdline``) for the whole scan.  The properties channel is
    the argv-free alternative: ``--propertyfile <file>`` with the
    ``nvd.api.key`` setting puts only the *path* on argv, and the caller
    deletes the file as soon as the scan process has exited.  (The option is
    an *advanced* option — absent from the basic ``--help`` synopsis — but it
    is registered for every invocation and fully functional; do not drop the
    flag because basic help does not list it.)
    """
    fd, name = tempfile.mkstemp(prefix=".secaudit-nvd-", suffix=".properties")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(f"nvd.api.key={key}\n")
        os.chmod(name, 0o600)
    except Exception:
        try:
            os.unlink(name)
        except OSError:
            pass
        raise
    return name


def _run_dc(
    targets: list[Path],
    outdir: Path,
    project: str,
    *,
    cfg: C.Config | dict | None = None,
    deadline: C.StageDeadline | None = None,
) -> Path | None:
    """Run dependency-check against the local NVD database.

    The CVE database lives next to the tool (tools/dependency-check/data/
    odc.mv.db).  Once primed, --noupdate keeps scans offline and fast.
    ``deadline`` is the target's absolute stage deadline: the child is waited
    on for at most the remaining time, with the configured budget kept as the
    secondary per-tool guard.
    """
    script = Path(C.tool("dependency_check", cfg=cfg))
    if not script.exists():
        C.warn(f"dependency-check not found at {script}")
        return None
    outdir.mkdir(parents=True, exist_ok=True)
    cmd = [str(script), "--noupdate", "--project", project,
           "-o", str(outdir), "-f", "JSON", "--prettyPrint"]
    # `-s, --scan` is a *repeatable* option ("this option can be specified
    # multiple times" -- `dependency-check.sh --help`).  Handing several
    # values to one flag makes the CLI consume only the last one and treat the
    # rest as positional arguments, silently scanning N-1 of N libraries, so
    # every target gets its own `-s`.
    for t in targets:
        cmd += ["-s", str(t)]
    # NVD keys live in .env/environment only, never in config.json.
    key = os.environ.get("NVD_API_KEY", "").strip()
    prop_file: str | None = None
    try:
        if key:
            # The key rides a 0600 properties file, not argv: a value on the
            # command line is readable from the process table by same-host
            # users for the whole (hour-long) scan.
            prop_file = _nvd_property_file(key)
            cmd += ["--propertyfile", prop_file]
        else:
            C.warn("no NVD_API_KEY set: scans use the local CVE database only")
        C.log(f"dependency-check -> {outdir}")
        budget_sec = max(1, int(round(C.stage_budget("sca", cfg=cfg, default=3600) or 3600)))
        p = C.run(cmd, timeout=budget_sec, env=C.java_env(cfg=cfg),
                  progress_label="dependency-check",
                  deadline=deadline.at if deadline is not None else None)
    finally:
        if prop_file is not None:
            try:
                os.unlink(prop_file)
            except OSError:
                pass
    if p.returncode != 0:
        C.warn(f"dependency-check failed: {C.redact((p.stderr or p.stdout)[-500:])}")
        return None
    cand = outdir / "dependency-check-report.json"
    if cand.exists():
        return cand
    # Deterministic pick if several JSON reports exist (glob order is arbitrary).
    found = sorted(outdir.glob("*.json"))
    return found[0] if found else None


# The db_state prefix that says the CVE matching had nothing to work on:
# dependency-check completed but identified no package identifiers (a
# DEX-only APK with no bundled jars, or a report whose every dependency
# lacks CPE/package identifiers).  Owned here because this module writes
# the db_state; the pipeline's partial marker and the report's coverage
# note both derive from this one matcher.
NO_IDENTIFIED_DEPENDENCIES = re.compile(
    r"^(?:0/\d+ dependencies carry package identifiers|no dependencies identified)"
)


def no_dependency_state(db_state: str) -> str:
    """The no-work state sca.json's db_state self-declares, or ``""``.

    The returned reason names the dependency-check half explicitly: OSV
    enrichment can still match advisories (it feeds on the dependency
    inventory and DEX fingerprints, not on the report's CPEs), so a bare
    "0/N dependencies carry package identifiers" must never read as "the
    whole stage did nothing".
    """
    m = NO_IDENTIFIED_DEPENDENCIES.match(str(db_state or "").strip())
    if not m:
        return ""
    return f"dependency-check found no package identifiers ({m.group(0)})"


# The segment a sca.json db_state carries when the OSV offline database was
# read only in part (caps hit, records skipped) or turned out unreadable.
# Reasons are joined with " | " precisely so this ``;``-separated state
# vocabulary stays parseable.
OSV_DB_PARTIAL = re.compile(r"osv db (truncated|invalid):\s*([^;]*)")


def osv_db_partial_state(db_state: str) -> str:
    """The offline-database health state sca.json's db_state self-declares, or ``""``.

    A truncated or invalid OSV database qualifies every CVE verdict built on
    it — zero findings from a partially-read corpus is not a clean result —
    so the report and the pipeline's partial marker must be able to recover
    this state from the db_state text alone.
    """
    m = OSV_DB_PARTIAL.search(str(db_state or ""))
    if not m:
        return ""
    label, reason = m.group(1), m.group(2).strip()
    text = f"OSV offline database {label}"
    if reason:
        text += f" ({reason})"
    return text


def osv_db_health_suffix(health: dict | None) -> str:
    """Compose the db_state segment for a recorded offline-database health dict.

    Returns ``""`` for a healthy/absent/unscanned database: only a truncated
    or invalid corpus changes the db_state, because only those states
    qualify the CVE verdict.
    """
    if not isinstance(health, dict):
        return ""
    status = str(health.get("status") or "").strip().lower()
    if status not in ("truncated", "invalid"):
        return ""
    reasons = [str(r).strip() for r in (health.get("reasons") or []) if str(r).strip()]
    summary = " | ".join(reasons)[:160]
    return f"osv db {status}: {summary}" if summary else f"osv db {status}: incomplete scan"


def _db_usable(report: Path | None) -> tuple[bool, str]:
    """Detect a database that yields no CVE lookups at all.

    A report where every dependency has no `evidence.collectedEvidence`
    entries and no CPE identifiers means the NVD analyzer did zero work,
    which is how an unreadable/stale odc.mv.db presents.
    """
    import json

    if not report or not Path(report).exists():
        return False, "no report produced"
    try:
        d = json.loads(Path(report).read_text())
    except Exception as exc:
        return False, f"unreadable report: {exc}"
    if not isinstance(d, dict):
        # A truncated/half-written report can still be valid JSON of the
        # wrong shape (a list, a string): treat it as unreadable rather
        # than crashing the stage.
        return False, "unreadable report: not a JSON object"
    deps = d.get("dependencies", []) or []
    if not isinstance(deps, list):
        return False, "unreadable report: dependencies is not a list"
    with_cpe = 0
    for dep in deps:
        if not isinstance(dep, dict):
            continue
        ids = dep.get("identifiers")
        pkgs = list(ids.get("package") or []) + list(ids.get("cpe") or []) \
            if isinstance(ids, dict) else []
        if pkgs:
            with_cpe += 1
    if not deps:
        return False, "no dependencies identified"
    return True, f"{with_cpe}/{len(deps)} dependencies carry package identifiers"


# dependency-check's per-vulnerability ``severity`` field (last-resort fallback
# when neither CVSS version yields a usable finite number).
_SEVERITY_WORDS = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "IMPORTANT": "high",
    "MEDIUM": "medium",
    "MODERATE": "medium",
    "LOW": "low",
}


def _finite_score(val) -> float | None:
    """Return ``val`` as a finite float, or None when it is unusable.

    Booleans, None, non-numeric strings and the non-finite ``nan``/``inf``
    families are all rejected: a malformed CVSS field must degrade to the
    v2 score or 0.0, never crash the stage and never serialise ``NaN``.
    """
    if val is None or isinstance(val, bool):
        return None
    try:
        num = float(val)
    except (TypeError, ValueError):
        return None
    return num if math.isfinite(num) else None


def _parse(report: Path, apk: Path) -> list[dict]:
    import json

    try:
        raw = json.loads(Path(report).read_text())
    except Exception as exc:
        C.warn(f"cannot parse SCA report: {exc}")
        return []
    if not isinstance(raw, dict):
        C.warn("cannot parse SCA report: not a JSON object")
        return []
    findings: list[dict] = []
    deps = raw.get("dependencies", []) or []
    if not isinstance(deps, list):
        C.warn("cannot parse SCA report: dependencies is not a list")
        return []
    for d in deps:
        if not isinstance(d, dict):
            continue
        vulns = d.get("vulnerabilities") or []
        if not isinstance(vulns, list):
            continue
        for v in vulns:
            if not isinstance(v, dict):
                continue
            cvss = v.get("cvssv3")
            if not isinstance(cvss, dict):
                cvss = {}
            cvss2 = v.get("cvssv2")
            if not isinstance(cvss2, dict):
                cvss2 = {}
            # Prefer cvssv3, falling back to cvssv2 only when cvssv3 carries no
            # usable finite number (absent/malformed). A genuine 0.0 counts as a
            # score; NaN/Infinity are not valid JSON and must not reach reports.
            score = _finite_score(cvss.get("baseScore"))
            if score is None:
                score = _finite_score(cvss2.get("score"))
            if score is not None:
                sev = ("critical" if score >= 9 else
                       "high" if score >= 7 else
                       "medium" if score >= 4 else "low")
            else:
                # No usable CVSS number: a malformed field says nothing about
                # severity, so take dependency-check's own severity verb when it
                # is recognised rather than asserting "low".
                score = 0.0
                sev = _SEVERITY_WORDS.get(str(v.get("severity") or "").strip().upper(), "low")
            findings.append({
                "rule_id": "SCA-CVE",
                "title": f"{v.get('name', v.get('id'))} in {d.get('fileName')}",
                "severity": sev,
                "masvs": "MASVS-CODE-3",
                "confidence": "confirmed" if v.get("id") else "potential",
                "evidence": f"{v.get('name')}: {v.get('description', '')[:300]}",
                "location": d.get("filePath", "") or d.get("fileName", ""),
                "dependency": d.get("fileName"),
                "snippet": f"{d.get('fileName')} {d.get('version', '')}".strip(),
                "cvss": score,
                "cve": v.get("name"),
                "aliases": [v.get("name")] if v.get("name") else [],
                "cwes": v.get("cwes") or [],
                "references": [r.get("name") for r in (v.get("references") or [])
                               if isinstance(r, dict)][:5],
                "version": d.get("version"),
                "source": "sca",
            })
    return findings


def _write_deadline_partial(
    base: Path,
    *,
    dependencies: list[dict],
    why: str,
    apk: Path | None = None,
    cfg: C.Config | dict | None = None,
) -> None:
    """Persist the interrupted target's partial SCA inventory.

    The artefact self-declares the interruption in ``db_state`` so the report
    stage reads it as an explicitly incomplete scan (never a clean result),
    while the dependency inventory collected before the deadline stays usable
    by the SBOM export.  Recording the target's identity keeps identity-aware
    loaders from quarantining the interrupted artefact as another build's.
    """
    assessment = AC.assessment_block(base, apk=apk, cfg=cfg)
    apk_sha = str((assessment.get("target") or {}).get("sha256") or "")
    doc: dict = {
        "schema_version": SC.SCHEMA_VERSION,
        "findings": [],
        "dependencies": dependencies or [],
        "assessment": assessment,
        "db_state": f"stage deadline exceeded: {why}",
        "interrupted": "stage deadline exceeded",
        "generated_at": C.now_iso(),
    }
    if apk_sha:
        doc["apk_sha256"] = apk_sha
    C.write_json(base / "sca.json", C.redact_data(doc))


def run(apks: list[Path], cfg: C.Config | dict | None = None,
        deadline: C.StageDeadline | None = None) -> int:
    if not apks:
        C.warn("no APKs for SCA")
        return 1
    from . import sbom as SB

    c = C.as_config(cfg)
    rc = 0
    # Per-target failures and timeouts, keyed by the target path the stage was
    # handed: the explicit signals the batch orchestrator prefers over guessing
    # from artefact state.  Each target owns its own deadline, so one target
    # timing out must not abort the remaining targets in the batch.
    failures: dict[str, str] = {}
    timeouts: dict[str, str] = {}
    for apk in apks:
        # Per-target deadline: each target owns the full configured budget,
        # shared by both dependency-check invocations below, so a spent budget
        # never starts the second scan.
        dl = deadline.per_target() if deadline is not None else None
        base = C.workdir_for(apk, cfg=c)
        base.mkdir(parents=True, exist_ok=True)
        report = _run_dc([apk], base / "dc-apk", apk.stem, cfg=c, deadline=dl)
        if dl is not None and dl.expired():
            _write_deadline_partial(
                base,
                dependencies=[],
                why="the dependency-check scan consumed the stage budget",
                apk=apk,
                cfg=c,
            )
            timeouts[str(apk)] = "stage deadline exceeded during dependency-check"
            continue
        n_deps = _count_deps(report)
        jars = _extract_jars(apk, base / "jars")
        # An APK scanned whole yields exactly 1 opaque "dependency"; real CVE
        # matching needs the bundled libraries, so extract them when present.
        if (n_deps is None or n_deps <= 1) and jars:
            C.info(f"extracted {len(jars)} bundled library artifact(s) from the APK")
            if dl is not None and dl.expired():
                _write_deadline_partial(
                    base,
                    dependencies=collect_dependencies(jars, report),
                    why="the dependency-check library scan never started",
                    apk=apk,
                    cfg=c,
                )
                timeouts[str(apk)] = (
                    "stage deadline exceeded before the dependency-check library scan"
                )
                continue
            report = _run_dc(jars, base / "dc-jars", apk.stem, cfg=c, deadline=dl) or report
            if dl is not None and dl.expired():
                _write_deadline_partial(
                    base,
                    dependencies=collect_dependencies(jars, report),
                    why="the dependency-check library scan consumed the stage budget",
                    apk=apk,
                    cfg=c,
                )
                timeouts[str(apk)] = (
                    "stage deadline exceeded during the dependency-check library scan"
                )
                continue
        elif not jars:
            C.info("no bundled jar/aar in this APK (DEX-only); dependency-check "
                   "CVE matching has little to work on - rely on MobSF + code rules")
        apk_rc = 0 if report is not None else 1
        findings = _parse(report, apk) if report else []
        usable, why = _db_usable(report) if report else (False, "no report")
        if not findings and not usable:
            C.warn(f"CVE database check: {why}")
        elif not findings:
            C.warn(f"SCA ran but matched nothing ({why}). If the target ships "
                   "known-vulnerable libraries, re-prime the NVD database with "
                   "an API key (see audit/README.md#sca).")

        dependencies = collect_dependencies(jars, report)
        inv = C.read_json(base / "inventory.json")
        app_package = str((inv or {}).get("package") or "") if isinstance(inv, dict) else ""

        apk_identities = osv.extract_apk_identities(apk)
        source_versions: list[dict] = []
        jadx_sources = base / "jadx" / "sources"
        if jadx_sources.is_dir():
            source_versions = SB.extract_source_versions(jadx_sources, app_package=app_package)
        dependencies = SB.dedupe_dependencies(dependencies + apk_identities + source_versions)

        # DEX fingerprinting closes the "DEX-only" inventory gap: libraries
        # whose classes were merged into bytecode carry no jar/aar archive,
        # but well-known package-path markers are visible in the string
        # tables of classes*.dex.  Coordinates-only findings are matched,
        # versions only when a version-bearing string was observed.
        fp_cov: dict | None = None
        if _dex_fingerprinting_enabled(c):
            try:
                fingerprints, fp_cov = SB.fingerprint_dex(apk, cfg=c, app_package=app_package)
            except Exception as exc:  # defensive: never let fingerprinting abort SCA
                fingerprints, fp_cov = [], {"performed": False, "entries_scanned": 0,
                                            "bytes_scanned": 0, "truncated": True,
                                            "reason": C.redact(f"fingerprinting failed: {exc}")}
            dependencies = SB.dedupe_dependencies(dependencies + fingerprints)
            if fingerprints:
                C.info(f"DEX fingerprinting: {len(fingerprints)} library marker(s) "
                       f"across {fp_cov.get('entries_scanned', 0)} dex file(s)")
            if fp_cov.get("truncated"):
                C.warn(f"DEX fingerprinting incomplete: {C.redact(str(fp_cov.get('reason') or ''))}")

        osv_cfg, osv_orig_cfg, osv_enabled_key = osv.resolve_osv_cfg(c)
        osv_enabled = C.config_bool(osv_orig_cfg, osv_enabled_key, False)
        osv_offline_db = str(osv_cfg.get("offline_db_path") or osv_cfg.get("offline_db_dir") or "").strip()
        osv_db_health: dict | None = None
        if osv_enabled or osv_offline_db:
            try:
                osv_stats: dict = {}
                osv_call_cfg = {
                    k: v for k, v in osv_cfg.items()
                    if k != "sca" and not k.startswith("sca.osv.")
                }
                osv_call_cfg["enabled"] = osv_enabled
                osv_findings = osv.query_batch(dependencies, cfg=osv_call_cfg, stats=osv_stats)
                findings.extend(osv_findings)
                failed_details = osv_stats.get("details_failed", 0)
                mode_prefix = "offline db; " if osv_stats.get("mode") == "offline_db" else ""
                if osv_stats.get("mode") == "offline_db" and not failed_details:
                    # Offline DB evaluated locally without requiring NVD API / dependency-check XML.
                    apk_rc = 0
                if osv_stats.get("queries_count", 0) == 0:
                    osv_status = "osv: not run (no coordinate-bearing dependencies)"
                    C.info("OSV enrichment: no bundled libraries with Maven/package coordinates to query")
                elif failed_details:
                    osv_status = (
                        f"osv: queried ({mode_prefix}{len(osv_findings)} finding(s), "
                        f"{failed_details} detail(s) failed)"
                    )
                    C.info(f"OSV enrichment: {len(osv_findings)} finding(s) ({failed_details} detail(s) failed)")
                else:
                    osv_status = f"osv: queried ({mode_prefix}{len(osv_findings)} finding(s))"
                    C.info(f"OSV enrichment ({osv_stats.get('mode', 'api')}): {len(osv_findings)} finding(s)")
                # An offline database that was only read in part (or not at
                # all) qualifies every CVE verdict above: zero findings from a
                # truncated corpus must not read as a clean scan, so the
                # health state rides the db_state and is persisted alongside.
                if osv_stats.get("mode") == "offline_db":
                    raw_health = osv_stats.get("db_health")
                    if isinstance(raw_health, dict):
                        osv_db_health = raw_health
                        db_suffix = osv_db_health_suffix(raw_health)
                        if db_suffix:
                            osv_status += f"; {db_suffix}"
                            C.warn(f"OSV offline database health: {db_suffix}")
            except Exception as exc:
                C.warn(f"OSV query failed: {exc}")
                osv_status = f"osv: failed ({exc})"
        else:
            osv_status = "osv: not run (offline/disabled)"
        rc |= apk_rc
        if apk_rc:
            # Registered only once apk_rc is final: the offline-OSV recovery
            # above resets it to 0 whenever the offline DB ran without detail
            # failures - even when zero coordinate-bearing dependencies meant
            # no query executed at all (that driver-level signal gap is
            # covered by the artefact: a fresh sca.json whose db_state
            # self-declares the missing dependency-check report still errors
            # the target through SCA_RULE.report_missing).
            failures[str(apk)] = "dependency-check produced no report"

        combined_state = f"{why}; {osv_status}"

        # One advisory for one component version is one finding, no matter
        # how many engines reported it (dependency-check CVE names, OSV
        # GHSA/CVE ids, and MobSF evidence can all carry the same key).
        before = len(findings)
        findings = SB.dedupe_cves(findings)
        if len(findings) != before:
            C.info(f"SCA dedupe: dropped {before - len(findings)} duplicate "
                   f"known-vulnerability finding(s) (same advisory + component + version)")

        # Conservative reachability evidence: every non-unknown verdict rides
        # a bounded reference path through the decompiled bytecode.  The
        # annotation never changes severity or confidence, and a failure here
        # must never fail the stage - unannotated findings read as unknown.
        reach_cov: dict | None = None
        if DR.enabled(c):
            try:
                findings, reach_cov = DR.annotate_findings(
                    findings, dependencies,
                    base=base, cfg=c, app_package=app_package, deadline=dl,
                )
                reach_summary = reach_cov.get("verdicts") or {}
                C.info(
                    f"dependency reachability: {reach_summary.get('referenced', 0)} referenced, "
                    f"{reach_summary.get('reachable_from_app_entry', 0)} reachable_from_app_entry, "
                    f"{reach_summary.get('not_referenced', 0)} not_referenced, "
                    f"{reach_summary.get('unknown', 0)} unknown"
                )
            except Exception as exc:
                C.warn(f"dependency reachability annotation failed: {C.redact(str(exc))}")
                reach_cov = {
                    "schema_version": DR.REACH_SCHEMA_VERSION,
                    "enabled": True,
                    "error": C.redact(str(exc))[:200],
                    "verdicts": {v: 0 for v in DR.REACHABILITY_VALUES},
                    "notes": [],
                }

        findings = C.redact_data(findings)
        dependencies = C.redact_data(dependencies)
        combined_state = C.redact(combined_state)
        findings = SC.adapt_findings(findings, engine="sca")
        # The APK SHA-256 ties this inventory to the exact build it scanned,
        # so downstream consumers (the SBOM export) can detect a stale
        # artefact instead of attributing another build's dependencies.
        apk_sha = str((inv or {}).get("sha256") or "") if isinstance(inv, dict) else ""
        if not apk_sha:
            from . import aab as AAB
            aab_meta = AAB.resolve_aab_meta(apk, cfg=c)
            if isinstance(aab_meta, dict) and aab_meta.get("aab_sha256"):
                apk_sha = str(aab_meta["aab_sha256"])
            else:
                try:
                    apk_sha = C.sha256_file(apk)
                except OSError:
                    apk_sha = ""
        sca_doc = {
            "schema_version": SC.SCHEMA_VERSION,
            "findings": findings,
            "dependencies": dependencies,
            "apk_sha256": apk_sha,
            "assessment": AC.assessment_block(base, apk=apk, cfg=c),
            "db_state": combined_state,
            "generated_at": C.now_iso(),
        }
        if fp_cov is not None:
            sca_doc["dex_fingerprint_coverage"] = fp_cov
        if reach_cov is not None:
            sca_doc["reachability"] = reach_cov
        if osv_db_health is not None:
            sca_doc["osv_db_health"] = osv_db_health
        C.write_json(
            base / "sca.json",
            C.redact_data(sca_doc),
        )
        C.ok(f"{apk.name}: {len(findings)} known-vulnerable dependency finding(s)")
    if timeouts:
        if len(timeouts) == 1:
            only_key, only_reason = next(iter(timeouts.items()))
            msg = f"{only_reason} ({Path(only_key).name})"
        else:
            msg = f"SCA stage deadline exceeded for {len(timeouts)} target(s)"
        raise C.StageTimeout(msg, failures=timeouts, errors=failures)
    if failures:
        # Declared failure: name the targets dependency-check could not report
        # on so the batch orchestrator can attribute the failure exactly.
        raise C.StageFailure(
            f"SCA failed for {len(failures)} target(s)",
            failures=failures,
            rc=1,
        )
    return rc


def _count_deps(report: Path | None) -> int | None:
    import json

    if not report or not Path(report).exists():
        return None
    try:
        return len(json.loads(Path(report).read_text()).get("dependencies", []))
    except Exception:
        return None
