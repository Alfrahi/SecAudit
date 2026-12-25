"""Optional OSV-Scanner subprocess integration behind an offline-DB measurement gate.

OSV-Scanner (Apache-2.0) is invoked strictly as an external subprocess in
offline mode (``osv-scanner --offline``) against the target's CycloneDX SBOM.
It is disabled by default (``analyzers.osv_scanner.enabled: false``) and
refuses to run unless a pre-populated local offline vulnerability database
directory exists and passes the configured disk-footprint measurement gate.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any

from . import assessment_context as AC
from . import common as C
from . import osv as OSV
from . import sbom as SB
from . import schema as SC

ARTEFACT_NAME = "findings.osv_scanner.json"
DEFAULT_MAX_DB_BYTES = 2 * 1024 * 1024 * 1024  # 2 GiB
# Digest budget for the offline-DB identity record (128 MiB): DBs up to this
# size are hashed whole; larger ones are hashed smallest-first and the
# record discloses the truncation.
DEFAULT_DB_DIGEST_MAX_BYTES = 128 * 1024 * 1024
DEFAULT_TIMEOUT_SEC = 120
MAX_STDOUT_BYTES = 16 * 1024 * 1024

# Version token pulled from the engine banner (``osv-scanner version 2.7.1``
# or a bare ``2.7.1``).
_ENGINE_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)")

# Characterized output contract: every released engine whose JSON format is
# in the 1.x/2.x line serialises a top-level ``results`` array unconditionally
# (Go struct tag without ``omitempty``), and a scan that found no
# vulnerabilities prints ``{"results": []}``.  A completed scan from such a
# version therefore cannot omit the key.
_RESULTS_CONTRACT_FLOOR = (1, 0, 0)


def engine_results_contract_known(version: str) -> bool:
    """True when the probed engine banner names a version whose JSON output
    contract this adapter has characterized.

    An unparseable or empty banner (a container route or a refused
    ``--version``) yields ``False``: the shape of a missing ``results`` key
    cannot be judged for an unrecorded engine, so it is disclosed rather than
    rejected.
    """
    m = _ENGINE_VERSION_RE.search(str(version or ""))
    if not m:
        return False
    return tuple(int(m.group(i)) for i in (1, 2, 3)) >= _RESULTS_CONTRACT_FLOOR


def _section(cfg: C.Config | dict | None = None) -> dict:
    raw = C.as_config(cfg).get("analyzers.osv_scanner", {})
    return raw if isinstance(raw, dict) else {}


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """True only when ``analyzers.osv_scanner.enabled`` is explicitly truthy."""
    val = _section(cfg).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def osv_scanner_bin(cfg: C.Config | dict | None = None) -> str | None:
    """Resolve the ``osv-scanner`` executable from config, PATH, or container sidecar."""
    raw = str(_section(cfg).get("binary") or "osv-scanner").strip()
    if not raw:
        raw = "osv-scanner"
    if raw.startswith("-") or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise OsvScannerStageError(
            f"invalid analyzers.osv_scanner.binary value: {raw!r}",
            outcome="unavailable",
        )
    if "/" in raw or os.sep in raw:
        cand = Path(raw)
        if not cand.is_absolute():
            cand = (C.ROOT / raw).resolve()
            if C.ROOT not in cand.parents and cand != C.ROOT:
                raise OsvScannerStageError(
                    f"relative binary path must stay under repository root: {raw}",
                    outcome="unavailable",
                )
        else:
            cand = cand.resolve()
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
        return None
    raw_path = os.environ.get("PATH") or ""
    clean_path = os.pathsep.join(p for p in raw_path.split(os.pathsep) if p and os.path.isabs(p))
    found = shutil.which(raw, path=clean_path) if clean_path else None
    if not found or not os.path.isabs(found):
        if raw == "osv-scanner":
            container_img = C.has_analyzer_container(cfg)
            if container_img:
                return f"docker:{container_img}"
        return None
    return found


def db_digest_max_bytes(cfg: C.Config | dict | None) -> int:
    """Resolve ``analyzers.osv_scanner.db_digest_max_bytes`` (0 disables DB hashing)."""
    raw = _section(cfg).get("db_digest_max_bytes", DEFAULT_DB_DIGEST_MAX_BYTES)
    if isinstance(raw, bool) or raw is None:
        return DEFAULT_DB_DIGEST_MAX_BYTES
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_DB_DIGEST_MAX_BYTES


def _offline_db_limits(cfg: C.Config | dict | None) -> tuple[str, int, int]:
    sec = _section(cfg)
    db_dir = str(sec.get("offline_db_dir") or "").strip()
    if not db_dir:
        osv_sec = (C.as_config(cfg).get("sca") or {}).get("osv") or {}
        fallback_db = str(osv_sec.get("offline_db_path") or osv_sec.get("offline_db_dir") or "").strip()
        if fallback_db and Path(fallback_db).expanduser().is_dir():
            db_dir = fallback_db
    raw_max = sec.get("max_db_bytes", DEFAULT_MAX_DB_BYTES)
    if isinstance(raw_max, bool):
        max_bytes = DEFAULT_MAX_DB_BYTES
    else:
        try:
            max_bytes = max(1, int(raw_max))
        except (TypeError, ValueError):
            max_bytes = DEFAULT_MAX_DB_BYTES

    raw_timeout = sec.get("timeout_sec", DEFAULT_TIMEOUT_SEC)
    if isinstance(raw_timeout, bool):
        timeout = DEFAULT_TIMEOUT_SEC
    else:
        try:
            timeout = max(1, int(raw_timeout))
        except (TypeError, ValueError):
            timeout = DEFAULT_TIMEOUT_SEC
    return db_dir, max_bytes, timeout


class OsvScannerStageError(C.StageUnavailable):
    """Structured OSV-Scanner stage failure carrying plugin-host outcome classification."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def measure_offline_db(
    db_dir: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_DB_BYTES,
    digest_max_bytes: int = DEFAULT_DB_DIGEST_MAX_BYTES,
) -> dict[str, Any]:
    """Measure the local OSV offline database and enforce the footprint gate.

    Raises ``OsvScannerStageError`` when the directory is unconfigured,
    missing, empty, or exceeds ``max_bytes``.

    Within ``digest_max_bytes`` (0 disables hashing entirely) the walk also
    hashes the DB files — smallest first, so the identity record covers as
    many files as the budget allows — and folds them into a deterministic
    tree digest over the sorted ``(relative path, sha256)`` pairs.  Files
    the budget does not cover are counted, not hashed, and the record says
    so (``digest_truncated``): a truncated digest is a partial identity,
    never a claim to have fingerprinted the whole DB.
    """
    raw = str(db_dir or "").strip()
    if not raw:
        raise OsvScannerStageError(
            "analyzers.osv_scanner.offline_db_dir is not configured "
            "(point it to a pre-fetched OSV offline DB directory, or configure sca.osv.offline_db_path "
            "for built-in offline OSV matching)",
            outcome="unavailable",
        )
    path = Path(raw).expanduser().resolve()
    if not path.is_dir():
        raise OsvScannerStageError(
            f"OSV offline database directory not found: {raw} "
            "(populate with `osv-scanner --download-offline-databases` or set sca.osv.offline_db_path)",
            outcome="unavailable",
        )

    total_bytes = 0
    file_count = 0
    hashed: list[tuple[str, str]] = []
    hashed_bytes = 0
    digest_truncated = False
    for root, dirs, files in os.walk(path, followlinks=False):
        # Deterministic order for both the gate and the digest: symlinked
        # directories are still excluded from traversal.
        dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
        for fname in sorted(files):
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            try:
                st = fpath.stat()
            except OSError:
                continue
            size = int(st.st_size)
            file_count += 1
            total_bytes += size
            if total_bytes > max_bytes:
                raise OsvScannerStageError(
                    f"OSV offline database exceeds measurement gate "
                    f"({total_bytes} > {max_bytes} bytes)",
                    outcome="unavailable",
                )
            if digest_max_bytes <= 0:
                continue
            if hashed_bytes + size <= digest_max_bytes:
                try:
                    hashed.append(
                        (fpath.relative_to(path).as_posix(), C.sha256_file(fpath)))
                    hashed_bytes += size
                except OSError:
                    # A file that cannot be read is not covered by the
                    # digest — the record must disclose the gap, not imply
                    # a whole-tree fingerprint.
                    digest_truncated = True
            else:
                digest_truncated = True

    if file_count == 0 or total_bytes == 0:
        raise OsvScannerStageError(
            f"OSV offline database directory is empty: {raw}",
            outcome="unavailable",
        )

    out: dict[str, Any] = {
        "path": str(path),
        "files": file_count,
        "bytes": total_bytes,
        "max_bytes": max_bytes,
    }
    if digest_max_bytes <= 0:
        out["digest_disabled"] = True
        return out
    if hashed:
        tree = hashlib.sha256()
        for rel, fdigest in sorted(hashed):
            tree.update(rel.encode("utf-8", errors="replace"))
            tree.update(b"\0")
            tree.update(fdigest.encode("ascii"))
            tree.update(b"\0")
        out["digest"] = {
            "sha256": tree.hexdigest(),
            "files": len(hashed),
            "bytes": hashed_bytes,
        }
    out["digest_truncated"] = digest_truncated
    return out


def _severity_from_vuln(vuln: dict) -> tuple[str, float | None]:
    cvss_score: float | None = None
    severities = vuln.get("severity") or []
    if isinstance(severities, list):
        for s_item in severities:
            if not isinstance(s_item, dict):
                continue
            # Shared with the built-in OSV client: finite/range-validated
            # numeric scores plus CVSS 3.x and 4.0 vector parsing.
            cvss_score = OSV.parse_osv_severity_entry(s_item.get("score"))
            if cvss_score is not None:
                break

    db_spec = vuln.get("database_specific") or {}
    db_sev = db_spec.get("severity") if isinstance(db_spec, dict) else None
    sev: str | None = None
    if isinstance(db_sev, str) and db_sev.strip():
        s = db_sev.strip().lower()
        if "crit" in s:
            sev = "critical"
        elif "high" in s:
            sev = "high"
        elif "med" in s or "mod" in s:
            sev = "medium"
        elif "low" in s:
            sev = "low"

    if sev is None:
        if cvss_score is not None:
            sev = (
                "critical" if cvss_score >= 9.0
                else "high" if cvss_score >= 7.0
                else "medium" if cvss_score >= 4.0
                else "low"
            )
        else:
            sev = "medium"
    return sev, cvss_score


def parse_osv_scanner_output(payload: dict) -> list[dict]:
    """Convert ``osv-scanner --format json`` output into SecAudit findings.

    A non-list ``results`` degrades to an empty list here; the stage driver
    (``scan_apk``) enforces the documented output contract before calling, so
    malformed top-level shapes fail there rather than reading as zero
    findings.  Malformed entries *inside* an otherwise-valid ``results`` array
    are skipped with a disclosed count instead of silently dropped.
    """
    findings: list[dict] = []
    results = payload.get("results") or []
    if not isinstance(results, list):
        return findings

    skipped_shapes = 0
    for res in results:
        if not isinstance(res, dict):
            skipped_shapes += 1
            continue
        packages = res.get("packages") or []
        if not isinstance(packages, list):
            skipped_shapes += 1
            continue
        for pkg_entry in packages:
            if not isinstance(pkg_entry, dict):
                skipped_shapes += 1
                continue
            pkg_info = pkg_entry.get("package") or {}
            if not isinstance(pkg_info, dict):
                pkg_info = {}
            dep_name = str(pkg_info.get("name") or "unknown").strip() or "unknown"
            version = str(pkg_info.get("version") or "").strip()
            vulns = pkg_entry.get("vulnerabilities") or []
            if not isinstance(vulns, list):
                skipped_shapes += 1
                continue
            for v in vulns:
                if not isinstance(v, dict):
                    continue
                vuln_id = str(v.get("id") or "").strip()
                if not vuln_id:
                    continue
                aliases = [
                    str(a).strip()
                    for a in (v.get("aliases") or [])
                    if str(a).strip()
                ]
                if vuln_id not in aliases:
                    aliases.append(vuln_id)
                if vuln_id.upper().startswith("CVE-"):
                    cve = vuln_id
                else:
                    cve = next(
                        (a for a in aliases if a.upper().startswith("CVE-")),
                        vuln_id,
                    )

                sev, cvss_score = _severity_from_vuln(v)
                summary = str(v.get("summary") or v.get("details") or "").strip()
                evidence = f"{vuln_id}: {summary[:300]}".strip()
                snippet = f"{dep_name} {version}".strip() if version else dep_name

                refs: list[str] = []
                for r in (v.get("references") or []):
                    if isinstance(r, dict) and r.get("url"):
                        refs.append(str(r["url"]))
                    elif isinstance(r, str):
                        refs.append(r)
                refs = refs[:5]

                db_spec = v.get("database_specific") or {}
                cwes: list[str] = []
                if isinstance(db_spec, dict) and isinstance(db_spec.get("cwes"), list):
                    cwes = [str(c) for c in db_spec["cwes"]]

                findings.append({
                    "rule_id": "SCA-OSV",
                    "title": f"{cve} in {dep_name}",
                    "severity": sev,
                    "masvs": "MASVS-CODE-3",
                    "confidence": "confirmed",
                    "evidence": evidence,
                    "location": dep_name,
                    "dependency": dep_name,
                    "snippet": snippet,
                    "cvss": cvss_score,
                    "cve": cve,
                    "osv_id": vuln_id,
                    "aliases": sorted(set(aliases)),
                    "cwes": cwes,
                    "references": refs,
                    "version": version,
                    "source": "osv_scanner",
                })
    if skipped_shapes:
        C.warn(
            f"osv_scanner: skipped {skipped_shapes} malformed "
            "result/package shape(s) in engine output"
        )
    return findings


def _sbom_input_sha(sbom_path: Path) -> str:
    """The app SHA-256 an existing CycloneDX SBOM was built from ("" when absent).

    Same freshness record the SBOM stage itself verifies against before reusing
    a Syft export: an SBOM whose app component names no digest, or a digest
    from another build of this package, must not be matched against the
    current target's dependency inventory.
    """
    doc = C.read_json(sbom_path)
    if not isinstance(doc, dict):
        return ""
    app_comp = (doc.get("metadata") or {}).get("component") or {}
    for h in app_comp.get("hashes") or []:
        if isinstance(h, dict) and str(h.get("alg") or "").upper() == "SHA-256":
            return AC._sha256_hex(h.get("content"))
    return ""


# One short probe for the engine's version banner, charged against the scan
# budget (see scan_apk); never a separate stage budget.
_VERSION_PROBE_TIMEOUT_SEC = 10


def engine_version(binary: str, *, timeout: int = 10) -> str:
    """Best-effort ``osv-scanner`` version string ("" when unavailable).

    One bounded probe, never fatal: an engine that refuses ``--version`` (or a
    container-wrapped binary, which would need a whole container spin-up just
    for the banner) leaves the record empty instead of failing the scan.
    """
    if not binary or binary.startswith("docker:"):
        return ""
    try:
        # Version banner is parsed for the recorded tool_versions, so the
        # capture must stay byte-exact (masking opt-out).
        proc = C.run([binary, "--version"], timeout=timeout, redact_output=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    out = (getattr(proc, "stdout", "") or "").strip().splitlines()
    if not out:
        return ""
    line = out[0].strip()
    return line[:80] if line else ""


def scan_apk(
    apk: Path,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
    _timeout_cap: float | None = None,
) -> dict:
    """Run ``osv-scanner --offline`` over an APK's SBOM and persist canonical findings."""
    c = C.as_config(cfg)
    if not is_enabled(c):
        raise OsvScannerStageError(
            "disabled by config (analyzers.osv_scanner.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise OsvScannerStageError(f"target APK not found: {apk}", outcome="unavailable")

    db_dir, max_bytes, timeout = _offline_db_limits(c)
    if _timeout_cap is not None:
        timeout = max(1, min(int(timeout), int(_timeout_cap)))
    db_stats = measure_offline_db(
        db_dir, max_bytes=max_bytes, digest_max_bytes=db_digest_max_bytes(c))

    binary = osv_scanner_bin(c)
    # When the analyzer sidecar route runs the engine, capture the image's
    # immutable identity up front so the artefact can record exactly what
    # executed (never re-resolved after the fact).
    container_identity: dict[str, str] | None = (
        C.analyzer_container_identity(c)
        if binary and binary.startswith("docker:") else None
    )
    if not binary:
        raise OsvScannerStageError(
            "osv-scanner binary not found on PATH "
            "(install osv-scanner or use built-in sca.osv.offline_db_path for air-gapped OSV matching)",
            outcome="unavailable",
        )

    # Engine-version probe before the scan, charged against the same budget:
    # whatever the banner cost is taken off the scan's timeout, so the child's
    # total runtime stays within the stage/outer budget it was launched with
    # and a slow banner can never push an otherwise-successful scan over the
    # plugin host's kill line.
    probe_started = time.monotonic()
    scanner_version = engine_version(binary, timeout=_VERSION_PROBE_TIMEOUT_SEC)
    probe_elapsed = time.monotonic() - probe_started
    timeout = max(5.0, timeout - probe_elapsed)

    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    base.mkdir(parents=True, exist_ok=True)
    sbom_path = base / SB.CDX_FILENAME
    target_ident = AC.current_target(base, cfg=c)
    apk_sha = AC.hash_input_file(apk_path) if apk_path.is_file() else ""
    if target_ident.known and apk_sha and apk_sha not in target_ident.accepted_hashes:
        # The input file at apk_path no longer matches inventory.json; check
        # the cached SBOM against the actual input bytes instead of trusting a
        # stale inventory record.
        accepted_hashes: frozenset[str] = frozenset({apk_sha})
    else:
        accepted_hashes = target_ident.accepted_hashes
    sbom_input_sha = ""
    if sbom_path.is_file():
        sbom_input_sha = _sbom_input_sha(sbom_path)
        if target_ident.known and sbom_input_sha not in accepted_hashes:
            # The cached SBOM describes another build of this package (or
            # carries no app digest at all): regenerate rather than match
            # another build's dependency inventory.
            C.warn(
                "osv_scanner: cached SBOM is not tied to this target's input "
                f"hash (recorded {sbom_input_sha[:16] or 'none'}...); regenerating"
            )
            SB.export_sbom(apk_path, cfg=c, workdir=base)
            sbom_input_sha = _sbom_input_sha(sbom_path)
    else:
        SB.export_sbom(apk_path, cfg=c, workdir=base)
        sbom_input_sha = _sbom_input_sha(sbom_path)

    container_name = ""
    if binary.startswith("docker:"):
        image = binary[len("docker:"):]
        container_name = f"secaudit-osv-{os.getpid()}-{secrets.token_hex(4)}"
        cmd = C.docker_analyzer_run_cmd(
            image,
            [
                "osv-scanner",
                "scan",
                "--offline",
                "--offline-vulnerabilities",
                "--format",
                "json",
                "--sbom",
                "/sbom/sbom.cdx.json",
            ],
            mounts=((sbom_path, "/sbom/sbom.cdx.json"), (db_stats["path"], "/osv-db")),
            env={"OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY": "/osv-db"},
            container_name=container_name,
        )
    else:
        cmd = [
            binary,
            "--offline",
            "--local-db-path",
            db_stats["path"],
            "--format",
            "json",
            "--sbom",
            str(sbom_path),
        ]
    try:
        proc = C.run(
            cmd,
            timeout=timeout,
            progress_label="osv-scanner",
            # --format json output is parsed below, so the capture must stay
            # byte-exact (masking opt-out; parsed CVE data is redacted again
            # at report load/render).
            redact_output=False,
        )
    except subprocess.TimeoutExpired as exc:
        if container_name:
            C.docker_rm_force(container_name)
        raise OsvScannerStageError(
            f"osv-scanner timed out after {timeout}s",
            outcome="timeout",
        ) from exc
    except FileNotFoundError as exc:
        raise OsvScannerStageError(
            f"osv-scanner binary not found: {C.redact(str(exc))}",
            outcome="unavailable",
        ) from exc
    except OSError as exc:
        raise OsvScannerStageError(
            f"cannot run osv-scanner: {C.redact(str(exc))}",
            outcome="error",
        ) from exc

    if proc.returncode == 124:
        if container_name:
            C.docker_rm_force(container_name)
        raise OsvScannerStageError(
            f"osv-scanner timed out after {timeout}s",
            outcome="timeout",
        )

    stdout = proc.stdout or ""
    if len(stdout.encode("utf-8", errors="replace")) > MAX_STDOUT_BYTES:
        raise OsvScannerStageError(
            f"osv-scanner output exceeded {MAX_STDOUT_BYTES} bytes",
            outcome="error",
        )

    # osv-scanner returns 0 (no vulns) and 1 (vulns found); >1 indicates error.
    if proc.returncode not in (0, 1):
        detail = C.redact((proc.stderr or stdout).strip()[-200:])
        raise OsvScannerStageError(
            f"osv-scanner failed (exit {proc.returncode}): {detail}",
            outcome="error",
        )

    # osv-scanner exits 1 when it has *found* vulnerabilities, so a non-zero
    # exit that produced no JSON at all is a crashed tool, not a clean "0 vulns"
    # run. Guard against a binary that dies at startup (exit 1, empty stdout)
    # silently masquerading as `ok` with zero findings - the same false-negative
    # class as the Semgrep guard. Exit 1 *with* JSON still parses below.
    if proc.returncode != 0 and not stdout.strip():
        detail = C.redact((proc.stderr or f"exit status {proc.returncode}").strip()[-200:])
        raise OsvScannerStageError(
            f"osv-scanner exited {proc.returncode} with no output: {detail}",
            outcome="error",
        )

    try:
        payload = json.loads(stdout) if stdout.strip() else {}
    except ValueError as exc:
        raise OsvScannerStageError(
            f"osv-scanner returned invalid JSON: {exc}",
            outcome="error",
        ) from exc
    if not isinstance(payload, dict):
        raise OsvScannerStageError(
            "osv-scanner JSON output must be an object",
            outcome="error",
        )

    # Output conformance: a no-vulnerability run from a characterized engine
    # prints an empty "results" array, which stays a valid clean response.
    # A completed scan from such a version cannot omit the key or ship a
    # non-array value, so those shapes are tool failures, never silent
    # zero-finding runs.  When the engine banner names no usable version the
    # contract cannot be established, so the gap is disclosed instead of
    # assumed either way.
    if "results" not in payload:
        if engine_results_contract_known(scanner_version):
            raise OsvScannerStageError(
                "osv-scanner output is missing the documented 'results' array "
                f"(engine version {scanner_version!r} always emits it, empty "
                "when no vulnerability is found)",
                outcome="error",
            )
        C.warn(
            "osv_scanner: output carries no 'results' key and the engine "
            f"version could not be established ({scanner_version or 'unknown'}); "
            "recording zero findings without claiming a verified clean scan"
        )
    elif not isinstance(payload["results"], list):
        raise OsvScannerStageError(
            "osv-scanner 'results' must be an array",
            outcome="error",
        )

    findings = parse_osv_scanner_output(payload)
    findings = SB.dedupe_cves(findings)
    findings = C.redact_data(findings)
    findings = SC.adapt_findings(
        findings,
        engine="osv_scanner",
        artefact=ARTEFACT_NAME,
    )

    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": "osv_scanner",
        "offline": True,
        "offline_db": C.redact_data(db_stats),
        "sbom_input_sha256": sbom_input_sha,
        # Engine + offline-corpus provenance in the shape the plugin host
        # forwards into the run manifest (shallow str->str; empty values are
        # omitted).  The version was probed before the scan and charged
        # against the same budget; the DB identity itself (path footprint,
        # file count, byte size, bounded tree digest) is the offline_db
        # block above, and a container-routed run records the sidecar's
        # image reference and immutable image ID.
        "tool_versions": C.provenance_tool_versions(
            (("osv-scanner", scanner_version),),
            container=container_identity,
        ),
        "findings": findings,
        "assessment": AC.assessment_block(base, apk=apk_path, cfg=c),
        "generated_at": C.now_iso(),
    }
    C.write_json(base / ARTEFACT_NAME, C.redact_data(doc))
    return doc
