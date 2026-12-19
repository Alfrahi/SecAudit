"""Optional Semgrep subprocess analyzer plugin (local rules only).

Semgrep (LGPL-2.1-or-later engine) is invoked strictly as an external
subprocess (``semgrep scan --json --metrics=off``) against decoded/decompiled
work-directory trees.  Because Semgrep Registry rules carry non-OSI terms
restricting redistribution and requiring network access, this adapter enforces
**local rules only**: remote URLs, ``auto``, and registry packs (``p/...``,
``r/...``) are rejected before launch, and local rule paths must stay inside
the repository boundary.

Findings pass through ``rules_code.classify_path()`` third-party/platform
filtering, ``common.redact()``, and ``schema.adapt_findings()`` before
persisting ``findings.semgrep.json``.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

from . import assessment_context as AC
from . import common as C
from . import masvs_taxonomy as MT
from . import rules_code as RC
from . import schema as SC
from . import static_common as ST_COMMON

ARTEFACT_NAME = "findings.semgrep.json"
DEFAULT_RULES_DIR = "audit/plugins/semgrep/rules"
DEFAULT_TIMEOUT_SEC = 180
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024

PLUGIN_LICENSE_NOTE = (
    "Semgrep (LGPL-2.1-or-later engine) is an optional external dependency "
    "invoked strictly via subprocess using locally authored rules only; "
    "Semgrep Registry rules are never fetched, imported, or redistributed."
)

_SEMGREP_SEV_MAP = {
    "ERROR": "high",
    "WARNING": "medium",
    "INFO": "info",
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
}

_ALLOWED_CONFIDENCES = frozenset({"confirmed", "likely", "potential"})
_ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
_REMOTE_CONFIG_RE = re.compile(r"^(?:https?://|[pr]/|auto$)", re.IGNORECASE)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")


def _section(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    raw = C.as_config(cfg).get("analyzers.semgrep", {})
    return raw if isinstance(raw, dict) else {}


def is_enabled(cfg: C.Config | dict | None = None) -> bool:
    """Return True only when ``analyzers.semgrep.enabled`` is explicitly truthy."""
    val = _section(cfg).get("enabled", False)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


def semgrep_bin(cfg: C.Config | dict | None = None) -> str | None:
    """Locate the ``semgrep`` CLI executable without probing CWD for bare names.

    Relative paths containing a separator are resolved strictly against
    ``common.ROOT`` rather than the child's working directory or ``PATH``.
    """
    sec = _section(cfg)
    raw_bin = str(sec.get("binary") or sec.get("bin") or "semgrep").strip()
    if not raw_bin:
        return None
    cand = Path(raw_bin)
    if cand.is_absolute():
        return str(cand.resolve()) if cand.is_file() and os.access(cand, os.X_OK) else None
    if os.sep in raw_bin or "/" in raw_bin:
        repo_cand = C.ROOT / cand
        return str(repo_cand.resolve()) if repo_cand.is_file() and os.access(repo_cand, os.X_OK) else None
    venv_cand = Path(sys.executable).resolve().parent / raw_bin
    if venv_cand.is_file() and os.access(venv_cand, os.X_OK):
        return str(venv_cand)
    alt_cand = C.analyzers_venv_bin(raw_bin)
    if alt_cand:
        return alt_cand
    return shutil.which(raw_bin)


class SemgrepStageError(C.StageUnavailable):
    """Structured Semgrep stage failure carrying plugin-host outcome classification."""

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def resolve_rules_dir(
    cfg: C.Config | dict | None = None,
    *,
    _rules_root: Path | None = None,
) -> Path:
    """Resolve and validate the local Semgrep rules directory or YAML file.

    Remote URLs, ``auto``, and registry rule identifiers (``p/...``, ``r/...``)
    are rejected so Semgrep never contacts the Semgrep Registry or executes
    registry-licensed rules.  Local paths must stay within ``common.ROOT``
    (``_rules_root`` is reserved for test isolation).
    """
    sec = _section(cfg)
    raw = str(sec.get("rules_dir") or DEFAULT_RULES_DIR).strip()
    if not raw:
        raise SemgrepStageError(
            "analyzers.semgrep.rules_dir must not be empty",
            outcome="unavailable",
        )
    if _REMOTE_CONFIG_RE.match(raw) or "://" in raw:
        raise SemgrepStageError(
            f"Semgrep remote/registry rules are forbidden (local rules only): {raw}",
            outcome="error",
        )
    boundary = (Path(_rules_root) if _rules_root is not None else C.ROOT).resolve()
    p = Path(raw).expanduser()
    if not p.is_absolute():
        p = boundary / p
    resolved = p.resolve()
    try:
        resolved.relative_to(boundary)
    except ValueError as exc:
        raise SemgrepStageError(
            f"Semgrep local rules path escapes repository boundary {boundary}: {raw}",
            outcome="error",
        ) from exc
    if not resolved.exists():
        raise SemgrepStageError(
            f"local Semgrep rules path not found: {raw}",
            outcome="unavailable",
        )
    if resolved.is_file():
        if resolved.suffix.lower() not in (".yaml", ".yml"):
            raise SemgrepStageError(
                f"local Semgrep rules file must be YAML (.yaml/.yml): {raw}",
                outcome="error",
            )
        return resolved
    if resolved.is_dir():
        has_yaml = any(
            f.is_file() and f.suffix.lower() in (".yaml", ".yml")
            for f in resolved.rglob("*")
        )
        if not has_yaml:
            raise SemgrepStageError(
                f"local Semgrep rules directory has no YAML rules: {raw}",
                outcome="unavailable",
            )
        return resolved
    raise SemgrepStageError(
        f"local Semgrep rules path is not a file or directory: {raw}",
        outcome="error",
    )


def _timeout_sec(cfg: C.Config | dict | None = None) -> int:
    raw = _section(cfg).get("timeout_sec", DEFAULT_TIMEOUT_SEC)
    if isinstance(raw, bool):
        return DEFAULT_TIMEOUT_SEC
    try:
        return max(1, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_TIMEOUT_SEC


def _max_output_bytes(cfg: C.Config | dict | None = None) -> int:
    raw = _section(cfg).get("max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)
    if isinstance(raw, bool):
        return DEFAULT_MAX_OUTPUT_BYTES
    try:
        return max(1024, int(raw))
    except (TypeError, ValueError):
        return DEFAULT_MAX_OUTPUT_BYTES


def _kill_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate the child and its entire process group (best-effort)."""
    try:
        if os.name == "posix":
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        else:  # pragma: no cover - non-POSIX
            proc.kill()
    except (ProcessLookupError, OSError):
        try:
            proc.kill()
        except Exception:
            pass


def _run_semgrep(cmd: list[str], *, timeout: int) -> subprocess.CompletedProcess[str]:
    """Execute Semgrep in its own process group so timeouts reap worker processes."""
    popen_kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "errors": "replace",
    }
    if os.name == "posix":
        popen_kwargs["start_new_session"] = True
    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_tree(proc)
        try:
            out, err = proc.communicate(timeout=5)
        except Exception:
            out, err = "", ""
        msg = f"timeout after {timeout}s"
        err_tail = (err or "").strip()
        return subprocess.CompletedProcess(
            cmd,
            124,
            out or "",
            f"{err_tail}\n{msg}" if err_tail else msg,
        )
    return subprocess.CompletedProcess(
        cmd,
        proc.returncode if proc.returncode is not None else -1,
        out or "",
        err or "",
    )


def _clean_text(val: Any, limit: int = 300) -> str:
    text = _CTRL_CHARS_RE.sub(" ", str(val or "")).strip()
    if len(text) > limit:
        text = text[:limit] + "..."
    return C.redact(text)


def _relative_location(raw_path: Any, workdir: Path | None) -> str:
    raw_s = str(raw_path or "").strip()
    if not raw_s:
        return "unknown"
    p = Path(raw_s)
    if workdir is not None:
        try:
            return p.resolve().relative_to(Path(workdir).resolve()).as_posix()
        except (OSError, ValueError):
            pass
    norm = raw_s.replace("\\", "/")
    for marker in ("jadx/sources/", "apktool/smali/", "apktool/res/", "apktool/"):
        idx = norm.find(marker)
        if idx >= 0:
            return norm[idx:]
    return p.name if p.is_absolute() else norm


def _skip_packages(cfg: C.Config | dict | None = None) -> list[str]:
    """Normalize configured third-party skip prefixes to slash-delimited segments."""
    c = C.as_config(cfg)
    raw = c.get("scan.skip_thirdparty_paths", [])
    if not isinstance(raw, list) or not raw:
        return list(RC.SKIP_PACKAGES)
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item.strip():
            continue
        norm = item.strip().replace("\\", "/")
        if "/" not in norm and "." in norm:
            norm = norm.replace(".", "/")
        norm = norm.lstrip("/")
        if not norm.endswith("/"):
            norm += "/"
        if norm not in out:
            out.append(norm)
    return out


def _classify_semgrep_path(
    rel_loc: str,
    *,
    app_package: str = "",
    skip_pkgs: list[str] | None = None,
) -> tuple[str, str]:
    """Classify a workdir-relative path with the same semantics as static_scan_code."""
    norm = rel_loc.replace("\\", "/").lstrip("/")
    if norm.startswith("apktool/") and not norm.startswith(("apktool/res/", "apktool/AndroidManifest.xml")):
        norm = norm[len("apktool/"):]
    return RC.classify_path(norm, app_package=app_package, extra=skip_pkgs)


def _apk_scan_targets(base: Path) -> list[Path]:
    """Collect scan roots, preferring jadx Java/Kotlin over smali to prevent duplicates."""
    targets: list[Path] = []
    jadx_src = base / "jadx" / "sources"
    has_jadx_sources = jadx_src.is_dir() and any(
        p.is_file() and p.suffix in (".java", ".kt") for p in jadx_src.rglob("*")
    )
    if has_jadx_sources:
        targets.append(jadx_src)
    apktool_dir = base / "apktool"
    if apktool_dir.is_dir():
        manifest = apktool_dir / "AndroidManifest.xml"
        if manifest.is_file():
            targets.append(manifest)
        res_dir = apktool_dir / "res"
        if res_dir.is_dir():
            targets.append(res_dir)
        if not has_jadx_sources:
            for smali_dir in sorted(apktool_dir.iterdir()):
                if smali_dir.is_dir() and smali_dir.name.startswith("smali"):
                    targets.append(smali_dir)
    return targets


def _context_at_line(
    workdir: Path | None,
    rel_loc: str,
    line_int: int,
    file_cache: dict[str, tuple[str, list[int]] | None],
) -> tuple[str, str, str]:
    """Extract ``(cls, method, smali_class)`` from on-disk jadx source when present."""
    if workdir is None or line_int <= 0 or not rel_loc.endswith((".java", ".kt")):
        return ("", "", "")
    cached = file_cache.get(rel_loc)
    if rel_loc not in file_cache:
        cand = Path(workdir) / rel_loc
        if cand.is_file() and not cand.is_symlink():
            try:
                txt = cand.read_text(encoding="utf-8", errors="replace")
                offsets = [0]
                for ln in txt.splitlines(keepends=True):
                    offsets.append(offsets[-1] + len(ln))
                cached = (txt, offsets)
            except Exception:
                cached = None
        file_cache[rel_loc] = cached
    if not cached:
        return ("", "", "")
    txt, offsets = cached
    idx = offsets[min(max(line_int - 1, 0), len(offsets) - 1)]
    rel_src = rel_loc.split("jadx/sources/", 1)[-1] if "jadx/sources/" in rel_loc else rel_loc
    return ST_COMMON._extract_java_kotlin_context(txt, idx, rel_src)


def parse_semgrep_output(
    payload: dict[str, Any],
    *,
    workdir: Path | None = None,
    app_package: str = "",
    cfg: C.Config | dict | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Convert ``semgrep scan --json`` output into SecAudit finding dicts."""
    if not isinstance(payload, dict):
        raise ValueError("Semgrep JSON root must be an object")
    results = payload.get("results")
    if results is None:
        results = []
    if not isinstance(results, list):
        raise ValueError("Semgrep JSON 'results' must be a list")

    c = C.as_config(cfg)
    include_sdk = bool(c.get("scan.include_sdk_scan", False))
    skip_pkgs = _skip_packages(c)

    resolved_pkg = str(app_package or "").strip()
    if not resolved_pkg and workdir is not None:
        inv = C.read_json(Path(workdir) / "inventory.json") or {}
        if isinstance(inv, dict):
            resolved_pkg = str(inv.get("package") or "").strip()

    findings: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    skipped_sdk = 0
    skipped_platform = 0
    seen_hits: set[tuple[str, str, int]] = set()
    file_cache: dict[str, tuple[str, list[int]] | None] = {}
    try:
        loc_cap = max(1, int(c.get("report.evidence_locations", 15)))
    except (TypeError, ValueError):
        loc_cap = 15
    for item in results:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id") or "").strip()
        if not check_id:
            continue
        # Strip directory prefix if Semgrep emits path-qualified check_ids.
        rule_id = check_id.rsplit(".", 1)[-1].strip() or check_id

        extra = item.get("extra") if isinstance(item.get("extra"), dict) else {}
        meta = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}

        rel_loc = _relative_location(item.get("path"), workdir)
        origin, sdk_pkg = _classify_semgrep_path(
            rel_loc,
            app_package=resolved_pkg,
            skip_pkgs=skip_pkgs,
        )
        if origin == "platform":
            skipped_platform += 1
            continue
        if origin == "sdk" and not include_sdk:
            skipped_sdk += 1
            continue

        start = item.get("start") if isinstance(item.get("start"), dict) else {}
        line_no = start.get("line")
        try:
            line_int = int(line_no) if line_no is not None else 0
        except (TypeError, ValueError):
            line_int = 0

        canonical_override = str(meta.get("canonical_rule_id") or "").strip()
        canon_key = canonical_override or SC._canonical_rule_id(rule_id)
        dedupe_key = (canon_key, rel_loc, line_int)
        if dedupe_key in seen_hits:
            continue
        seen_hits.add(dedupe_key)

        raw_sev = str(meta.get("secaudit_severity") or extra.get("severity") or "WARNING").strip()
        sev = _SEMGREP_SEV_MAP.get(raw_sev.upper(), raw_sev.lower())
        if sev not in _ALLOWED_SEVERITIES:
            sev = "medium"

        conf = str(meta.get("confidence") or "potential").strip().lower()
        if conf not in _ALLOWED_CONFIDENCES:
            conf = "potential"

        masvs = str(meta.get("masvs") or "").strip()
        if masvs and not MT.is_valid_masvs(masvs):
            masvs = ""

        cwe = str(meta.get("cwe") or "").strip()
        message = _clean_text(extra.get("message") or rule_id, limit=300)
        lines_snip = _clean_text(extra.get("lines") or "", limit=400)
        loc_str = f"{rel_loc}:{line_int}" if line_int > 0 else rel_loc
        ctx_cls, ctx_method, ctx_smali = _context_at_line(workdir, rel_loc, line_int, file_cache)
        loc_entry: dict[str, Any] = {"file": C.redact(rel_loc)}
        if line_int > 0:
            loc_entry["line"] = line_int
        if lines_snip:
            loc_entry["snippet"] = lines_snip
        if ctx_cls:
            loc_entry["cls"] = ctx_cls
        if ctx_method:
            loc_entry["method"] = ctx_method
        if ctx_smali:
            loc_entry["smali_class"] = ctx_smali

        group_key = (canon_key, rel_loc)
        existing = grouped.get(group_key)
        if existing is not None:
            existing["occurrences"] = int(existing.get("occurrences", 1)) + 1
            if C.SEV_ORDER.get(sev, 0) > C.SEV_ORDER.get(str(existing.get("severity") or "info"), 0):
                existing["severity"] = sev
            locs_list = existing.setdefault("locations", [])
            if len(locs_list) < loc_cap:
                locs_list.append(loc_entry)
            else:
                existing["locations_truncated"] = True
            continue

        finding_doc: dict[str, Any] = {
            "rule_id": rule_id,
            "title": message,
            "severity": sev,
            "masvs": masvs,
            "cwe": cwe,
            "confidence": conf,
            "evidence": message,
            "location": C.redact(loc_str),
            "locations": [loc_entry],
            "occurrences": 1,
            "snippet": lines_snip,
            "origin": origin,
            "sdk_package": sdk_pkg,
            "source": "semgrep",
        }
        if canon_key and canon_key != rule_id:
            finding_doc["canonical_rule_id"] = canon_key
        if ctx_cls:
            finding_doc["cls"] = ctx_cls
        if ctx_method:
            finding_doc["method"] = ctx_method
        if ctx_smali:
            finding_doc["smali_class"] = ctx_smali
        grouped[group_key] = finding_doc
        findings.append(finding_doc)

    semgrep_ver = _clean_text(payload.get("version") or "", limit=32)
    errors = payload.get("errors") if isinstance(payload.get("errors"), list) else []
    meta_out = {
        "semgrep_version": semgrep_ver,
        "errors_count": len(errors),
        "skipped_thirdparty": skipped_sdk,
        "skipped_platform": skipped_platform,
    }
    return findings, meta_out


def _tree_target_verdict(base: Path, cfg: C.Config | dict | None) -> tuple[str, str]:
    """Verdict for the decoded/decompiled trees against the current target.

    The trees are derived from the build the static stage decoded, so the
    freshest provenance is that stage's own result; the work directory's
    recorded inventory digest is the fallback.  When the current target hash
    is unknown there is nothing to compare against and the verdict degrades to
    ``unverified`` (the pre-identity behavior) instead of inventing a match.
    """
    ident = AC.current_target(base, cfg=cfg)
    if not ident.known:
        return AC.UNVERIFIED, ""
    static_doc = C.read_json(base / "static.json") or {}
    inv: dict = {}
    doc_target = AC.doc_target_identity(static_doc, "hash")
    if doc_target is None:
        inv = C.read_json(base / "inventory.json") or {}
        if not isinstance(inv, dict):
            inv = {}
        doc_target = AC.doc_target_identity(inv, "sha256")
    if doc_target is None:
        return (
            AC.LEGACY,
            "decoded sources record no target hash; run the static stage for this build",
        )
    if not doc_target.get("package"):
        doc_target = {
            **doc_target,
            "package": str(static_doc.get("package") or inv.get("package") or ""),
        }
    return AC.compare_target(doc_target, ident)


def scan_apk(
    apk: Path | str,
    *,
    cfg: C.Config | dict | None = None,
    workdir: Path | str | None = None,
    _rules_root: Path | None = None,
) -> dict[str, Any]:
    """Run ``semgrep scan`` with local rules over decoded/decompiled APK trees."""
    c = C.as_config(cfg)
    if not is_enabled(c):
        raise SemgrepStageError(
            "disabled by config (analyzers.semgrep.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise SemgrepStageError(f"target APK not found: {apk}", outcome="unavailable")

    rules_path = resolve_rules_dir(c, _rules_root=_rules_root)
    binary = semgrep_bin(c)
    if not binary:
        configured = str(_section(c).get("binary") or _section(c).get("bin") or "semgrep").strip()
        raise SemgrepStageError(
            f"semgrep binary not found ({_clean_text(configured or 'semgrep', limit=120)})",
            outcome="unavailable",
        )

    base = (Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)).resolve()
    base.mkdir(parents=True, exist_ok=True)

    targets = _apk_scan_targets(base)
    if not targets:
        raise SemgrepStageError(
            "no decoded or decompiled sources found under workdir; run static stage first",
            outcome="unavailable",
        )

    verdict, verdict_reason = _tree_target_verdict(base, c)
    if verdict in (AC.STALE, AC.FOREIGN, AC.LEGACY):
        raise SemgrepStageError(
            f"decoded sources are not verifiably from this build: {verdict_reason}",
            outcome="unavailable",
        )

    timeout = _timeout_sec(c)
    max_bytes = _max_output_bytes(c)

    with tempfile.TemporaryDirectory(prefix="secaudit-semgrep-") as tmp_dir:
        out_file = Path(tmp_dir) / "semgrep.json"
        cmd = [
            binary,
            "scan",
            "--json",
            "--output",
            str(out_file),
            "--metrics=off",
            "--no-git-ignore",
            "--disable-version-check",
            "--config",
            str(rules_path),
            *[str(t) for t in targets],
        ]
        try:
            proc = _run_semgrep(cmd, timeout=timeout)
        except FileNotFoundError as exc:
            raise SemgrepStageError(
                f"semgrep binary not found: {C.redact(str(exc))}",
                outcome="unavailable",
            ) from exc
        except OSError as exc:
            raise SemgrepStageError(
                f"cannot run semgrep: {C.redact(str(exc))}",
                outcome="error",
            ) from exc

        if proc.returncode == 124:
            raise SemgrepStageError(
                f"semgrep timed out after {timeout}s",
                outcome="timeout",
            )

        if proc.returncode not in (0, 1):
            detail = _clean_text(
                proc.stderr or proc.stdout or f"exit status {proc.returncode}",
                limit=200,
            )
            raise SemgrepStageError(
                f"semgrep failed (exit {proc.returncode}): {detail}",
                outcome="error",
            )

        if out_file.is_file():
            out_size = out_file.stat().st_size
            if out_size > max_bytes:
                raise SemgrepStageError(
                    f"semgrep output exceeded {max_bytes} bytes ({out_size})",
                    outcome="error",
                )
            raw_json = out_file.read_text(encoding="utf-8", errors="replace")
        else:
            raw_json = proc.stdout or ""
            raw_size = len(raw_json.encode("utf-8", errors="replace"))
            if raw_size > max_bytes:
                raise SemgrepStageError(
                    f"semgrep output exceeded {max_bytes} bytes ({raw_size})",
                    outcome="error",
                )

        # semgrep exits 1 when it has *found* matches, so a non-zero exit that
        # produced no results payload at all is a crashed tool, not a clean
        # "0 findings" run: it never wrote its --output file and emitted no
        # JSON. Without this guard a binary that dies at import (exit 1, empty
        # stdout) silently masquerades as `ok` with zero findings - a false
        # negative. A non-zero exit *with* a payload is still parsed normally
        # below, so a genuine findings-bearing exit-1 keeps working.
        if proc.returncode != 0 and not raw_json.strip():
            detail = _clean_text(proc.stderr or f"exit status {proc.returncode}", limit=200)
            raise SemgrepStageError(
                f"semgrep exited {proc.returncode} with no results output: {detail}",
                outcome="error",
            )

    try:
        payload = json.loads(raw_json) if raw_json.strip() else {}
    except ValueError as exc:
        raise SemgrepStageError(
            f"semgrep returned invalid JSON: {exc}",
            outcome="error",
        ) from exc

    try:
        raw_findings, meta = parse_semgrep_output(payload, workdir=base, cfg=c)
    except ValueError as exc:
        raise SemgrepStageError(
            f"invalid semgrep output structure: {exc}",
            outcome="error",
        ) from exc

    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine="semgrep",
        artefact=ARTEFACT_NAME,
        tool_version=meta.get("semgrep_version", ""),
        apk_sha256=apk_sha,
    )

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": "semgrep",
        "apk": apk_path.name,
        "offline": True,
        "local_rules_only": True,
        "rules_dir": _relative_location(rules_path, C.ROOT),
        "license_note": PLUGIN_LICENSE_NOTE,
        "semgrep_version": meta.get("semgrep_version", ""),
        "skipped_thirdparty": meta.get("skipped_thirdparty", 0),
        "skipped_platform": meta.get("skipped_platform", 0),
        "counts": counts,
        "findings": findings,
        "assessment": AC.assessment_block(base, apk=apk_path, cfg=c),
        "generated_at": C.now_iso(),
    }
    C.write_json(base / ARTEFACT_NAME, C.redact_data(doc))
    return doc
