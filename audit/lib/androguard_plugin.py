"""Subprocess-only Androguard (Apache-2.0) supplementary analyzer adapter.

SecAudit never imports ``androguard`` in the host process; all APK, DEX, ARSC,
signing certificate, and xref inspection runs inside an isolated child Python
process via :file:`audit/plugins/androguard/_inspect.py` with minimal
environment, bounded output, and strict process-group timeout termination,
persisting ``findings.androguard.json``.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable

from . import common as C
from . import rules_code as RC
from . import schema as SC

PLUGIN_NAME = "androguard"
ARTEFACT_NAME = "findings.androguard.json"
CONFIG_KEY = "analyzers.androguard.enabled"
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_FINDINGS = 500
DEFAULT_TIMEOUT_SEC = 180
# Per-stream retention cap for the inspector child.  Only a ~300-character
# stderr diagnostic is ever rendered, so the cap is orders of magnitude above
# legitimate output while bounding what a runaway child can make the host
# retain; the JSON summary itself travels through the size-checked temp file.
_INSPECTOR_STREAM_BYTES = 1 * 1024 * 1024
PLUGIN_LICENSE_NOTE = (
    "Androguard (Apache-2.0) invoked strictly in an isolated subprocess; "
    "SecAudit host process never imports androguard."
)

_PLUGINS_DIR = Path(__file__).resolve().parent.parent / "plugins" / "androguard"
_INSPECT_SCRIPT = _PLUGINS_DIR / "_inspect.py"

_SAFE_SUBPROCESS_ENV_KEYS = (
    "PATH",
    "HOME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
    "PYTHONNOUSERSITE",
    "SystemRoot",
    "SystemDrive",
    "windir",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
)

_SEV_ORDER = {
    "critical": 0,
    "high": 1,
    "medium": 2,
    "low": 3,
    "info": 4,
}

_WEAK_ALGO_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?<![a-z0-9])md[245](?:$|[^a-z0-9]|with)", re.IGNORECASE), "medium"),
    (re.compile(r"(?<![a-z0-9])sha-?1(?:$|[^0-9a-z]|with)", re.IGNORECASE), "low"),
    (re.compile(r"(?<![a-z0-9])sha-?224(?:$|[^0-9a-z]|with)", re.IGNORECASE), "low"),
    (re.compile(r"(?<![a-z0-9])ripemd-?160(?:$|[^0-9a-z]|with)", re.IGNORECASE), "low"),
)

_XREF_RULE_SPECS: dict[str, dict[str, Any]] = {
    "dynamic_dex_load": {
        "rule_id": "ANDROGUARD-DYNAMIC-DEX-LOAD",
        "title": "Dynamic DEX / ClassLoader invocation in application bytecode",
        "severity": "high",
        "confidence": "likely",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-494",
        "impact": (
            "Loading secondary DEX code dynamically at runtime widens the code-injection "
            "attack surface and hinders static integrity verification."
        ),
        "remediation": (
            "Remove dynamic DEX loaders where unnecessary; if modular delivery is required, "
            "verify cryptographic signatures and load only read-only Play Feature modules."
        ),
        "verify": (
            "Inspect cross-references to DexClassLoader/InMemoryDexClassLoader and confirm "
            "no mutable or external storage paths are accepted."
        ),
    },
    "runtime_exec": {
        "rule_id": "ANDROGUARD-RUNTIME-EXEC",
        "title": "OS command execution API referenced in application bytecode",
        "severity": "high",
        "confidence": "likely",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-78",
        "impact": (
            "Executing shell or OS commands via Runtime.exec or ProcessBuilder creates "
            "command-injection exposure if any argument incorporates untrusted input."
        ),
        "remediation": (
            "Replace shell invocations with structured Android/JVM APIs, or invoke fixed "
            "binaries without shell interpolation and validate every argument strictly."
        ),
        "verify": (
            "Trace all callers of Runtime.exec and ProcessBuilder in DEX xrefs and confirm "
            "no IPC, file, or network input reaches command arguments."
        ),
    },
    "dynamic_native_load": {
        "rule_id": "ANDROGUARD-DYNAMIC-NATIVE-LOAD",
        "title": "Absolute-path native library loading via System.load",
        "severity": "medium",
        "confidence": "likely",
        "masvs": "MASVS-CODE-4",
        "cwe": "CWE-426",
        "impact": (
            "Calling System.load with a filesystem path outside read-only APK native "
            "directories risks loading tampered shared objects if paths are writable."
        ),
        "remediation": (
            "Prefer System.loadLibrary against bundled read-only APK libraries, or verify "
            "path canonicalization inside app-private read-only directories."
        ),
        "verify": (
            "Review all System.load xrefs to confirm loaded .so files reside strictly in "
            "immutable application directories."
        ),
    },
    "webview_js_eval": {
        "rule_id": "ANDROGUARD-WEBVIEW-JS-EVAL",
        "title": "WebView JavaScript bridge registered in application bytecode",
        "severity": "medium",
        "confidence": "potential",
        "masvs": "MASVS-PLATFORM-2",
        "cwe": "CWE-749",
        "impact": (
            "Exposing Java/Kotlin objects via WebView.addJavascriptInterface lets loaded "
            "web content invoke @JavascriptInterface methods across origins."
        ),
        "remediation": (
            "Restrict JavaScript bridges to tightly validated HTTPS origins or replace with "
            "androidx.webkit WebMessageCompat."
        ),
        "verify": (
            "Inspect WebView URL loading alongside addJavascriptInterface callers and confirm "
            "origin checks enforce trusted HTTPS hosts."
        ),
    },
}


class AndroguardStageError(C.StageUnavailable):
    """Structured stage failure carrying plugin-host outcome classification.

    Subclasses :class:`common.StageUnavailable` so callers handling ``StageUnavailable``
    remain compatible while ``runner.py`` maps ``outcome`` deterministically without
    relying on fragile error-message substring checks.
    """

    def __init__(self, message: str, *, outcome: str = "error") -> None:
        super().__init__(message)
        self.outcome = outcome


def _section(cfg: C.Config | dict[str, Any] | None) -> dict[str, Any]:
    """Return the ``analyzers.androguard`` configuration mapping."""
    raw = C.as_config(cfg).get("analyzers.androguard", {})
    return dict(raw) if isinstance(raw, dict) else {}


def _as_bool(value: Any, default: bool = False) -> bool:
    """Parse boolean config values while treating ``'false'`` / ``'0'`` as False."""
    if isinstance(value, bool):
        return value
    if value is None:
        return default
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"1", "true", "yes", "on"}:
            return True
        if text in {"0", "false", "no", "off", ""}:
            return False
    return bool(value)


def is_enabled(cfg: C.Config | dict[str, Any] | None = None) -> bool:
    """Return True only when ``analyzers.androguard.enabled`` is explicitly truthy."""
    return _as_bool(_section(cfg).get("enabled"), default=False)


def _positive_int(value: Any, default: int) -> int:
    """Return integer >= 1 or *default* when invalid/unset."""
    if isinstance(value, bool):
        return default
    if isinstance(value, (int, float)) and int(value) > 0:
        return int(value)
    if isinstance(value, str) and value.strip().isdigit() and int(value.strip()) > 0:
        return int(value.strip())
    return default


def timeout_sec(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Resolve Androguard execution timeout from analyzer config or stage budgets."""
    c = C.as_config(cfg)
    sec = _section(c)
    if sec.get("timeout_sec") is not None:
        return _positive_int(sec.get("timeout_sec"), DEFAULT_TIMEOUT_SEC)
    budget = c.get(f"budgets.{PLUGIN_NAME}")
    if budget is not None:
        return _positive_int(budget, DEFAULT_TIMEOUT_SEC)
    return DEFAULT_TIMEOUT_SEC


def max_output_bytes(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Return byte limit for inspector output JSON."""
    return _positive_int(_section(cfg).get("max_output_bytes"), DEFAULT_MAX_OUTPUT_BYTES)


def max_findings(cfg: C.Config | dict[str, Any] | None = None) -> int:
    """Return cap on emitted findings per APK."""
    return _positive_int(_section(cfg).get("max_findings"), DEFAULT_MAX_FINDINGS)


def resolve_python_bin(cfg: C.Config | dict[str, Any] | None = None) -> str:
    """Resolve a validated Python interpreter executable without probing CWD.

    Accepts ``analyzers.androguard.python_bin`` (or ``binary`` / ``bin``) when set,
    rejecting option-like values or control characters, and falls back to
    :data:`sys.executable` when empty.
    """
    sec = _section(cfg)
    raw = str(sec.get("python_bin") or sec.get("binary") or sec.get("bin") or "").strip()
    if not raw:
        exe = sys.executable or ""
        if not exe or not os.path.isfile(exe):
            raise AndroguardStageError(
                "python interpreter not found for androguard",
                outcome="unavailable",
            )
        has_host = importlib.util.find_spec("androguard") is not None
        if not has_host:
            cand_bins: list[str] = []
            ag_venv_py = C.ROOT / ".venv-androguard" / "bin" / "python"
            if ag_venv_py.is_file() and os.access(ag_venv_py, os.X_OK):
                cand_bins.append(str(ag_venv_py))
            alt_py = C.analyzers_venv_bin("python")
            if alt_py and alt_py not in cand_bins:
                cand_bins.append(alt_py)
            for cand_py in cand_bins:
                try:
                    pr = C.run_bounded(
                        [
                            cand_py,
                            "-c",
                            "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec('androguard') else 1)",
                        ],
                        timeout=5,
                        env=_subprocess_env(cfg),
                        max_output_bytes=4096,
                    )
                    if not pr.timed_out and pr.returncode == 0:
                        return cand_py
                except Exception:
                    pass
        return exe

    if raw.startswith("-") or "\x00" in raw or any(ord(ch) < 32 for ch in raw):
        raise AndroguardStageError(
            f"invalid analyzers.androguard.python_bin value: {raw!r}",
            outcome="unavailable",
        )

    has_sep = "/" in raw or os.sep in raw
    if has_sep:
        candidate = Path(raw)
        if not candidate.is_absolute():
            candidate = (C.ROOT / raw).resolve()
            if C.ROOT not in candidate.parents and candidate != C.ROOT:
                raise AndroguardStageError(
                    f"relative python_bin must stay under repository root: {raw}",
                    outcome="unavailable",
                )
        else:
            candidate = candidate.resolve()
        if not candidate.is_file() or not os.access(candidate, os.X_OK):
            raise AndroguardStageError(
                f"python_bin not found or not executable: {raw}",
                outcome="unavailable",
            )
        return str(candidate)

    found = shutil.which(raw) or C.analyzers_venv_bin(raw)
    if not found:
        raise AndroguardStageError(
            f"python_bin command not found: {raw}",
            outcome="unavailable",
        )
    return found


def _subprocess_env(cfg: C.Config | dict[str, Any] | None = None) -> dict[str, str]:
    """Build child environment strictly honoring ``plugins.inherit_env``.

    By default, strips all environment variables outside the safe allowlist
    (never forwarding host credentials or arbitrary ``PYTHONPATH``) and marks
    ``SECAUDIT_PLUGIN_ISOLATED=1`` so the child never reloads ``.env``. Only an
    explicit ``plugins.inherit_env: true`` opt-in forwards ``os.environ``.
    """
    c = C.as_config(cfg) if cfg is not None else {}
    if _as_bool(c.get("plugins.inherit_env"), default=False):
        return dict(os.environ)
    env = {k: os.environ[k] for k in _SAFE_SUBPROCESS_ENV_KEYS if k in os.environ}
    env["SECAUDIT_PLUGIN_ISOLATED"] = "1"
    return env


def _run_inspector(
    apk_path: Path,
    python_bin: str,
    timeout: int,
    max_bytes: int,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute :file:`_inspect.py` in a bounded subprocess and return parsed summary.

    Runs through the shared bounded executor: the child is in its own process
    group (a timeout kills the whole group, so no inspector worker outlives
    the call) and the retained diagnostics are capped per stream.
    """
    if not _INSPECT_SCRIPT.is_file():
        raise AndroguardStageError(
            f"androguard inspector script not found: {_INSPECT_SCRIPT}",
            outcome="unavailable",
        )

    with tempfile.TemporaryDirectory(prefix="secaudit-androguard-") as tmpdir:
        out_path = Path(tmpdir) / "summary.json"
        cmd = [
            python_bin,
            str(_INSPECT_SCRIPT),
            "--apk",
            str(apk_path),
            "--output",
            str(out_path),
        ]
        try:
            res = C.run_bounded(
                cmd,
                timeout=timeout,
                env=_subprocess_env(cfg),
                max_output_bytes=_INSPECTOR_STREAM_BYTES,
            )
        except OSError as exc:
            raise AndroguardStageError(
                f"cannot run androguard inspector: {C.redact(str(exc))}",
                outcome="unavailable",
            ) from exc

        if res.timed_out:
            raise AndroguardStageError(
                f"androguard timed out after {timeout}s for {apk_path.name}",
                outcome="timeout",
            )

        stderr = res.stderr or ""
        if not out_path.is_file():
            detail = C.redact(stderr.strip())[:300]
            raise AndroguardStageError(
                f"androguard failed (exit {res.returncode}): {detail or 'no summary output'}",
                outcome="error",
            )

        size = out_path.stat().st_size
        if size > max_bytes:
            raise AndroguardStageError(
                f"androguard output exceeded {max_bytes} bytes ({size})",
                outcome="error",
            )

        try:
            data = json.loads(out_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AndroguardStageError(
                f"androguard returned invalid JSON: {exc}",
                outcome="error",
            ) from exc

        if not isinstance(data, dict):
            raise AndroguardStageError(
                "androguard returned non-object JSON payload",
                outcome="error",
            )

        status = str(data.get("status") or "")
        if status == "unavailable":
            reason = str(data.get("reason") or "androguard Python package not installed")
            raise AndroguardStageError(reason, outcome="unavailable")
        if status != "ok" or res.returncode != 0:
            reason = C.redact(
                str(data.get("reason") or stderr.strip()[:300] or f"exit {res.returncode}")
            )
            raise AndroguardStageError(f"androguard failed: {reason}", outcome="error")
        return data


def _dex_descriptor_to_path(cls_desc: str) -> str:
    """Convert DEX descriptor ``Lcom/example/Foo;`` or dotted name to slash path form."""
    raw = str(cls_desc or "").strip()
    if raw.startswith("L") and raw.endswith(";"):
        raw = raw[1:-1]
    elif "/" not in raw and "." in raw:
        raw = raw.replace(".", "/")
    raw = raw.split("$", 1)[0].strip("/")
    if not raw:
        return ""
    return f"{raw}.dex"


def _weak_cert_severity(algo: str) -> str | None:
    """Return finding severity if *algo* names a weak signature hash, else None."""
    low = str(algo or "").strip().lower()
    if not low or "hmac" in low:
        return None
    for pat, sev in _WEAK_ALGO_PATTERNS:
        if pat.search(low):
            return sev
    return None


def _cert_location(signing: dict[str, Any]) -> str:
    """Select accurate APK container location based on active signing schemes."""
    if signing.get("v1"):
        return "META-INF/CERT"
    if signing.get("v2") or signing.get("v3"):
        return "APK Signing Block"
    return "META-INF/CERT"


def findings_from_summary(
    summary: dict[str, Any],
    apk_name: str,
    *,
    skip_thirdparty: bool = True,
    extra_thirdparty: list[str] | tuple[str, ...] | None = None,
    limit: int = DEFAULT_MAX_FINDINGS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Transform raw Androguard inspector output into raw findings + metadata."""
    raw_findings: list[dict[str, Any]] = []
    by_key: dict[tuple[str, str], dict[str, Any]] = {}
    skipped_thirdparty = 0
    skipped_platform = 0
    app_package = str(summary.get("package") or "").strip()

    def _add(item: dict[str, Any]) -> None:
        entity = item.get("entity") if isinstance(item.get("entity"), dict) else {}
        eid = str(entity.get("id") or item.get("location") or "")
        key = (str(item.get("rule_id") or ""), eid)
        existing = by_key.get(key)
        if existing is not None:
            new_locs = item.get("locations") if isinstance(item.get("locations"), list) else []
            cur_locs = existing.setdefault("locations", [])
            for loc in new_locs:
                if loc not in cur_locs and len(cur_locs) < 15:
                    cur_locs.append(loc)
            snip = str(item.get("snippet") or "")
            if snip and snip not in str(existing.get("snippet") or "") and len(str(existing.get("snippet") or "")) < 400:
                existing["snippet"] = f"{existing['snippet']}; {snip}"
            return
        item.setdefault("source", PLUGIN_NAME)
        by_key[key] = item
        raw_findings.append(item)

    for member in summary.get("embedded_dex") or []:
        member_s = str(member or "").strip()
        if not member_s:
            continue
        snip = f"Embedded DEX entry outside APK root: {member_s}"
        _add(
            {
                "rule_id": "ANDROGUARD-EMBEDDED-DEX",
                "title": "Non-standard embedded DEX archive inside APK assets/resources",
                "severity": "high",
                "confidence": "likely",
                "masvs": "MASVS-RESILIENCE-2",
                "cwe": "CWE-506",
                "location": member_s,
                "locations": [{"file": member_s, "snippet": snip}],
                "entity": {"type": "file", "id": member_s, "package": app_package},
                "evidence": snip,
                "snippet": snip,
                "origin": "app",
                "impact": (
                    "Hidden DEX blobs outside root classes*.dex commonly deliver dynamically "
                    "unpacked payloads or obfuscated code invisible to standard decompilers."
                ),
                "remediation": (
                    "Audit the purpose and origin of non-root DEX files; ship modular code "
                    "exclusively via standard multidex root classes*.dex or signed App Bundles."
                ),
                "verify": f"Decompile and inspect APK archive entry '{member_s}'.",
            }
        )

    if summary.get("has_arsc") and not summary.get("arsc_valid", True):
        err = str(summary.get("arsc_error") or "ARSC resource parser failure")[:220]
        _add(
            {
                "rule_id": "ANDROGUARD-ARSC-ANOMALY",
                "title": "Malformed or unparseable Android resources.arsc table",
                "severity": "low",
                "confidence": "potential",
                "masvs": "MASVS-RESILIENCE-3",
                "cwe": "CWE-693",
                "location": "resources.arsc",
                "locations": [{"file": "resources.arsc", "snippet": err}],
                "entity": {"type": "file", "id": "resources.arsc", "package": app_package},
                "evidence": err,
                "snippet": err,
                "origin": "app",
                "impact": (
                    "Corrupted or non-spec ARSC chunks are frequently used to break static "
                    "analysis parsers or tamper with resource resolution."
                ),
                "remediation": (
                    "Rebuild resources cleanly using standard Android Gradle/aapt2 tooling and "
                    "verify resources.arsc integrity before release."
                ),
                "verify": "Inspect resources.arsc with aapt2 dump resources to verify spec compliance.",
            }
        )

    for dex_err in summary.get("dex_errors") or []:
        err_s = str(dex_err or "").strip()
        if not err_s:
            continue
        dex_file = err_s.split(":", 1)[0].strip() if ":" in err_s else "classes.dex"
        snip = err_s[:220]
        _add(
            {
                "rule_id": "ANDROGUARD-CORRUPT-DEX",
                "title": "Malformed DEX container rejected by Androguard bytecode parser",
                "severity": "low",
                "confidence": "potential",
                "masvs": "MASVS-RESILIENCE-3",
                "cwe": "CWE-345",
                "location": dex_file,
                "locations": [{"file": dex_file, "snippet": snip}],
                "entity": {"type": "file", "id": f"corrupt-dex:{dex_file}:{err_s[:64]}", "package": app_package},
                "evidence": snip,
                "snippet": snip,
                "origin": "app",
                "impact": (
                    "Spec-violating DEX headers or bytecode tables degrade static verification "
                    "and may indicate obfuscated packers or corrupted build outputs."
                ),
                "remediation": (
                    "Ensure release DEX artifacts validate against d8/dexdump cleanly without "
                    "structural tampering."
                ),
                "verify": f"Run dexdump or d8 verification against {dex_file}.",
            }
        )

    signing = summary.get("signing") if isinstance(summary.get("signing"), dict) else {}
    cert_loc = _cert_location(signing)
    for algo in signing.get("cert_algorithms") or []:
        algo_s = str(algo or "").strip()
        sev = _weak_cert_severity(algo_s)
        if not sev:
            continue
        snip = f"Signing certificate signature algorithm: {algo_s}"
        _add(
            {
                "rule_id": "ANDROGUARD-WEAK-CERT-SIGNATURE",
                "title": f"APK signing certificate uses deprecated weak hash ({algo_s})",
                "severity": sev,
                "confidence": "confirmed",
                "masvs": "MASVS-CRYPTO-1",
                "cwe": "CWE-327",
                "location": cert_loc,
                "locations": [{"file": cert_loc, "snippet": snip}],
                "entity": {"type": "manifest", "id": f"cert-algo:{algo_s}", "package": app_package},
                "evidence": snip,
                "snippet": snip,
                "origin": "app",
                "impact": (
                    "Signing certificates relying on MD2/MD4/MD5/SHA-1/SHA-224 hashes offer "
                    "weakened collision resistance for release key verification."
                ),
                "remediation": (
                    "Rotate or re-sign release artifacts with a certificate using SHA-256 or "
                    "stronger (and enable APK Signature Scheme v2/v3)."
                ),
                "verify": "Verify APK signer certificate via apksigner verify --print-certs.",
            }
        )

    for xref in summary.get("xrefs") or []:
        if not isinstance(xref, dict):
            continue
        kind = str(xref.get("kind") or "")
        spec = _XREF_RULE_SPECS.get(kind)
        if not spec:
            continue
        caller_cls = str(xref.get("caller_class") or "")
        caller_meth = str(xref.get("caller_method") or "")
        caller_desc = str(xref.get("caller_descriptor") or "")
        target_sig = str(xref.get("target") or "")
        rel_path = _dex_descriptor_to_path(caller_cls)

        if skip_thirdparty:
            if not rel_path:
                skipped_platform += 1
                continue
            origin, _pkg = RC.classify_path(rel_path, app_package=app_package, extra=extra_thirdparty)
            if origin == "platform":
                skipped_platform += 1
                continue
            if origin == "sdk":
                skipped_thirdparty += 1
                continue

        caller_sig = f"{caller_cls}->{caller_meth}{caller_desc}"
        loc_file = rel_path or "classes.dex"
        dotted_cls = SC.normalize_class_name(caller_cls, package=app_package)
        snip = f"{caller_sig} -> {target_sig}"
        _add(
            {
                "rule_id": spec["rule_id"],
                "title": spec["title"],
                "severity": spec["severity"],
                "confidence": spec["confidence"],
                "masvs": spec["masvs"],
                "cwe": spec["cwe"],
                "location": loc_file,
                "locations": [
                    {
                        "file": loc_file,
                        "cls": dotted_cls,
                        "smali_class": caller_cls if caller_cls.startswith("L") else "",
                        "method": caller_meth,
                        "snippet": snip,
                    }
                ],
                "cls": dotted_cls,
                "smali_class": caller_cls if caller_cls.startswith("L") else "",
                "method": caller_meth,
                "entity": {"type": "method", "id": caller_sig, "package": app_package},
                "evidence": snip,
                "snippet": snip,
                "origin": "app",
                "impact": spec["impact"],
                "remediation": spec["remediation"],
                "verify": spec["verify"],
            }
        )

    raw_findings.sort(
        key=lambda r: (
            _SEV_ORDER.get(str(r.get("severity") or "info").lower(), 4),
            str(r.get("rule_id") or ""),
            str((r.get("entity") or {}).get("id") or r.get("location") or ""),
        )
    )
    total_before_cap = len(raw_findings)
    truncated = total_before_cap > limit
    if truncated:
        keep = max(0, limit - 1) if limit >= 1 else 0
        raw_findings = raw_findings[:keep]
        C.warn(f"androguard: findings truncated from {total_before_cap} to {limit}")
        if limit >= 1:
            raw_findings.append(
                {
                    "rule_id": "ANDROGUARD-FINDINGS-TRUNCATED",
                    "title": f"Androguard findings truncated at {limit} of {total_before_cap} items",
                    "severity": "info",
                    "confidence": "confirmed",
                    "masvs": "MASVS-RESILIENCE-3",
                    "cwe": "CWE-1059",
                    "location": apk_name,
                    "locations": [{"file": apk_name, "snippet": f"{limit}/{total_before_cap} findings retained"}],
                    "entity": {"type": "file", "id": f"truncated:{apk_name}", "package": app_package},
                    "evidence": f"Severity-sorted findings capped at {limit} ({total_before_cap} detected).",
                    "snippet": f"truncated {total_before_cap - keep} lower-priority findings",
                    "origin": "app",
                    "source": PLUGIN_NAME,
                    "remediation": "Increase analyzers.androguard.max_findings if full coverage is required.",
                    "verify": "Re-run with a higher max_findings threshold.",
                }
            )

    meta = {
        "androguard_version": str(summary.get("androguard_version") or "").strip()[:32],
        "package": app_package,
        "apk": apk_name,
        "dex_count": int(summary.get("dex_count") or 0),
        "dex_parsed": int(summary.get("dex_parsed") or 0),
        "dex_files": list(summary.get("dex_files") or []),
        "has_arsc": bool(summary.get("has_arsc", False)),
        "arsc_valid": bool(summary.get("arsc_valid", True)),
        "signing": {
            "v1": bool(signing.get("v1", False)),
            "v2": bool(signing.get("v2", False)),
            "v3": bool(signing.get("v3", False)),
            "cert_count": int(signing.get("cert_count") or 0),
            "cert_algorithms": list(signing.get("cert_algorithms") or []),
        },
        "stats": dict(summary.get("stats") or {}),
        "skipped_thirdparty": skipped_thirdparty,
        "skipped_platform": skipped_platform,
        "truncated": truncated,
    }
    return raw_findings, meta


def scan_apk(
    apk: str | Path,
    *,
    cfg: C.Config | dict[str, Any] | None = None,
    workdir: str | Path | None = None,
    runner: Callable[..., dict[str, Any]] | None = None,
    _timeout_cap: int | None = None,
) -> dict[str, Any]:
    """Run Androguard inspection against *apk*, write ``findings.androguard.json``, and return doc.

    Raises:
        AndroguardStageError: subclass of :class:`common.StageUnavailable` when disabled,
            Python/Androguard is unavailable, inspection fails, or limits/timeout are hit.
    """
    c = C.as_config(cfg) if cfg is not None else C.load_config()
    if not is_enabled(c):
        raise AndroguardStageError(
            "disabled by config (analyzers.androguard.enabled=false)",
            outcome="unavailable",
        )

    apk_path = Path(apk).resolve()
    if not apk_path.is_file():
        raise AndroguardStageError(
            f"APK file not found: {apk_path.name}",
            outcome="unavailable",
        )

    base = Path(workdir) if workdir is not None else C.workdir_for(apk_path, cfg=c)
    python_bin = resolve_python_bin(c)
    t_sec = timeout_sec(c)
    if _timeout_cap is not None and _timeout_cap > 0:
        t_sec = min(t_sec, int(_timeout_cap))
    max_bytes = max_output_bytes(c)
    cap = max_findings(c)
    skip_tp = _as_bool(_section(c).get("skip_thirdparty"), default=True)
    extra_tp = c.get("scan.skip_thirdparty_paths", None)
    if not isinstance(extra_tp, list):
        extra_tp = None

    if runner is not None:
        summary = runner(apk_path, python_bin, t_sec, max_bytes)
    else:
        summary = _run_inspector(apk_path, python_bin, t_sec, max_bytes, cfg=c)

    if not isinstance(summary, dict):
        raise AndroguardStageError(
            "invalid androguard output structure: expected JSON object",
            outcome="error",
        )

    raw_findings, meta = findings_from_summary(
        summary,
        apk_path.name,
        skip_thirdparty=skip_tp,
        extra_thirdparty=extra_tp,
        limit=cap,
    )

    inv = C.read_json(base / "inventory.json") or {}
    apk_sha = str(inv.get("sha256") or "") if isinstance(inv, dict) else ""

    redacted = C.redact_data(raw_findings)
    findings = SC.adapt_findings(
        redacted,
        engine=PLUGIN_NAME,
        artefact=ARTEFACT_NAME,
        tool_version=meta.get("androguard_version", ""),
        apk_sha256=apk_sha,
    )

    counts: dict[str, int] = {}
    for item in findings:
        sev = str(item.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1

    doc = {
        "schema_version": SC.SCHEMA_VERSION,
        "engine": PLUGIN_NAME,
        "apk": apk_path.name,
        "offline": True,
        "license_note": PLUGIN_LICENSE_NOTE,
        "androguard_version": meta.get("androguard_version", ""),
        # Engine provenance in the shape the plugin host forwards into the
        # run manifest (shallow str->str; empty versions are omitted).
        "tool_versions": C.provenance_tool_versions(
            (("androguard", meta.get("androguard_version")),),
        ),
        "metadata": meta,
        "skipped_thirdparty": meta.get("skipped_thirdparty", 0),
        "skipped_platform": meta.get("skipped_platform", 0),
        "counts": counts,
        "findings": findings,
        "generated_at": C.now_iso(),
    }
    redacted_doc = C.redact_data(doc)
    C.write_json(base / ARTEFACT_NAME, redacted_doc)
    return redacted_doc
