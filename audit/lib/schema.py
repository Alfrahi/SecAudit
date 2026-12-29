"""Canonical finding schema, identity, validation, and engine adapters."""
from __future__ import annotations

import copy
import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any

# jsonschema is a validation-only dependency: tolerate its genuine absence
# at import (the way report_render._sarif_validator does inside the
# function) so every consumer of this module can load without it; anything
# that actually validates raises a named ImportError at that point
# (_validator below).  Only an ImportError naming jsonschema itself means
# "not installed" - a jsonschema that is present but broken (a failing
# transitive, for example) re-raises with its real traceback instead of
# being misread here as absent.
try:
    import jsonschema
except ImportError as _js_exc:
    if getattr(_js_exc, "name", None) != "jsonschema":
        raise
    jsonschema = None

from . import common as C
from . import finding_semantics as FS
from . import masvs_taxonomy as MT
from . import versioning as VER

SCHEMA_VERSION = "1.0"
# The canonical validator enforces finding-v1.1: a strict superset of v1 that
# declares the optional finding-kind/verification/evidence metadata while
# still accepting every v1 finding (schema_version "1.0" stays valid, and the
# v1 schema document itself ships unchanged for readers that enforce it).
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "finding-v1.1.schema.json"
LEGACY_SCHEMA_PATH = Path(__file__).resolve().parent.parent / "schemas" / "finding-v1.schema.json"

VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "info"})
VALID_CONFIDENCES = frozenset({"confirmed", "likely", "potential"})
VALID_ENTITY_TYPES = frozenset({
    "class", "method", "field", "component", "file",
    "library", "manifest", "endpoint", "runtime", "unknown",
})
VALID_VERIFICATION_STATES = frozenset({
    "unverified",
    "corroborated",
    "refuted_by_observation",
    "manually_validated",
    "manually_refuted",
    "needs_review",
})

# Canonical rule aliases (single source of truth shared with report.py; lowercase keys).
CANONICAL_ALIASES: dict[str, str] = {
    "mobsf-android_aes_ecb": "CRYPTO-ECB",
    "mobsf-android_md5": "CRYPTO-LEGACY",
    "mobsf-android_sha1": "CRYPTO-LEGACY",
    "mobsf-android_sha-1": "CRYPTO-LEGACY",
    "mobsf-android_webview_allow_file_from_url": "WEB-FILE-ACCESS",
    "mobsf-android_webview_ignore_ssl": "WEB-SSL-ERROR",
    "mobsf-android_read_write_external": "STORE-EXTERNAL",
    "mobsf-android_hardcoded": "SECRET-ASSIGN",
    "mobsf-android_logging": "LOG-SENSITIVE",
    "mobsf-android_cleartext": "NET-CLEARTEXT",
    "mobsf-android_webview_js_enabled": "WEB-JS-ENABLED",
    "mobsf-android_allow_backup": "MANIFEST-ALLOWBACKUP",
    "mobsf-android_debuggable": "MANIFEST-DEBUGGABLE",
    "dyn-crypto-ecb": "CRYPTO-ECB",
    "dyn-crypto-legacy": "CRYPTO-LEGACY",
    "dyn-crypto-low-iterations": "CRYPTO-LOW-ITERATIONS",
    "dyn-crypto-prng-static-seed": "CRYPTO-PRNG-STATIC-SEED",
    "dyn-net-cleartext": "NET-CLEARTEXT",
    "dyn-store-external": "STORE-EXTERNAL",
    "dyn-log-sensitive": "LOG-SENSITIVE",
    "dyn-ipc-extras": "IPC-EXPLICIT-INTENT",
    "dyn-ssl-trust": "NET-TRUST-ALL",
    "dyn-web-ssl": "WEB-SSL-ERROR",
    "dyn-priv-clipboard": "IPC-CLIPBOARD-LEAK",
    "dyn-priv-package-query": "PRIV-APP-VISIBILITY",
    "dyn-priv-device-id": "PRIV-DEVICE-ID",
    "dyn-priv-sms": "PRIV-SMS",
    "dyn-priv-location": "PRIV-LOCATION",
    "native-cleartext-ip": "NATIVE-CLEARTEXT",
    "kt-cleartext": "NET-CLEARTEXT",
    "kt-webview-client": "WEB-SSL-ERROR",
    "kt-static-iv": "CRYPTO-STATICIV",
    "kt-companion-secret": "SECRET-ASSIGN",
    "dyn-web-intent-redirect": "WEB-INTENT-REDIRECT",
    "dyn-auth-biometric": "AUTH-BIOMETRIC-NO-CRYPTO",
    "dyn-store-sqli": "STORE-SQLI",
    "dyn-store-file-mode": "STORE-MODE",
    "dyn-priv-clipboard-write": "IPC-CLIPBOARD-LEAK",
    "sca-osv": "SCA-CVE",
    "semgrep-webview-js-bridge": "WEB-JS-BRIDGE",
    "semgrep-webview-evaluate-js": "WEB-EVALUATE-JS",
    "semgrep-sql-rawquery": "STORE-SQLI",
    "semgrep-sql-content-provider": "STORE-SQLI",
    "semgrep-empty-trust-manager": "NET-TRUST-ALL",
    "semgrep-world-mode": "STORE-MODE",
    "semgrep-insecure-random": "CRYPTO-INSECURE-PRNG",
    "semgrep-xml-allow-backup": "MANIFEST-ALLOWBACKUP",
    "semgrep-pending-intent-mutable": "IPC-PENDING-MUTABLE",
    "semgrep-pending-intent-unsafe-implicit": "IPC-PENDING-UNSAFE-IMPLICIT",
    "semgrep-intent-redirect": "IPC-INTENT-REDIRECT",
    "semgrep-zip-slip": "CODE-ZIP-SLIP",
    "semgrep-crypto-ecb": "CRYPTO-ECB",
    "semgrep-weak-cipher": "CRYPTO-WEAK-CIPHER",
    "semgrep-static-iv": "CRYPTO-STATICIV",
}

_TRAILING_LINE_RE = re.compile(r":\d+$")
_NON_ALNUM_RE = re.compile(r"[^A-Za-z0-9]+")

# ZAP 2.17 emits the *textual* risk label in the core alerts API response
# (org.parosproxy.paros.core.scanner.Alert.MSG_RISK = [Informational, Low,
# Medium, High]), while the numeric risk code (RISK_INFO=0 ... RISK_HIGH=3)
# survives in some API/alert shapes.  Both spellings must map to the same
# SecAudit severity: an informational proxy alert is a coverage statement, not
# a low-severity defect that can gate a build.  An unrecognised spelling maps
# to medium (with a note in the finding) rather than silently demoting to low.
ZAP_RISK_SEVERITY: dict[str, str] = {
    "informational": "info",
    "info": "info",
    "0": "info",
    "low": "low",
    "1": "low",
    "medium": "medium",
    "warning": "medium",
    "2": "medium",
    "high": "high",
    "critical": "high",
    "3": "high",
}

# ZAP's per-alert confidence label is its own heuristic level.  A "false
# positive"/Low alert is a lead, not a defect; High is still a text match, so
# it never becomes SecAudit's *confirmed* vocabulary - a heuristic must not be
# promoted to confirmed.
ZAP_CONFIDENCE: dict[str, str] = {
    "false positive": "potential",
    "low": "potential",
    "medium": "likely",
    "high": "likely",
    "confirmed": "likely",
}

# Passive-scan alerts describe a response surface, not an app code path, so a
# single MASVS row for every alert type mis-files them (a CSP/Cookie alert
# read as a transport defect and vice versa).  Ordered keyword → MASVS
# control, first match wins; unmatched alerts keep the transport default
# below.  Entries are deliberately broad substrings of ZAP's stable
# passive-scan alert names, ordered *specific before general* so that e.g.
# "httponly" does not file under the bare "http" transport keyword.
ZAP_MASVS_KEYWORDS: tuple[tuple[str, str], ...] = (
    # --- transport defects that are genuinely observed on the wire ---
    ("cleartext", "MASVS-NETWORK-1"),
    ("insecure authentication", "MASVS-NETWORK-1"),
    ("strict-transport-security", "MASVS-NETWORK-1"),
    ("hsts", "MASVS-NETWORK-1"),
    ("heartbleed", "MASVS-NETWORK-1"),
    ("cipher", "MASVS-NETWORK-1"),
    ("alpn", "MASVS-NETWORK-1"),
    ("redirect", "MASVS-NETWORK-1"),
    ("httpoxy", "MASVS-NETWORK-1"),
    ("off-url", "MASVS-NETWORK-1"),
    # --- user-identifying privacy disclosures ---
    ("pii", "MASVS-PRIVACY-1"),
    ("privacy", "MASVS-PRIVACY-1"),
    ("geolocation", "MASVS-PRIVACY-1"),
    ("location provider", "MASVS-PRIVACY-1"),
    # --- session / cookie handling (client-side auth state) ---
    ("cookie", "MASVS-AUTH-1"),
    ("httponly", "MASVS-AUTH-1"),
    ("samesite", "MASVS-AUTH-1"),
    ("csrf", "MASVS-AUTH-1"),
    ("session fixation", "MASVS-AUTH-1"),
    ("session id", "MASVS-AUTH-1"),
    ("session", "MASVS-AUTH-1"),
    ("authentication", "MASVS-AUTH-1"),
    ("password", "MASVS-AUTH-1"),
    ("sso", "MASVS-AUTH-1"),
    ("oauth", "MASVS-AUTH-1"),
    ("jwt", "MASVS-AUTH-1"),
    ("bearer", "MASVS-AUTH-1"),
    ("elevation of privilege", "MASVS-RESILIENCE-2"),
    ("privilege escalation", "MASVS-RESILIENCE-2"),
    # --- client-side storage surfaces ---
    ("localstorage", "MASVS-STORAGE-1"),
    ("sessionstorage", "MASVS-STORAGE-1"),
    ("indexeddb", "MASVS-STORAGE-1"),
    ("web sql", "MASVS-STORAGE-1"),
    ("websql", "MASVS-STORAGE-1"),
    ("sqlite", "MASVS-STORAGE-1"),
    # --- injection / untrusted input handling ---
    ("xslt", "MASVS-CODE-4"),
    ("viewstate", "MASVS-CODE-4"),
    ("charset", "MASVS-CODE-4"),
    ("injection", "MASVS-CODE-4"),
    ("cross-site scripting", "MASVS-CODE-4"),
    ("xss", "MASVS-CODE-4"),
    ("xss-protection", "MASVS-CODE-4"),
    ("path traversal", "MASVS-CODE-4"),
    ("directory traversal", "MASVS-CODE-4"),
    ("lfi", "MASVS-CODE-4"),
    ("rfi", "MASVS-CODE-4"),
    ("command", "MASVS-CODE-4"),
    ("ssti", "MASVS-CODE-4"),
    ("format string", "MASVS-CODE-4"),
    ("xxe", "MASVS-CODE-4"),
    ("xpath", "MASVS-CODE-4"),
    ("user controllable", "MASVS-CODE-4"),
    ("vulnerable", "MASVS-CODE-4"),
    ("vulnerability", "MASVS-CODE-4"),
    ("outdated", "MASVS-CODE-4"),
    ("deprecated", "MASVS-CODE-4"),
    ("obsolete", "MASVS-CODE-4"),
    ("buffer overflow", "MASVS-CODE-4"),
    ("out of bounds", "MASVS-CODE-4"),
    ("integer overflow", "MASVS-CODE-4"),
    ("traversal", "MASVS-CODE-4"),
    # --- content policy / UI protection ---
    ("content security policy", "MASVS-PLATFORM-2"),
    ("csp", "MASVS-PLATFORM-2"),
    ("permissions policy", "MASVS-PLATFORM-3"),
    ("x-frame", "MASVS-PLATFORM-3"),
    ("frame-options", "MASVS-PLATFORM-3"),
    ("clickjacking", "MASVS-PLATFORM-3"),
    ("reverse tabnabbing", "MASVS-PLATFORM-3"),
    ("x-content-type-options", "MASVS-CODE-4"),
    ("nosniff", "MASVS-CODE-4"),
    ("mime", "MASVS-CODE-4"),
    ("cross-domain", "MASVS-PLATFORM-2"),
    ("misconfiguration", "MASVS-PLATFORM-2"),
    ("script", "MASVS-PLATFORM-2"),
    ("integrity", "MASVS-PLATFORM-2"),
    ("dom", "MASVS-PLATFORM-2"),
    # --- server/platform information leakage ---
    ("disclosure", "MASVS-RESILIENCE-1"),
    ("disclose", "MASVS-RESILIENCE-1"),
    ("timestamp", "MASVS-RESILIENCE-1"),
    ("stack trace", "MASVS-RESILIENCE-1"),
    ("error", "MASVS-RESILIENCE-1"),
    ("debug", "MASVS-RESILIENCE-1"),
    ("source code", "MASVS-RESILIENCE-1"),
    ("sql injection", "MASVS-RESILIENCE-1"),
    ("private ip", "MASVS-RESILIENCE-1"),
    ("hash", "MASVS-RESILIENCE-1"),
    ("information", "MASVS-RESILIENCE-1"),
    ("banner", "MASVS-RESILIENCE-1"),
    ("software", "MASVS-RESILIENCE-1"),
    ("component", "MASVS-RESILIENCE-1"),
    ("framework", "MASVS-RESILIENCE-1"),
    ("modern web", "MASVS-RESILIENCE-1"),
    ("version", "MASVS-RESILIENCE-1"),
    ("header", "MASVS-RESILIENCE-1"),
    ("backup", "MASVS-RESILIENCE-1"),
    ("leak", "MASVS-RESILIENCE-1"),
    ("directory", "MASVS-RESILIENCE-1"),
    ("cache", "MASVS-RESILIENCE-1"),
    # --- broad transport catch-alls, deliberately last ---
    ("tls", "MASVS-NETWORK-1"),
    ("ssl", "MASVS-NETWORK-1"),
    ("http", "MASVS-NETWORK-1"),
    ("https", "MASVS-NETWORK-1"),
    ("proxy", "MASVS-NETWORK-1"),
    ("port", "MASVS-NETWORK-1"),
    ("network", "MASVS-NETWORK-1"),
)

# The proxy observes transport by construction, so an unmapped alert keeps
# this control rather than being dropped from the MASVS coverage rows.
ZAP_DEFAULT_MASVS = "MASVS-NETWORK-1"


def zap_masvs_for_alert(alert_name: str) -> str:
    """Resolve the MASVS control a ZAP passive-scan alert belongs to.

    Falls back to ``ZAP_DEFAULT_MASVS`` (transport) when no keyword matches.
    """
    name = str(alert_name or "").lower()
    for keyword, control in ZAP_MASVS_KEYWORDS:
        if keyword in name:
            return control
    return ZAP_DEFAULT_MASVS


class SchemaValidationError(ValueError):
    """Raised when a finding fails canonical schema validation."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__("; ".join(self.errors) if self.errors else "schema validation failed")


@dataclass
class Taxonomy:
    """Normalized MASVS / MASWE / MASTG / CWE references."""

    masvs: list[str] = field(default_factory=list)
    maswe: list[str] = field(default_factory=list)
    mastg_tests: list[str] = field(default_factory=list)
    cwe: list[str] = field(default_factory=list)


@dataclass
class Entity:
    """Target entity identified by a finding (line-number independent)."""

    type: str = "unknown"
    id: str = "unknown"
    package: str = ""


@dataclass
class Location:
    """Optional source or artifact location for display and SARIF."""

    file: str = ""
    line: int | None = None
    symbol: str = ""


@dataclass
class Evidence:
    """Redacted finding evidence and occurrence locations."""

    text: str = ""
    sha256: str = ""
    redacted: bool = True
    snippet: str = ""
    locations: list[dict[str, Any]] = field(default_factory=list)
    locations_truncated: bool = False


@dataclass
class SourceRecord:
    """Per-engine provenance record preserved across cross-engine correlation."""

    engine: str
    rule_id: str
    severity: str
    confidence: str
    analyzer: str = ""
    tool_version: str = ""
    raw_finding_id: str = ""
    artefact: str = ""


@dataclass
class Provenance:
    """Run-level provenance metadata."""

    first_seen: str = ""
    run_id: str = ""
    apk_sha256: str = ""
    secaudit_version: str = ""


_PRESERVED_V2_OPTIONAL_KEYS: tuple[str, ...] = (
    "code_flows",
    "merged_evidence",
    "corroboration",
    "reachability_annotation",
    "reachability_evidence",
    "patch_evidence",
    "component_reachability",
    "trust_boundary",
    "trust_boundary_annotation",
)


@dataclass
class Finding:
    """Canonical SecAudit finding matching finding-v1.schema.json."""

    schema_version: str
    finding_id: str
    rule_id: str
    canonical_rule_id: str
    title: str
    severity: str
    confidence: str
    taxonomy: Taxonomy
    entity: Entity
    location: Location
    evidence: Evidence
    sources: list[SourceRecord]
    also_reported_as: list[str] = field(default_factory=list)
    provenance: Provenance = field(default_factory=Provenance)
    attributes: dict[str, Any] = field(default_factory=dict)
    verification: dict[str, Any] = field(
        default_factory=lambda: {"state": "unverified", "arbitration": None, "correlation": None}
    )
    runtime_join_key: dict[str, Any] = field(default_factory=dict)
    correlation: dict[str, Any] | None = None
    suppression: dict[str, Any] | None = None
    positive: bool = False
    # Optional finding-v1.1 semantics metadata (see lib.finding_semantics):
    # empty values are omitted from every serialization, so a finding that
    # predates the vocabulary serializes exactly like a v1 document.
    finding_kind: str = ""
    verification_state: str = ""
    exploitability: str = ""
    evidence_quality: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict, compare=False)

    def to_dict(self) -> dict[str, Any]:
        """Serialize to canonical JSON-ready dict matching finding-v1.1.schema.json."""
        doc: dict[str, Any] = {
            "schema_version": self.schema_version,
            "finding_id": self.finding_id,
            "rule_id": self.rule_id,
            "canonical_rule_id": self.canonical_rule_id,
            "also_reported_as": list(self.also_reported_as),
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "taxonomy": asdict(self.taxonomy),
            "entity": asdict(self.entity),
            "location": asdict(self.location),
            "evidence": asdict(self.evidence),
            "sources": [asdict(s) for s in self.sources],
            "provenance": asdict(self.provenance),
            "attributes": copy.deepcopy(self.attributes),
            "verification": copy.deepcopy(self.verification),
            "runtime_join_key": copy.deepcopy(self.runtime_join_key) if self.runtime_join_key else None,
            "correlation": copy.deepcopy(self.correlation),
            "suppression": copy.deepcopy(self.suppression),
            "positive": bool(self.positive),
        }
        if self.finding_kind:
            doc["finding_kind"] = self.finding_kind
        if self.verification_state:
            doc["verification_state"] = self.verification_state
        if self.exploitability:
            doc["exploitability"] = self.exploitability
        if self.evidence_quality:
            doc["evidence_quality"] = copy.deepcopy(self.evidence_quality)
        for key in _PRESERVED_V2_OPTIONAL_KEYS:
            val = self.extra.get(key)
            if val not in (None, "", [], {}):
                doc[key] = _redact_value(copy.deepcopy(val))
        return doc

    def to_v2(self) -> dict[str, Any]:
        """Alias for canonical schema dict serialization."""
        return self.to_dict()

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        """Deserialize a canonical schema dict into a Finding dataclass."""
        if not isinstance(data, dict):
            raise SchemaValidationError(["finding must be a JSON object"])
        assert_valid_finding(data)
        tax = data.get("taxonomy") or {}
        ent = data.get("entity") or {}
        loc = data.get("location") or {}
        ev = data.get("evidence") or {}
        prov = data.get("provenance") or {}
        srcs = [
            SourceRecord(
                engine=str(s.get("engine") or ""),
                rule_id=str(s.get("rule_id") or ""),
                severity=str(s.get("severity") or "info"),
                confidence=str(s.get("confidence") or "potential"),
                analyzer=str(s.get("analyzer") or ""),
                tool_version=str(s.get("tool_version") or ""),
                raw_finding_id=str(s.get("raw_finding_id") or ""),
                artefact=str(s.get("artefact") or ""),
            )
            for s in (data.get("sources") or [])
        ]
        extra_out: dict[str, Any] = {}
        for key in _PRESERVED_V2_OPTIONAL_KEYS:
            val = data.get(key)
            if val not in (None, "", [], {}):
                extra_out[key] = copy.deepcopy(val)
        return cls(
            schema_version=str(data.get("schema_version") or SCHEMA_VERSION),
            finding_id=str(data["finding_id"]),
            rule_id=str(data["rule_id"]),
            canonical_rule_id=str(data["canonical_rule_id"]),
            also_reported_as=[str(x) for x in (data.get("also_reported_as") or [])],
            title=str(data["title"]),
            severity=str(data["severity"]),
            confidence=str(data["confidence"]),
            taxonomy=Taxonomy(
                masvs=[str(x) for x in (tax.get("masvs") or [])],
                maswe=[str(x) for x in (tax.get("maswe") or [])],
                mastg_tests=[str(x) for x in (tax.get("mastg_tests") or [])],
                cwe=[str(x) for x in (tax.get("cwe") or [])],
            ),
            entity=Entity(
                type=str(ent.get("type") or "unknown"),
                id=str(ent.get("id") or "unknown"),
                package=str(ent.get("package") or ""),
            ),
            location=Location(
                file=str(loc.get("file") or ""),
                line=loc.get("line"),
                symbol=str(loc.get("symbol") or ""),
            ),
            evidence=Evidence(
                text=str(ev.get("text") or ""),
                sha256=str(ev.get("sha256") or ""),
                redacted=bool(ev.get("redacted", True)),
                snippet=str(ev.get("snippet") or ""),
                locations=copy.deepcopy(list(ev.get("locations") or [])),
                locations_truncated=bool(ev.get("locations_truncated", False)),
            ),
            sources=srcs,
            provenance=Provenance(
                first_seen=str(prov.get("first_seen") or ""),
                run_id=str(prov.get("run_id") or ""),
                apk_sha256=str(prov.get("apk_sha256") or ""),
                secaudit_version=str(prov.get("secaudit_version") or ""),
            ),
            attributes=copy.deepcopy(dict(data.get("attributes") or {})),
            verification=copy.deepcopy(
                dict(data.get("verification") or {"state": "unverified", "arbitration": None, "correlation": None})
            ),
            runtime_join_key=copy.deepcopy(dict(data.get("runtime_join_key") or {})),
            correlation=copy.deepcopy(data.get("correlation")) if isinstance(data.get("correlation"), dict) else None,
            suppression=copy.deepcopy(data.get("suppression")),
            positive=bool(data.get("positive", False)),
            finding_kind=FS.normalize_kind(data.get("finding_kind")),
            verification_state=FS.normalize_verification_state(data.get("verification_state")),
            exploitability=FS.normalize_exploitability(data.get("exploitability")),
            evidence_quality=(
                copy.deepcopy(dict(data["evidence_quality"]))
                if isinstance(data.get("evidence_quality"), dict) else {}
            ),
            extra=extra_out,
        )

    @classmethod
    def from_v2(cls, data: dict[str, Any]) -> "Finding":
        """Alias for canonical schema dict deserialization."""
        return cls.from_dict(data)

    def to_v1(self) -> dict[str, Any]:
        """Convert to v1 flat dict with additive canonical metadata."""
        loc_str = self.location.file
        if loc_str and self.location.line and self.location.line > 0:
            loc_str = f"{loc_str}:{self.location.line}"
        source_names = sorted({s.engine for s in self.sources if s.engine})
        cwe_val = self.taxonomy.cwe[0] if self.taxonomy.cwe else ""
        out: dict[str, Any] = {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "masvs": self.taxonomy.masvs[0] if self.taxonomy.masvs else "",
            "confidence": self.extra.get("_v1_confidence") or self.confidence,
            "evidence": self.evidence.text,
            "location": loc_str,
            "snippet": self.evidence.snippet,
            "cwe": cwe_val,
            "source": "+".join(source_names) if len(source_names) > 1 else (source_names[0] if source_names else "static"),
        }
        if len(source_names) > 1:
            out["sources"] = source_names
        # Optional finding-v1.1 semantics metadata, emitted only when
        # populated so a finding that predates the vocabulary keeps its
        # exact v1 key set.
        if self.finding_kind:
            out["finding_kind"] = self.finding_kind
        if self.verification_state:
            out["verification_state"] = self.verification_state
        if self.exploitability:
            out["exploitability"] = self.exploitability
        if self.evidence_quality:
            out["evidence_quality"] = copy.deepcopy(self.evidence_quality)
        if self.also_reported_as:
            out["also_reported_as"] = list(self.also_reported_as)
        if self.positive:
            out["positive"] = True
        if self.evidence.locations:
            out["locations"] = copy.deepcopy(self.evidence.locations)
        if self.evidence.locations_truncated:
            out["locations_truncated"] = True

        # Preserve v1 optional prose/domain fields carried in extra or attributes.
        for k, v in self.extra.items():
            if k.startswith("_v1_"):
                continue
            if k not in out and v is not None:
                out[k] = _redact_value(copy.deepcopy(v))
        for k in ("occurrences", "origin", "sdk_package", "cve", "cvss", "cvss_vector", "dependency", "version"):
            if k in self.attributes and self.attributes[k] is not None and k not in out:
                if k == "occurrences" and self.attributes[k] == 1 and "occurrences" not in self.extra:
                    continue
                out[k] = self.attributes[k]
        reach = self.attributes.get("reachability")
        if reach and reach != "unknown" and "reachability" not in out:
            out["reachability"] = reach
        if self.taxonomy.cwe and "cwes" not in out and len(self.taxonomy.cwe) > 1:
            out["cwes"] = [c for c in self.taxonomy.cwe if c is not None and str(c).strip() not in ("", "None")]
        # Every MASVS control the rule was mapped to, not just the first: the
        # per-control coverage tables bucket a finding per control it covers,
        # and flattening to taxonomy.masvs[0] silently under-counted the rest.
        if len(self.taxonomy.masvs) > 1:
            out["masvs_controls"] = list(self.taxonomy.masvs)

        # Verification, correlation & suppression round-trip fields.
        arb = self.verification.get("arbitration") if isinstance(self.verification, dict) else None
        if isinstance(arb, dict) and arb:
            out["arbitration"] = copy.deepcopy(arb)
        corr = self.correlation if isinstance(self.correlation, dict) else (
            self.verification.get("correlation") if isinstance(self.verification, dict) else None
        )
        if isinstance(corr, dict) and corr:
            out["correlation"] = copy.deepcopy(corr)
        verif_state = self.verification.get("state") if isinstance(self.verification, dict) else ""
        if (isinstance(corr, dict) and corr.get("needs_review")) or verif_state == "needs_review":
            out["needs_review"] = True
        if isinstance(self.suppression, dict):
            out["suppressed"] = True
            for sk in ("reason", "by", "date", "package", "expires", "scope", "scope_type", "legacy_scope", "finding_id", "entity"):
                if sk in self.suppression and f"suppressed_{sk}" not in out:
                    out[f"suppressed_{sk}"] = self.suppression[sk]

        # Additive canonical metadata (never overwrites v1 keys).
        out["schema_version"] = self.schema_version
        out["finding_id"] = self.finding_id
        out["canonical_rule_id"] = self.canonical_rule_id
        out["taxonomy"] = asdict(self.taxonomy)
        out["entity"] = asdict(self.entity)
        out["evidence_sha256"] = self.evidence.sha256
        out["source_records"] = [asdict(s) for s in self.sources]
        out["provenance"] = asdict(self.provenance)
        if self.runtime_join_key:
            out["runtime_join_key"] = copy.deepcopy(self.runtime_join_key)
        return out

    @classmethod
    def from_v1(cls, raw: dict[str, Any], *, engine: str | None = None) -> "Finding":
        """Convert a v1 finding dict (or enriched v1 dict) into a canonical Finding."""
        return adapt_finding(raw, engine=engine)


@lru_cache(maxsize=1)
def _load_raw_schema() -> dict[str, Any]:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))


def load_schema() -> dict[str, Any]:
    """Return a copy of the canonical finding JSON Schema (2020-12)."""
    return copy.deepcopy(_load_raw_schema())


@lru_cache(maxsize=1)
def _validator() -> jsonschema.Draft202012Validator:
    if jsonschema is None:
        # Reachable only when the dependency is genuinely absent (an import
        # that used to be impossible: the module-level import made every
        # consumer of lib.schema fail first).  Every call site that reaches
        # here required jsonschema before this import became lazy, so the
        # behaviour at this point is unchanged - it just fails later, with
        # a message that names the missing dependency.
        raise ImportError(
            "jsonschema is required to validate findings - install the pinned"
            " requirements (requirements.txt)")
    schema = _load_raw_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def validate_finding(finding: Finding | dict[str, Any]) -> list[str]:
    """Validate a canonical Finding or dict against finding-v1.schema.json."""
    payload = finding.to_dict() if isinstance(finding, Finding) else finding
    if not isinstance(payload, dict):
        return ["finding must be an object"]
    errs = sorted(_validator().iter_errors(payload), key=lambda e: list(e.path))
    out: list[str] = []
    for err in errs:
        path = ".".join(str(p) for p in err.path) or "<root>"
        out.append(f"{path}: {err.message}")
    return out


def assert_valid_finding(finding: Finding | dict[str, Any]) -> None:
    """Validate a finding and raise SchemaValidationError on any violation."""
    errors = validate_finding(finding)
    if errors:
        raise SchemaValidationError(errors)


def _normalize_evidence_component(val: str) -> str:
    cleaned = C.redact(str(val or "")).replace("\r\n", "\n").replace("\r", "\n")
    lines = [re.sub(r"[ \t]+", " ", ln.rstrip()) for ln in cleaned.split("\n")]
    return "\n".join(lines).strip()


def make_evidence_sha256(text: str, snippet: str = "") -> str:
    """Return a deterministic SHA-256 over whitespace-normalized redacted evidence and snippet."""
    norm_text = _normalize_evidence_component(text)
    norm_snip = _normalize_evidence_component(snippet)
    payload = f"{norm_text}\n{norm_snip}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def make_finding_id(rule_id: str, entity_id: str, evidence_sha256: str) -> str:
    """Derive a stable 16-hex finding_id from rule_id, entity_id, and evidence hash."""
    raw = f"{rule_id}|{entity_id}|{evidence_sha256}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]


def _redact_value(val: Any) -> Any:
    return C.redact_data(val)


def _canonical_rule_id(rule_id: str | None) -> str:
    rid = (rule_id or "").strip()
    return CANONICAL_ALIASES.get(rid.lower(), rid)


def _split_location(location: str) -> Location:
    loc_str = C.redact(str(location or "")).strip()
    file_part = loc_str
    line_part: int | None = None
    if loc_str and not loc_str.startswith(("http://", "https://")):
        m = _TRAILING_LINE_RE.search(loc_str)
        if m:
            file_part = loc_str[: m.start()]
            try:
                line_part = int(loc_str[m.start() + 1 :])
            except ValueError:
                line_part = None
    return Location(file=file_part, line=line_part, symbol="")


_FRAMEWORK_CLASS_PREFIXES = (
    "java.",
    "javax.",
    "sun.",
    "dalvik.",
    "libcore.",
    "com.android.",
    "android.",
    "androidx.",
    "org.apache.",
    "org.json.",
)
HTTP_VERBS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"})
_HTTP_VERBS = HTTP_VERBS


def is_framework_class(cls_name: str) -> bool:
    """True when ``cls_name`` identifies an Android/JVM platform class rather than app code."""
    s = (cls_name or "").strip()
    return bool(s) and any(s.startswith(prefix) for prefix in _FRAMEWORK_CLASS_PREFIXES)


def normalize_class_name(raw_cls: str, *, package: str = "") -> str:
    """Normalize source paths, smali descriptors, or Java names to a dotted class name."""
    s = C.redact(str(raw_cls or "")).strip()
    if not s or s in ("runtime", "unknown", "APK signature", "apktool/"):
        return ""
    if s.startswith(("http://", "https://")):
        return ""
    if s.startswith("L") and s.endswith(";") and ("/" in s or len(s) > 2):
        inner = s[1:-1].strip("/")
        return inner.replace("/", ".") if inner else ""
    if s.startswith(".") and package and "/" not in s and not s.endswith((".java", ".kt", ".smali", ".xml", ".so")):
        return f"{package.strip()}{s}"
    lower = s.lower()
    if lower.endswith((".java", ".kt", ".smali")):
        p = s.lstrip("/")
        p = re.sub(r"^(?:jadx/)?sources/", "", p)
        p = re.sub(r"^smali(?:_classes\d+)?/", "", p)
        stem = p.rsplit(".", 1)[0]
        return stem.replace("/", ".").strip(".")
    if "/" in s or lower.endswith((".xml", ".json", ".txt", ".properties", ".so", ".jar", ".aar", ".dex", ".bin")):
        return ""
    return s.strip(".")


def to_smali_class(cls_name: str) -> str:
    """Convert a dotted class name into a smali type descriptor (e.g. ``Lcom/example/App;``)."""
    norm = normalize_class_name(cls_name)
    if not norm:
        return ""
    return f"L{norm.replace('.', '/')};"


def outer_class_name(cls_name: str) -> str:
    """Strip inner/anonymous class suffixes (``com.example.App$1`` -> ``com.example.App``)."""
    norm = normalize_class_name(cls_name)
    if not norm:
        return ""
    return norm.split("$", 1)[0]


def _derive_entity(
    raw: dict[str, Any],
    loc: Location,
    rule_id: str,
    engine: str,
    redacted_locs: list[dict[str, Any]] | None = None,
) -> Entity:
    existing = raw.get("entity")
    if isinstance(existing, dict) and existing.get("id"):
        etype = str(existing.get("type") or "unknown")
        if etype not in VALID_ENTITY_TYPES:
            etype = "unknown"
        return Entity(
            type=etype,
            id=C.redact(str(existing["id"])).strip(),
            package=C.redact(str(existing.get("package") or "")),
        )

    pkg = C.redact(str(raw.get("sdk_package") or ""))
    dep = C.redact(str(raw.get("dependency") or "")).strip()
    if dep or engine == "sca":
        eid = C.redact(str(dep or loc.file or rule_id)).strip()
        return Entity(type="library", id=eid, package=pkg)
    if engine == "zap" or loc.file.startswith(("http://", "https://")):
        eid = loc.file or rule_id
        return Entity(type="endpoint", id=eid, package=pkg)
    fallback_file = loc.file
    if not fallback_file and redacted_locs and isinstance(redacted_locs[0], dict):
        fallback_file = str(redacted_locs[0].get("file") or "")
    # Preserve file-backed entity identity when file path is known on static/mobsf
    # findings so finding_id stays stable when method/class context is populated.
    if fallback_file and fallback_file not in ("runtime", "AndroidManifest.xml") and engine in ("static", "mobsf"):
        return Entity(type="file", id=fallback_file, package=pkg)
    cls_name = C.redact(str(raw.get("caller_cls") or raw.get("cls") or "")).strip()
    method_name = C.redact(str(raw.get("caller_method") or raw.get("method") or "")).strip()
    if not raw.get("caller_method") and engine == "dynamic" and method_name.upper() in HTTP_VERBS:
        method_name = ""
    if method_name:
        eid = f"{cls_name}#{method_name}" if cls_name else method_name
        return Entity(type="method", id=eid, package=pkg or cls_name)
    if cls_name:
        return Entity(type="class", id=cls_name, package=pkg or cls_name)
    if fallback_file == "AndroidManifest.xml" or rule_id.startswith("MANIFEST-"):
        return Entity(type="manifest", id=fallback_file or "AndroidManifest.xml", package=pkg)
    if fallback_file == "runtime" or engine == "dynamic":
        return Entity(type="runtime", id=f"{rule_id}@runtime", package=pkg)
    if fallback_file:
        return Entity(type="file", id=fallback_file, package=pkg)
    return Entity(type="unknown", id=rule_id, package=pkg)


def derive_runtime_join_key(
    raw: dict[str, Any],
    *,
    canonical_rule: str,
    entity: Entity,
    loc: Location,
    engine: str,
    redacted_locs: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Derive canonical ``runtime_join_key`` linking static locations and runtime calls."""
    existing = raw.get("runtime_join_key")
    if isinstance(existing, dict) and existing.get("join_id"):
        return C.redact_data({
            "canonical_rule_id": str(existing.get("canonical_rule_id") or canonical_rule),
            "entity_id": str(existing.get("entity_id") or entity.id),
            "class_name": str(existing.get("class_name") or ""),
            "smali_class": str(existing.get("smali_class") or ""),
            "method": str(existing.get("method") or ""),
            "hook_class": str(existing.get("hook_class") or ""),
            "hook_method": str(existing.get("hook_method") or ""),
            "discriminator": str(existing.get("discriminator") or entity.id),
            "join_id": str(existing.get("join_id")),
        })

    loc_first = (
        redacted_locs[0]
        if redacted_locs and isinstance(redacted_locs[0], dict)
        else {}
    )
    raw_cls = str(raw.get("cls") or loc_first.get("cls") or "").strip()
    raw_method = str(raw.get("method") or loc_first.get("method") or "").strip()
    raw_smali = str(raw.get("smali_class") or loc_first.get("smali_class") or "").strip()
    caller_cls = str(raw.get("caller_cls") or "").strip()
    caller_method = str(raw.get("caller_method") or "").strip()
    pkg_hint = str(raw.get("package") or entity.package or "").strip()

    hook_class = ""
    hook_method = ""
    class_name = ""
    method_name = ""

    if engine == "dynamic":
        norm_raw_cls = normalize_class_name(raw_cls, package=pkg_hint)
        if caller_cls:
            class_name = normalize_class_name(caller_cls, package=pkg_hint)
            method_name = C.redact(caller_method).strip()
            hook_class = norm_raw_cls
            hook_method = (
                "" if raw_method.upper() in HTTP_VERBS and not norm_raw_cls else C.redact(raw_method).strip()
            )
        elif norm_raw_cls and not is_framework_class(norm_raw_cls):
            class_name = norm_raw_cls
            method_name = C.redact(raw_method).strip()
            hook_class = norm_raw_cls
            hook_method = method_name
        else:
            hook_class = norm_raw_cls
            hook_method = (
                "" if raw_method.upper() in HTTP_VERBS and not caller_cls else C.redact(raw_method).strip()
            )
            class_name = normalize_class_name(str(raw.get("component") or ""), package=pkg_hint)
            method_name = C.redact(caller_method).strip()
    else:
        class_name = normalize_class_name(raw_cls, package=pkg_hint)
        if not class_name and raw_smali:
            class_name = normalize_class_name(raw_smali, package=pkg_hint)
        if not class_name:
            class_name = normalize_class_name(loc.file, package=pkg_hint)
        method_name = C.redact(raw_method).strip()

    smali_desc = raw_smali if raw_smali.startswith("L") and raw_smali.endswith(";") else (
        to_smali_class(class_name) if class_name else ""
    )
    disc_override = C.redact(str(raw.get("discriminator") or "")).strip()
    if disc_override:
        discriminator = disc_override
    elif class_name and method_name:
        discriminator = f"{class_name}#{method_name}"
    elif class_name:
        discriminator = class_name
    elif hook_class and hook_method:
        discriminator = f"{hook_class}#{hook_method}"
    elif hook_class:
        discriminator = hook_class
    else:
        discriminator = entity.id

    join_id = f"{canonical_rule}|{discriminator}" if discriminator else canonical_rule
    return C.redact_data({
        "canonical_rule_id": canonical_rule,
        "entity_id": entity.id,
        "class_name": class_name,
        "smali_class": smali_desc,
        "method": method_name,
        "hook_class": hook_class,
        "hook_method": hook_method,
        "discriminator": discriminator,
        "join_id": join_id,
    })


def normalize_cvss(val: Any) -> float | None:
    """Parse and validate a numeric CVSS score in ``[0.0, 10.0]``.

    Accepts finite ``int``/``float`` values (excluding ``bool``) and numeric
    strings without underscore separators. Returns ``None`` for booleans,
    non-numeric strings, non-finite values, out-of-range numbers, or
    unsupported container types without raising.
    """
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, (int, float)):
        try:
            num = float(val)
        except OverflowError:
            return None
    elif isinstance(val, str):
        text = val.strip()
        if not text or "_" in text:
            return None
        try:
            num = float(text)
        except ValueError:
            return None
    else:
        return None
    if not (math.isfinite(num) and 0.0 <= num <= 10.0):
        return None
    return 0.0 if num == 0.0 else num


def cvss_score_from_vector(vector: Any) -> float | None:
    """Compute a finite CVSS 3.0/3.1/4.0 base score in ``[0.0, 10.0]`` via ``lib.versioning``."""
    if not isinstance(vector, str):
        return None
    text = vector.strip()
    if any(ch.isspace() or ch == "`" or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    if text.startswith("CVSS:4.0/"):
        score = VER.parse_cvss4_vector(text)
    elif text.startswith(("CVSS:3.0/", "CVSS:3.1/")):
        score = VER.parse_cvss_vector(text)
    else:
        return None
    return normalize_cvss(score)


def normalize_cvss_vector(val: Any) -> str | None:
    """Validate and strip a CVSS 3.0/3.1/4.0 vector string using ``lib.versioning``."""
    if not isinstance(val, str):
        return None
    text = val.strip()
    return text if cvss_score_from_vector(text) is not None else None


def normalize_cvss_info(val: Any) -> dict[str, Any] | None:
    """Validate an optional finding ``cvss`` dict (``base_score``, ``vector``, ``version``)."""
    if not isinstance(val, dict):
        return None
    score = normalize_cvss(val.get("base_score"))
    vector = normalize_cvss_vector(val.get("vector"))
    version = str(val.get("version") or "3.1").strip()
    if score is None or vector is None or version not in ("3.0", "3.1", "4.0"):
        return None
    if not vector.startswith(f"CVSS:{version}/"):
        return None
    vec_score = cvss_score_from_vector(vector)
    if vec_score is None or abs(vec_score - score) > 0.05:
        return None
    return {
        "base_score": score,
        "vector": vector,
        "version": version,
    }


def resolve_cvss_pair(
    raw_cvss: Any,
    raw_cvss_vector: Any,
    *,
    warn_context: str = "",
) -> tuple[float | None, str | None]:
    """Reconcile an explicit ``(cvss, cvss_vector)`` pair without contradiction.

    Preserves any valid explicit numeric score (never overwritten), drops a
    vector when ``raw_cvss`` is non-``None`` and invalid (so no orphan vector
    synthesizes a score on round-trip), drops a vector whose computed score
    disagrees with the explicit score by more than 0.05, and derives a score
    from a valid vector only when ``raw_cvss`` is ``None``.
    """
    cvss_val = normalize_cvss(raw_cvss)
    cvss_vec_val = normalize_cvss_vector(raw_cvss_vector)
    if cvss_val is not None:
        if cvss_vec_val is not None:
            vec_score = cvss_score_from_vector(cvss_vec_val)
            if vec_score is not None and abs(vec_score - cvss_val) > 0.05:
                if warn_context:
                    C.warn(
                        f"{warn_context}: dropping contradictory cvss_vector "
                        f"(vector scores {vec_score:.1f}, explicit cvss is {cvss_val:.1f})"
                    )
                cvss_vec_val = None
        return cvss_val, cvss_vec_val
    if raw_cvss is not None:
        return None, None
    if cvss_vec_val is not None:
        return cvss_score_from_vector(cvss_vec_val), cvss_vec_val
    return None, None


def _cvss_severity_band(score: float) -> str:
    """Map a numeric CVSS base score to its standard qualitative severity band."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "info"


def _default_rule_cvss(
    canonical_rule: str,
    rule_id: str,
    severity: str,
) -> tuple[float | None, str | None]:
    """Look up a rule's default CVSS vector when its band matches ``severity``.

    Prefers an exact rule-ID entry (including uppercase aliases such as
    ``KT-WEBVIEW-CLIENT``) over the canonical rule ID so aliased rules keep
    their own calibrated vector.  Refuses to attach a default whose computed
    CVSS band disagrees with the finding's declared severity.
    """
    tax_entry: dict[str, Any] = {}
    try:
        for candidate in (rule_id, rule_id.upper(), canonical_rule):
            if not candidate:
                continue
            found = MT.lookup_rule(candidate)
            if found:
                tax_entry = found
                break
    except (FileNotFoundError, OSError):
        return None, None
    vec = normalize_cvss_vector(tax_entry.get("cvss_vector"))
    if vec is None:
        return None, None
    score = cvss_score_from_vector(vec)
    if score is None:
        return None, None
    if _cvss_severity_band(score) != severity:
        return None, None
    return score, vec


def _normalize_severity(raw_sev: Any) -> str:
    sev = str(raw_sev or "").strip().lower()
    if sev not in VALID_SEVERITIES:
        raise SchemaValidationError([f"severity: invalid value {raw_sev!r}"])
    return sev


def _normalize_confidence(raw_conf: Any, default: str = "potential") -> str:
    if raw_conf is None or str(raw_conf).strip() == "":
        return default
    conf = str(raw_conf).strip().lower()
    if conf == "info":
        return "potential"
    if conf not in VALID_CONFIDENCES:
        raise SchemaValidationError([f"confidence: invalid value {raw_conf!r}"])
    return conf


def _normalize_taxonomy(raw: dict[str, Any], canonical_rule: str) -> Taxonomy:
    existing = raw.get("taxonomy")
    if isinstance(existing, dict):
        return Taxonomy(
            masvs=[str(x) for x in (existing.get("masvs") or []) if x is not None and str(x).strip() not in ("", "None")],
            maswe=[str(x) for x in (existing.get("maswe") or []) if x is not None and str(x).strip() not in ("", "None")],
            mastg_tests=[str(x) for x in (existing.get("mastg_tests") or []) if x is not None and str(x).strip() not in ("", "None")],
            cwe=[str(x) for x in (existing.get("cwe") or []) if x is not None and str(x).strip() not in ("", "None")],
        )
    try:
        tax_entry = MT.lookup_rule(canonical_rule) or MT.lookup_rule(str(raw.get("rule_id") or "")) or {}
    except (FileNotFoundError, OSError):
        tax_entry = {}
    masvs_list: list[str] = []
    raw_masvs = str(raw.get("masvs") or "").strip()
    if raw_masvs:
        masvs_list.append(raw_masvs)
    elif tax_entry.get("masvs"):
        masvs_list.append(str(tax_entry["masvs"]))

    cwe_list: list[str] = []
    raw_cwe = raw.get("cwe")
    if raw_cwe is not None:
        raw_cwe_s = str(raw_cwe).strip()
        if raw_cwe_s and raw_cwe_s != "None":
            cwe_list.append(raw_cwe_s)
    for c in (raw.get("cwes") or []):
        if c is None:
            continue
        cs = str(c).strip()
        if cs and cs != "None" and cs not in cwe_list:
            cwe_list.append(cs)
    for c in (tax_entry.get("cwe") or []):
        if c is None:
            continue
        cs = str(c).strip()
        if cs and cs != "None" and cs not in cwe_list:
            cwe_list.append(cs)

    return Taxonomy(
        masvs=masvs_list,
        maswe=[str(x) for x in (tax_entry.get("maswe") or [])],
        mastg_tests=[str(x) for x in (tax_entry.get("mastg_tests") or [])],
        cwe=cwe_list,
    )


def _redact_locations(raw_locs: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_locs, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_locs:
        if isinstance(item, dict):
            loc: dict[str, Any] = {"file": C.redact(str(item.get("file") or ""))}
            if item.get("line") is not None:
                try:
                    line_val = int(item["line"])
                    if line_val >= 0:
                        loc["line"] = line_val
                except (ValueError, TypeError):
                    pass
            if "snippet" in item:
                loc["snippet"] = C.redact(str(item.get("snippet") or ""))
            for k in ("cls", "method", "smali_class", "abi"):
                if item.get(k):
                    loc[k] = C.redact(str(item[k]))
            # Per-occurrence certainty/exposure: grouped findings carry the
            # weakest defensible aggregate, so each location must keep its own
            # value or the preservation is lost at the canonical layer.
            if item.get("confidence"):
                loc["confidence"] = C.redact(str(item["confidence"]))
            if item.get("reachability"):
                loc["reachability"] = C.redact(str(item["reachability"]))
            if isinstance(item.get("facts"), dict):
                loc["facts"] = C.redact_data(item["facts"])
            out.append(loc)
    return out


_KNOWN_HANDLED_KEYS = frozenset({
    "schema_version", "finding_id", "rule_id", "canonical_rule_id",
    "also_reported_as", "title", "severity", "masvs", "confidence",
    "evidence", "evidence_sha256", "location", "snippet", "locations",
    "locations_truncated", "cwe", "cwes", "source", "sources",
    "masvs_controls",
    "source_records", "taxonomy", "entity", "provenance", "positive",
    "occurrences", "origin", "sdk_package", "reachability", "cve",
    "cvss", "cvss_vector", "dependency", "version", "arbitration", "verification",
    "runtime_join_key", "correlation", "needs_review",
    "finding_kind", "verification_state", "exploitability", "evidence_quality",
    "suppressed", "suppression",
    "suppressed_reason", "suppressed_by", "suppressed_date", "suppressed_package",
    "suppressed_expires", "suppressed_scope", "suppressed_scope_type",
    "suppressed_legacy_scope", "suppressed_finding_id", "suppressed_entity",
})


def _adapt_common(
    raw: dict[str, Any],
    *,
    engine: str,
    artefact: str = "",
    analyzer: str = "",
    tool_version: str = "",
    apk_sha256: str = "",
    run_id: str = "",
    first_seen: str = "",
    secaudit_version: str = "",
) -> Finding:
    if not isinstance(raw, dict):
        raise SchemaValidationError(["finding must be an object"])

    rule_id = str(raw.get("rule_id") or "").strip()
    if not rule_id:
        raise SchemaValidationError(["rule_id: missing or empty"])

    title = C.redact(str(raw.get("title") or "")).strip()
    if not title:
        raise SchemaValidationError(["title: missing or empty"])

    sev = _normalize_severity(raw.get("severity"))
    conf = _normalize_confidence(raw.get("confidence"), default="potential")
    canonical = str(raw.get("canonical_rule_id") or _canonical_rule_id(rule_id)).strip()

    extra_dict = raw.get("extra")
    if not isinstance(extra_dict, dict):
        extra_dict = {}
    raw_locs = raw.get("locations") if isinstance(raw.get("locations"), list) else extra_dict.get("locations")
    redacted_locs = _redact_locations(raw_locs)
    loc = _split_location(str(raw.get("location") or ""))
    entity = _derive_entity(raw, loc, canonical, engine, redacted_locs)

    ev_text = C.redact(str(raw.get("evidence") or ""))
    ev_snip = C.redact(str(raw.get("snippet") or ""))
    ev_sha = str(raw.get("evidence_sha256") or "") or make_evidence_sha256(ev_text, ev_snip)
    loc_trunc = bool(raw.get("locations_truncated") or extra_dict.get("locations_truncated", False))

    taxonomy = _normalize_taxonomy(raw, canonical)
    finding_id = str(raw.get("finding_id") or "") or make_finding_id(canonical, entity.id, ev_sha)

    src_records_raw = raw.get("source_records")
    sources: list[SourceRecord] = []
    if isinstance(src_records_raw, list) and src_records_raw:
        for sr in src_records_raw:
            if isinstance(sr, dict) and sr.get("engine"):
                sources.append(SourceRecord(
                    engine=str(sr["engine"]),
                    rule_id=str(sr.get("rule_id") or rule_id),
                    severity=_normalize_severity(sr.get("severity") or sev),
                    confidence=_normalize_confidence(sr.get("confidence") or conf),
                    analyzer=str(sr.get("analyzer") or analyzer),
                    tool_version=str(sr.get("tool_version") or tool_version),
                    raw_finding_id=str(sr.get("raw_finding_id") or ""),
                    artefact=str(sr.get("artefact") or artefact),
                ))
    if not sources:
        raw_sources = raw.get("sources")
        if isinstance(raw_sources, list) and raw_sources:
            for eng in raw_sources:
                sources.append(SourceRecord(
                    engine=str(eng),
                    rule_id=rule_id,
                    severity=sev,
                    confidence=conf,
                    analyzer=analyzer or f"{eng}/1.0",
                    tool_version=tool_version,
                    artefact=artefact,
                ))
        else:
            sources.append(SourceRecord(
                engine=engine,
                rule_id=rule_id,
                severity=sev,
                confidence=conf,
                analyzer=analyzer or f"{engine}/1.0",
                tool_version=tool_version,
                artefact=artefact,
            ))

    occ = raw.get("occurrences") or extra_dict.get("occurrences") or 1
    try:
        occ_int = max(1, int(occ))
    except (ValueError, TypeError):
        occ_int = 1

    positive_flag = bool(raw.get("positive") or extra_dict.get("positive", False))
    semantics = FS.derive_semantics(
        raw,
        engine=engine,
        positive=positive_flag,
        engines=sorted({s.engine for s in sources if s.engine}),
    )

    raw_cvss_present = raw.get("cvss") is not None
    cvss_val, cvss_vec_val = resolve_cvss_pair(
        raw.get("cvss"),
        raw.get("cvss_vector"),
        warn_context=f"{engine}: {rule_id}",
    )
    if (
        cvss_val is None
        and not raw_cvss_present
        and cvss_vec_val is None
        and not positive_flag
        and sev != "info"
        and engine.strip().lower() != "sca"
        and not canonical.upper().startswith("SCA-")
        and not rule_id.upper().startswith("SCA-")
        and semantics["finding_kind"] not in (
            "positive_control", "observation", "coverage_gap", "dependency_advisory"
        )
    ):
        cvss_val, cvss_vec_val = _default_rule_cvss(canonical, rule_id, sev)

    attributes: dict[str, Any] = {
        "occurrences": occ_int,
        "origin": C.redact(str(raw.get("origin") or extra_dict.get("origin") or "app")),
        "sdk_package": C.redact(str(raw.get("sdk_package") or extra_dict.get("sdk_package") or "")),
        "reachability": C.redact(str(raw.get("reachability") or "unknown")),
        "cve": C.redact_data(raw.get("cve")),
        "cvss": cvss_val,
        "dependency": C.redact_data(raw.get("dependency")),
        "version": C.redact_data(raw.get("version")),
    }
    if cvss_vec_val is not None:
        attributes["cvss_vector"] = cvss_vec_val

    arb = raw.get("arbitration")
    raw_verif = raw.get("verification")
    if not isinstance(raw_verif, dict):
        raw_verif = {}
    if not isinstance(arb, dict) and isinstance(raw_verif.get("arbitration"), dict):
        arb = raw_verif.get("arbitration")
    corr_raw = raw.get("correlation")
    if not isinstance(corr_raw, dict) and isinstance(raw_verif.get("correlation"), dict):
        corr_raw = raw_verif.get("correlation")
    correlation = C.redact_data(copy.deepcopy(corr_raw)) if isinstance(corr_raw, dict) else None
    verif: dict[str, Any] = {
        "state": "unverified",
        "arbitration": copy.deepcopy(arb) if isinstance(arb, dict) else None,
        "correlation": copy.deepcopy(correlation),
    }
    if isinstance(arb, dict):
        arb_state = str(arb.get("state") or "")
        if arb_state == "corroborated" or arb.get("corroborated"):
            verif["state"] = "corroborated"
        elif arb_state == "refuted_by_observation" or arb.get("refuted") or arb.get("downgraded"):
            verif["state"] = "refuted_by_observation"
    if (
        bool(raw.get("needs_review"))
        or (isinstance(correlation, dict) and bool(correlation.get("needs_review")))
        or raw_verif.get("state") == "needs_review"
    ):
        verif["state"] = "needs_review"

    runtime_join_key = derive_runtime_join_key(
        raw,
        canonical_rule=canonical,
        entity=entity,
        loc=loc,
        engine=engine,
        redacted_locs=redacted_locs,
    )

    suppression: dict[str, Any] | None = None
    if raw.get("suppressed"):
        if isinstance(raw.get("suppression"), dict):
            suppression = copy.deepcopy(raw["suppression"])
        else:
            suppression = {
                k: raw[f"suppressed_{k}"]
                for k in ("reason", "by", "date", "package", "expires", "scope", "scope_type", "legacy_scope", "finding_id", "entity")
                if f"suppressed_{k}" in raw
            }

    prov_raw = raw.get("provenance")
    if not isinstance(prov_raw, dict):
        prov_raw = {}
    provenance = Provenance(
        first_seen=str(prov_raw.get("first_seen") or first_seen),
        run_id=str(prov_raw.get("run_id") or run_id),
        apk_sha256=str(prov_raw.get("apk_sha256") or apk_sha256),
        secaudit_version=str(prov_raw.get("secaudit_version") or secaudit_version),
    )

    preserved_extra: dict[str, Any] = {}
    for k, v in raw.items():
        if k not in _KNOWN_HANDLED_KEYS:
            preserved_extra[k] = copy.deepcopy(v)
    if "occurrences" in raw or "occurrences" in extra_dict:
        preserved_extra["occurrences"] = occ_int
    if "cwes" in raw:
        preserved_extra["cwes"] = copy.deepcopy(raw["cwes"])
    if "masvs_controls" in raw:
        preserved_extra["masvs_controls"] = copy.deepcopy(raw["masvs_controls"])
    if str(raw.get("confidence") or "").strip().lower() == "info":
        preserved_extra["_v1_confidence"] = "info"
    preserved_extra = C.redact_data(preserved_extra)

    finding = Finding(
        schema_version=SCHEMA_VERSION,
        finding_id=finding_id,
        rule_id=rule_id,
        canonical_rule_id=canonical,
        also_reported_as=[str(x) for x in (raw.get("also_reported_as") or [])],
        title=title,
        severity=sev,
        confidence=conf,
        taxonomy=taxonomy,
        entity=entity,
        location=loc,
        evidence=Evidence(
            text=ev_text,
            sha256=ev_sha,
            redacted=True,
            snippet=ev_snip,
            locations=redacted_locs,
            locations_truncated=loc_trunc,
        ),
        sources=sources,
        provenance=provenance,
        attributes=attributes,
        verification=verif,
        runtime_join_key=runtime_join_key,
        correlation=correlation,
        suppression=suppression,
        positive=positive_flag,
        finding_kind=semantics["finding_kind"],
        verification_state=semantics["verification_state"],
        exploitability=semantics["exploitability"],
        evidence_quality=semantics["evidence_quality"],
        extra=preserved_extra,
    )
    assert_valid_finding(finding)
    return finding


def from_static(raw: dict[str, Any], *, artefact: str = "static.json", **kw: Any) -> Finding:
    """Adapt a static.py finding dict into a validated canonical Finding."""
    return _adapt_common(raw, engine="static", artefact=artefact, **kw)


def from_sca(raw: dict[str, Any], *, artefact: str = "sca.json", **kw: Any) -> Finding:
    """Adapt an sca.py finding dict into a validated canonical Finding."""
    return _adapt_common(raw, engine="sca", artefact=artefact, **kw)


def from_mobsf(raw: dict[str, Any], *, artefact: str = "mobsf.json", **kw: Any) -> Finding:
    """Adapt a mobsf.py finding dict into a validated canonical Finding."""
    return _adapt_common(raw, engine="mobsf", artefact=artefact, **kw)


def from_dynamic(raw: dict[str, Any], *, artefact: str = "dynamic/findings.json", **kw: Any) -> Finding:
    """Adapt a dynamic.py finding dict into a validated canonical Finding."""
    return _adapt_common(raw, engine="dynamic", artefact=artefact, **kw)


def from_zap(raw: dict[str, Any], *, artefact: str = "dynamic/zap/zap_passive.json", **kw: Any) -> Finding:
    """Adapt either a raw ZAP alert dict or a normalized ZAP-* dict into a Finding."""
    if not isinstance(raw, dict):
        raise SchemaValidationError(["ZAP finding must be an object"])
    if "rule_id" in raw:
        return _adapt_common(raw, engine="zap", artefact=artefact, **kw)
    alert_raw = raw.get("alert")
    if not alert_raw:
        raise SchemaValidationError(["ZAP alert missing 'alert' or 'rule_id'"])
    risk = str(raw.get("risk") or "").strip().lower()
    alert_name = C.redact(str(alert_raw))
    # Distinct alert names must yield distinct rule ids: truncating the slug
    # alone collapsed names sharing a prefix (e.g. ZAP's
    # "X-Content-Type-Options Header Missing" vs "... Header Not Set"), which
    # then merged on (rule_id, url) downstream and lost severity/title.  The
    # id is therefore the full-name slug (length-bounded) plus a stable hash
    # suffix of the full redacted name — deterministic across runs, no
    # timestamps, and derived from redacted text so no secret-shaped
    # substring ever feeds the digest.
    slug = _NON_ALNUM_RE.sub("-", alert_name).strip("-").upper()[:48].rstrip("-") or "PASSIVE"
    name_digest = hashlib.sha256(alert_name.encode("utf-8")).hexdigest()[:8].upper()
    cwes: list[Any] = []
    if isinstance(raw.get("cweid"), list):
        for c in raw["cweid"]:
            val = c.get("id") if isinstance(c, dict) else c
            if val is not None and str(val).strip() not in ("", "None"):
                cwes.append(val)
    severity = ZAP_RISK_SEVERITY.get(risk)
    sev_note = ""
    if severity is None:
        # An unrecognised risk spelling must not demote the alert into a
        # low-severity defect by falling through an else-branch.
        severity = "medium"
        sev_note = f"unrecognised ZAP risk {risk!r} mapped to medium"
    conf_note = ""
    conf = ZAP_CONFIDENCE.get(str(raw.get("confidence") or "").strip().lower())
    if conf is None:
        conf = "likely"
        if str(raw.get("confidence") or "").strip():
            conf_note = (f"unrecognised ZAP confidence {raw.get('confidence')!r} "
                         f"mapped to likely")
    normalized = {
        "rule_id": f"ZAP-{slug}-{name_digest}",
        "title": f"Passive proxy alert: {alert_name}",
        "severity": severity,
        "masvs": zap_masvs_for_alert(alert_name),
        "confidence": conf,
        "evidence": C.redact(f"{raw.get('url', '')} — {raw.get('evidence', '')}"[:400]),
        "location": C.redact(str(raw.get("url", ""))),
        "snippet": "",
        "source": "zap",
        "cwes": cwes,
    }
    if sev_note or conf_note:
        normalized["note"] = "; ".join(n for n in (sev_note, conf_note) if n)
    return _adapt_common(normalized, engine="zap", artefact=artefact, **kw)


def from_plugin(
    raw: dict[str, Any],
    *,
    engine: str = "plugin",
    artefact: str = "",
    **kw: Any,
) -> Finding:
    """Adapt a generic plugin finding dict into a validated canonical Finding."""
    eng = str(raw.get("source") or engine or "plugin").strip() or "plugin"
    art = artefact or f"findings.{eng}.json"
    return _adapt_common(raw, engine=eng, artefact=art, **kw)


_ENGINE_ADAPTERS = {
    "static": from_static,
    "sca": from_sca,
    "mobsf": from_mobsf,
    "dynamic": from_dynamic,
    "zap": from_zap,
}


def adapt_finding(raw: dict[str, Any], *, engine: str | None = None, **kw: Any) -> Finding:
    """Dispatch a raw engine finding dict to the matching engine adapter."""
    if not isinstance(raw, dict):
        raise SchemaValidationError(["finding must be an object"])
    eng = str(engine or raw.get("source") or "").strip().lower()
    if "+" in eng:
        eng = eng.split("+", 1)[0]
    if not eng:
        rid = str(raw.get("rule_id") or "").upper()
        if rid.startswith("ZAP-") or "alert" in raw:
            eng = "zap"
        elif rid.startswith("MOBSF-"):
            eng = "mobsf"
        elif rid.startswith("SCA-"):
            eng = "sca"
        elif rid.startswith("DYN-"):
            eng = "dynamic"
        else:
            eng = "static"
    adapter = _ENGINE_ADAPTERS.get(eng)
    if adapter is not None:
        return adapter(raw, **kw)
    return from_plugin(raw, engine=eng, **kw)


def adapt_findings(
    raw_items: list[dict[str, Any]],
    *,
    engine: str,
    **kw: Any,
) -> list[dict[str, Any]]:
    """Adapt and validate a list of engine findings to v1+canonical dicts, skipping invalid items."""
    out: list[dict[str, Any]] = []
    for item in raw_items:
        try:
            out.append(adapt_finding(item, engine=engine, **kw).to_v1())
        except SchemaValidationError as exc:
            C.warn(f"{engine}: rejected invalid finding: {exc}")
    return out
