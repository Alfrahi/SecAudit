"""Target and run identity: the freshness contract for stage artefacts.

Every stage artefact that carries security evidence names the target it was
produced for and the toolkit invocation that produced it.  The report loader,
the optional analyzers and the coverage tables compare that recorded identity
against the *current* target before the evidence is used, so findings, CVEs,
runtime observations and plugin output from a different build of the same
package can never be attributed to this one.

The contract has two parts:

- ``TargetIdentity`` - the canonical assessment input (path, SHA-256, format,
  package/bundle id) plus the provenance of any derived input a stage actually
  processed (an AAB's extracted APK, a Gadget-repackaged build).  The anchor
  record lives in ``inventory.json``'s additive ``assessment`` block, written
  by the inventory stage from the bytes it actually hashed; a work directory
  whose inventory carries that block is *identity-aware*, and legacy artefacts
  without any identity there are quarantined rather than silently loaded.
- ``AssessmentRun`` - one toolkit invocation: an opaque run id, its start
  timestamp, the toolkit version and source revision, and SHA-256 digests of
  the sanitized effective configuration, the detection rules and the vendored
  MASVS/MASTG catalogue.

Freshness comparison deliberately reuses the hash-record-then-compare approach
the SBOM stage already applies to its SCA/Syft inputs: a comparison is only
enforced when the *current* target hash is known; evidence that cannot be
compared (no recorded hash on either side) degrades visibly instead of
inventing a verdict.  Invented hashes are never written: a stage that cannot
hash its input records no identity at all, and the artefact stays honest.

This module is a leaf: it imports only ``common`` and the pure rule/catalogue
data, so every stage module (and the plugin host) can use it without creating
import cycles.
"""
from __future__ import annotations

import hashlib
import json
import re
import secrets
import threading
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import common as C

#: Version of the additive ``assessment`` identity block written into artefacts.
IDENTITY_SCHEMA_VERSION = "1.0"

# Verdicts returned by compare_target().
FRESH = "fresh"            # artefact identity matches the current target
STALE = "stale"            # artefact was produced for a different input hash
FOREIGN = "foreign"        # artefact names a different package on this work dir
LEGACY = "legacy"          # artefact predates identity recording; unverifiable
UNVERIFIED = "unverified"  # current target hash unknown; nothing to compare

# How the artefact's evidence relates to the canonical signed input.
DERIVATION_ORIGINAL = "original"
DERIVATION_AAB_UNIVERSAL = "aab_universal"
DERIVATION_AAB_BASE = "aab_base_extract"
DERIVATION_GADGET = "gadget_repackage"

_SHA256_RE_LEN = 64


def _sha256_hex(val: Any) -> str:
    """Lowercase 64-hex digest from untrusted JSON, or "" when not a digest."""
    if not isinstance(val, str):
        return ""
    cleaned = val.strip().lower()
    if len(cleaned) != _SHA256_RE_LEN:
        return ""
    try:
        int(cleaned, 16)
    except ValueError:
        return ""
    return cleaned


@lru_cache(maxsize=64)
def _hash_file_cached(path: str, mtime_ns: int, size: int) -> str:
    del mtime_ns, size  # only the cache key: a changed file changes both
    return C.sha256_file(Path(path))


def hash_input_file(path: Path | str) -> str:
    """SHA-256 of a target input file, memoized per (path, mtime, size).

    Report loading re-derives the current target identity several times in one
    run (render, SUMMARY gate, history); hashing a large APK each time would
    dominate the report stage.  The memo key includes mtime and size, so a
    rebuilt file at the same path is re-hashed - the cache can never serve a
    stale digest for changed input bytes.
    """
    p = Path(path)
    try:
        st = p.stat()
    except OSError:
        return ""
    try:
        return _hash_file_cached(str(p), st.st_mtime_ns, st.st_size)
    except OSError:
        return ""


@dataclass(frozen=True)
class TargetIdentity:
    """Identity of the assessment target one artefact was produced for."""

    canonical_path: str = ""
    sha256: str = ""
    effective_sha256: str = ""
    format: str = ""
    package: str = ""
    display_path: str = ""
    derivation: str = DERIVATION_ORIGINAL
    derived: tuple[dict[str, Any], ...] = ()
    # True when read from the work dir's identity record (inventory.json's
    # assessment block) rather than derived from a file hash or engine field.
    identity_recorded: bool = False

    def to_dict(self) -> dict[str, Any]:
        if not self.sha256 and not self.effective_sha256:
            return {}
        out: dict[str, Any] = {
            "canonical_path": self.canonical_path,
            "sha256": self.sha256,
            "effective_sha256": self.effective_sha256 or self.sha256,
            "format": self.format,
            "package": self.package,
            "display_path": self.display_path,
            "derivation": self.derivation,
            "derived": [dict(d) for d in self.derived],
        }
        return {k: v for k, v in out.items() if v not in ("", (), None)}

    @classmethod
    def from_record(cls, target: Any) -> "TargetIdentity":
        """Rebuild an identity from a persisted ``assessment.target`` dict."""
        if not isinstance(target, dict):
            return cls()
        sha = _sha256_hex(target.get("sha256"))
        eff = _sha256_hex(target.get("effective_sha256"))
        if not sha and not eff:
            return cls()
        derived = tuple(
            d for d in (target.get("derived") or [])
            if isinstance(d, dict)
        )
        return cls(
            canonical_path=str(target.get("canonical_path") or ""),
            sha256=sha,
            effective_sha256=eff or sha,
            format=str(target.get("format") or ""),
            package=str(target.get("package") or ""),
            display_path=str(target.get("display_path") or ""),
            derivation=str(target.get("derivation") or DERIVATION_ORIGINAL),
            derived=derived,
            identity_recorded=True,
        )

    @property
    def known(self) -> bool:
        return bool(self.sha256)

    @property
    def accepted_hashes(self) -> frozenset[str]:
        """Digests that count as "this target": canonical and effective input."""
        return frozenset(h for h in (self.sha256, self.effective_sha256) if h)


def _format_of(path: Path | str) -> str:
    suffix = Path(str(path)).suffix.lower()
    if suffix == ".aab":
        return "aab"
    if suffix == ".ipa":
        return "ipa"
    return "apk"


def _derivation_of_aab(mode: Any) -> str:
    return (
        DERIVATION_AAB_UNIVERSAL
        if str(mode or "") == "bundletool_universal"
        else DERIVATION_AAB_BASE
    )


def _inventory_target(inv: dict) -> TargetIdentity:
    """Identity from a plain (pre-identity) inventory document."""
    sha = _sha256_hex(inv.get("sha256"))
    if not sha:
        return TargetIdentity()
    # Android inventory names the input `file` (an AAB re-records it as
    # `source_aab`); iOS inventory names it `artifact_path`.
    canonical = str(
        inv.get("file") or inv.get("source_aab") or inv.get("artifact_path") or ""
    )
    eff = _sha256_hex(inv.get("scan_apk_sha256")) or sha
    fmt = str(inv.get("input_format") or "").strip().lower()
    if not fmt:
        if canonical:
            fmt = _format_of(canonical)
        else:
            fmt = "ipa" if str(inv.get("platform") or "").lower() == "ios" else "apk"
    derivation = DERIVATION_ORIGINAL
    derived: tuple[dict[str, Any], ...] = ()
    if fmt == "aab" and eff != sha:
        derivation = _derivation_of_aab(inv.get("aab_mode"))
        derived = ({"role": "scan_apk", "sha256": eff},)
    return TargetIdentity(
        canonical_path=canonical,
        sha256=sha,
        effective_sha256=eff,
        format=fmt,
        package=str(inv.get("package") or inv.get("bundle_id") or ""),
        display_path=Path(canonical).name if canonical else "",
        derivation=derivation,
        derived=derived,
    )


def current_target(base: Path | str, *, cfg: C.Config | dict | None = None) -> TargetIdentity:
    """Identity of the target a work directory currently describes.

    Resolution order, most authoritative first:

    1. ``inventory.json``'s ``assessment.target`` block - written by the
       inventory stage from the bytes it hashed, so an identity-aware work
       directory reuses the recorded digest instead of re-hashing.
    2. the inventory's plain ``sha256``/``scan_apk_sha256`` fields.
    3. hashing the file the ``apk.path`` marker names.
    4. an unknown identity (empty) - comparisons then degrade to
       ``unverified`` instead of inventing a match or a mismatch.

    ``cfg`` is accepted for call-site symmetry and unused: the identity is a
    property of the work directory, never of the configuration.
    """
    del cfg
    base = Path(base)
    inv = C.read_json(base / "inventory.json")
    if isinstance(inv, dict):
        block = inv.get("assessment")
        if isinstance(block, dict):
            from_record = TargetIdentity.from_record(block.get("target"))
            if from_record.known:
                return from_record
        ident = _inventory_target(inv)
        if ident.known:
            return ident
    marker = base / "apk.path"
    if marker.is_file():
        try:
            target_path = Path(marker.read_text(errors="replace").strip())
        except OSError:
            target_path = None
        if target_path and target_path.is_file():
            sha = hash_input_file(target_path)
            if sha:
                return TargetIdentity(
                    canonical_path=str(target_path),
                    sha256=sha,
                    effective_sha256=sha,
                    format=_format_of(target_path),
                    display_path=target_path.name,
                )
    return TargetIdentity()


def target_for(
    base: Path | str,
    *,
    apk: Path | str | None = None,
    installed_apk: Path | str | None = None,
    cfg: C.Config | dict | None = None,
) -> TargetIdentity:
    """Identity a *writer* records for the artefacts it is about to produce.

    Starts from the work directory's current identity (which every stage in
    the pipeline shares because the inventory stage refreshed it) and falls
    back to hashing the file the stage was handed.  ``installed_apk`` marks a
    Gadget-repackaged derivative actually installed for dynamic analysis so
    runtime evidence is never represented as the original signed build.
    """
    base_path = Path(base)
    ident = current_target(base_path)
    apk_path = Path(apk).resolve() if apk is not None else None

    if not ident.known:
        source = apk_path
        if source is None:
            marker = base_path / "apk.path"
            if marker.is_file():
                try:
                    candidate = Path(marker.read_text(errors="replace").strip())
                except OSError:
                    candidate = None
                if candidate and candidate.is_file():
                    source = candidate
        if source is not None:
            sha = hash_input_file(source)
            ident = TargetIdentity(
                canonical_path=str(source),
                sha256=sha,
                effective_sha256=sha,
                format=_format_of(source),
                display_path=source.name,
            )

    if installed_apk is not None:
        patched = Path(installed_apk)
        try:
            patched_resolved = patched.resolve()
        except OSError:
            patched_resolved = patched
        gadget_root = (base_path / "gadget").resolve()
        is_gadget = (
            gadget_root in patched_resolved.parents or patched_resolved == gadget_root
        )
        if is_gadget and patched_resolved.is_file():
            patched_sha = hash_input_file(patched_resolved)
            if patched_sha:
                ident = TargetIdentity(
                    canonical_path=ident.canonical_path,
                    sha256=ident.sha256,
                    effective_sha256=patched_sha,
                    format=ident.format,
                    package=ident.package,
                    display_path=ident.display_path,
                    derivation=DERIVATION_GADGET,
                    derived=(
                        {
                            "role": "patched_apk",
                            "display_path": patched_resolved.name,
                            "sha256": patched_sha,
                        },
                    )
                    + ident.derived,
                )
    return ident


def doc_target_identity(doc: Any, *engine_fields: str) -> dict[str, Any] | None:
    """Extract a target-identity dict from an artefact document.

    Prefers the artefact's own ``assessment.target`` block; ``engine_fields``
    name ``(key,)`` fallbacks for legacy engine documents (e.g. ``("hash",)``
    for MobSF, ``("apk_sha256",)`` for SCA).  Returns ``None`` when the
    document records no comparable identity at all.
    """
    if isinstance(doc, dict):
        block = doc.get("assessment")
        if isinstance(block, dict) and isinstance(block.get("target"), dict):
            target = block["target"]
            if _sha256_hex(target.get("sha256")) or _sha256_hex(
                target.get("effective_sha256")
            ) or str(target.get("package") or "").strip():
                return target
        for key in engine_fields:
            sha = _sha256_hex(doc.get(key))
            if sha:
                return {"sha256": sha}
    return None


def compare_target(
    doc_target: dict[str, Any] | None,
    current: TargetIdentity,
) -> tuple[str, str]:
    """Verdict for one artefact's recorded target against the current target.

    Returns ``(verdict, reason)``.  A comparison is enforced only when the
    current target hash is known; otherwise the verdict is ``unverified`` so
    the caller can say so instead of silently trusting or dropping evidence.
    """
    if not isinstance(doc_target, dict) or not doc_target:
        return LEGACY, "artefact records no target identity"
    art_sha = _sha256_hex(doc_target.get("sha256")) or _sha256_hex(
        doc_target.get("effective_sha256")
    )
    art_pkg = str(doc_target.get("package") or "").strip()
    cur_pkg = current.package
    if art_pkg and cur_pkg and art_pkg != cur_pkg:
        return (
            FOREIGN,
            f"artefact names package {art_pkg!r}, this target is {cur_pkg!r}",
        )
    if not art_sha:
        if current.known:
            return LEGACY, "artefact identity carries no input hash"
        return UNVERIFIED, ""
    accepted = current.accepted_hashes
    if not accepted:
        return UNVERIFIED, ""
    if art_sha not in accepted:
        current_ref = current.sha256 or sorted(accepted)[0]
        return (
            STALE,
            f"artefact was produced for input sha256 {art_sha[:16]}..., "
            f"this target is {current_ref[:16]}...",
        )
    return FRESH, ""


@dataclass(frozen=True)
class AssessmentRun:
    """Identity of one SecAudit toolkit invocation."""

    run_id: str
    started_at: str
    toolkit_version: str
    source_revision: str
    config_sha256: str
    rules_sha256: str
    catalog_sha256: str
    # True when the checkout the toolkit runs from had uncommitted changes at
    # run time.  Only meaningful together with a non-empty ``source_revision``;
    # a plain non-repository copy records revision "" and leaves this False
    # (an unknown state must not read as "clean").
    source_dirty: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "started_at": self.started_at,
            "toolkit_version": self.toolkit_version,
            "source_revision": self.source_revision,
            "config_sha256": self.config_sha256,
            "rules_sha256": self.rules_sha256,
            "catalog_sha256": self.catalog_sha256,
            "source_dirty": self.source_dirty,
        }


@lru_cache(maxsize=1)
def _source_revision() -> str:
    """Best-effort VCS revision of the running toolkit copy ("" when absent).

    Never raises, never warns on a plain non-repository checkout, and is
    bounded so a wedged git cannot stall a stage.
    """
    try:
        proc = C.run_bounded(
            ["git", "-C", str(C.ROOT), "rev-parse", "HEAD"],
            timeout=5,
            # The commit hash is parsed from stdout, so the capture must
            # stay byte-exact (masking opt-out).
            redact_output=False,
        )
    except (OSError, C.subprocess.SubprocessError):
        return ""
    if proc.timed_out or proc.returncode != 0:
        return ""
    return (proc.stdout or "").strip()[:40]


@lru_cache(maxsize=1)
def _source_dirty() -> bool:
    """Best-effort dirty flag of the running toolkit copy (False when unknown).

    True only when a repository was found *and* reported uncommitted changes,
    so the flag can never turn "no repository" or "git unavailable" into a
    false "clean" claim: in those cases the revision itself is empty, which is
    the honest unknown signal.
    """
    if not _source_revision():
        return False
    try:
        proc = C.run_bounded(
            ["git", "-C", str(C.ROOT), "status", "--porcelain"],
            timeout=5,
            # Porcelain lines (paths are arbitrary bytes) are only tested for
            # emptiness, but the parse must not be perturbed: masking opt-out.
            redact_output=False,
        )
    except (OSError, C.subprocess.SubprocessError):
        return False
    if proc.timed_out or proc.returncode != 0:
        return False
    return bool((proc.stdout or "").strip())


@lru_cache(maxsize=1)
def _rules_digest() -> str:
    """SHA-256 over the detection rule tables that shape finding output.

    Intentionally broader than ``static_analyse._rules_digest()``: that
    cache key hashes only detection-shaping fields so wording-only edits
    keep warm artefacts valid, while this run-identity digest hashes the
    full rule dicts plus RULE_META because identity must change whenever
    any corpus content that can shape a report changes.  The shared
    classification tables (skip/positive/permission/prefix/public-secret)
    are serialized identically in both so a change to any of them moves
    both digests.
    """
    from . import rules_code as RC
    from . import rules_manifest as RM

    payload = {
        "code": list(RC.RULES),
        "native": list(RC.NATIVE_RULES),
        "smali": list(RC.SMALI_RULES),
        "manifest": {k: dict(v) for k, v in sorted(RM.MANIFEST_RULES.items()) if isinstance(v, dict)},
        "meta": {k: dict(v) for k, v in sorted(RC.RULE_META.items())},
        "skip_packages": sorted(RC.SKIP_PACKAGES),
        "positive": sorted(RC.POSITIVE),
        "permission_requirements": [
            [rule_id, list(perms), gate]
            for rule_id, (perms, gate) in sorted(RC.PERMISSION_REQUIREMENTS.items())
        ],
        "platform_prefixes": sorted(RC.PLATFORM_PREFIXES),
        "thirdparty_prefixes": sorted(RC.THIRDPARTY_PREFIXES),
        "secret_public_patterns": [
            [name, pattern]
            for name, pattern in sorted(RC.SECRET_PUBLIC_PATTERNS.items())
        ],
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@lru_cache(maxsize=1)
def _catalog_digest() -> str:
    """SHA-256 over the vendored MASVS/MASTG/taxonomy catalogue files."""
    root = Path(__file__).resolve().parent / "catalog"
    digest = hashlib.sha256()
    count = 0
    if root.is_dir():
        for path in sorted(root.glob("*.json")):
            if not path.is_file():
                continue
            try:
                digest.update(path.name.encode("utf-8"))
                digest.update(b"\0")
                digest.update(hashlib.sha256(path.read_bytes()).digest())
                count += 1
            except OSError:
                continue
    if not count:
        return ""
    return digest.hexdigest()


def config_digest(cfg: C.Config | dict | None = None) -> str:
    """SHA-256 of the sanitized effective configuration.

    ``_secrets`` never enters the digest and machine-specific path overrides
    are excluded, so the run context describes assessment semantics - what was
    scanned and how - without embedding host locations or credential material.
    """
    sanitized = sanitized_config_snapshot(cfg)
    payload = json.dumps(sanitized, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


# Placeholder written in place of any value that looks like a host-specific
# absolute path inside a sanitized config snapshot.  The snapshot describes
# assessment semantics (thresholds, toggles, budgets); a host location is
# recorded as "a path was configured", never as the location itself.
_REDACTED_PATH = "<path>"

# String prefixes/shapes treated as host-specific absolute paths.  POSIX
# absolute paths, Windows drive paths, and UNC shares are all machine-specific
# by construction; relative paths (the shipped defaults) stay verbatim.
_ABSOLUTE_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\|/)")


def _scrub_absolute_paths(value: Any) -> Any:
    """Replace absolute-path-looking strings with a placeholder, recursively."""
    if isinstance(value, str):
        return _REDACTED_PATH if _ABSOLUTE_PATH_RE.match(value) else value
    if isinstance(value, dict):
        return {k: _scrub_absolute_paths(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub_absolute_paths(v) for v in value]
    return value


def sanitized_config_snapshot(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """The effective configuration safe to embed in a provenance record.

    ``_secrets`` is dropped outright, the machine-specific ``paths`` section is
    dropped, secret-shaped values pass the shared redaction boundary, and any
    remaining string that looks like a host-specific absolute path (a
    user-overridden tool location, offline DB path, ...) is replaced with a
    placeholder.  The result describes *what was scanned and how*, never where
    the client tree lives and never a credential.
    """
    raw = dict(C.as_config(cfg))
    raw.pop("_secrets", None)
    raw.pop("paths", None)
    return _scrub_absolute_paths(C.redact_data(raw))


def provenance_block(cfg: C.Config | dict | None = None) -> dict[str, Any]:
    """Producer/config provenance for the run manifest and report envelope.

    Names the toolkit release/version, the VCS revision and dirty flag, the
    sanitized effective configuration (digest plus snapshot), and the
    rule/catalogue digests that shaped finding output.  Everything flows
    through :func:`current_run`, so the block is cached per config digest and
    always agrees with the run identity recorded on artefacts.
    """
    run = current_run(cfg)
    return {
        "toolkit": {
            "name": "SecAudit",
            "version": run.toolkit_version,
            "source_revision": run.source_revision,
            "source_dirty": run.source_dirty,
        },
        "config": {
            "sha256": run.config_sha256,
            "snapshot": sanitized_config_snapshot(cfg),
        },
        "rules_sha256": run.rules_sha256,
        "catalog_sha256": run.catalog_sha256,
    }


# One run context per (process, effective-config digest): every stage of a
# single CLI invocation shares one run id, while a caller that swaps in a
# different configuration gets an honestly distinct context.
_RUN_CACHE: dict[str, AssessmentRun] = {}
_RUN_LOCK = threading.Lock()


def current_run(cfg: C.Config | dict | None = None) -> AssessmentRun:
    """The run context for this invocation (cached per config digest)."""
    digest = config_digest(cfg)
    with _RUN_LOCK:
        run = _RUN_CACHE.get(digest)
        if run is None:
            run = AssessmentRun(
                run_id=f"run-{secrets.token_hex(8)}",
                started_at=C.now_iso(),
                toolkit_version=C.package_version(),
                source_revision=_source_revision(),
                source_dirty=_source_dirty(),
                config_sha256=digest,
                rules_sha256=_rules_digest(),
                catalog_sha256=_catalog_digest(),
            )
            _RUN_CACHE[digest] = run
        return run


def assessment_block(
    base: Path | str | None = None,
    *,
    target: TargetIdentity | None = None,
    apk: Path | str | None = None,
    installed_apk: Path | str | None = None,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """The additive identity block an artefact carries.

    ``target`` wins when the caller already resolved one (the dynamic drivers
    add the installed derivative); otherwise it is resolved from ``base`` and
    ``apk``.  A target that could not be hashed records the run context only -
    the block names what is known instead of inventing an identity.
    """
    if target is None:
        if base is None and apk is None:
            target = TargetIdentity()
        else:
            target = target_for(base or Path(apk or "").parent, apk=apk,
                                installed_apk=installed_apk, cfg=cfg)
    return {
        "identity_schema_version": IDENTITY_SCHEMA_VERSION,
        "target": target.to_dict(),
        "run": current_run(cfg).to_dict(),
    }


def trust_legacy_artefacts(cfg: C.Config | dict | None = None) -> bool:
    """Operator opt-in to load legacy (identity-less) artefacts on a
    identity-aware work directory.  Default off: without a recorded identity
    the loader cannot prove evidence belongs to this target."""
    return bool(C.as_config(cfg).get("report.trust_legacy_artefacts", False))


def quarantine_verdict(
    verdict: str,
    *,
    identity_recorded: bool,
    cfg: C.Config | dict | None = None,
) -> bool:
    """Whether a verdict must keep the evidence out of the current report.

    ``stale``/``foreign`` always quarantine.  ``legacy`` quarantines only on an
    identity-aware work directory (the inventory stage has recorded a current
    identity there, so identity-less artefacts are demonstrably from an
    earlier state) and only without the operator's explicit trust override.
    ``unverified`` (nothing comparable on either side) loads with a note.
    """
    if verdict in (STALE, FOREIGN):
        return True
    if verdict == LEGACY:
        return identity_recorded and not trust_legacy_artefacts(cfg)
    return False
