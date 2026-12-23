"""Parser-target registry for the mutation campaign.

Each target binds one pure-Python parser/reader surface to:

- a deterministic synthetic seed builder (``seeds.py``);
- the callable that runs the parser against a mutated input inside a sandbox;
- the exception contract (the only exception types a malformed input may
  raise - anything else is an unhandled-traceback violation);
- optional honesty invariants (bounded output, silent-clean checks).

The registry covers the surfaces named in the campaign scope: APK and AAB
archives, IPA archives with plists, AXML/protobuf manifests, DEX (string and
fingerprint paths), ELF, Mach-O, LZ4/XALZ, Hermes/IL2CPP/Xamarin/.NET
metadata, JSON finding documents, plugin artefact output, and the compressed
offline OSV database reader.
"""
from __future__ import annotations

import json
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from lib import aab as AAB
from lib import artifact_health as AH
from lib import native as N
from lib import osv as OSV
from lib import sbom as SB
from lib import schema as SC
from lib import static_crossplatform as SX
from lib import xplat_dotnet_il as XDI
from lib.ios import ipa as IPA
from lib.ios import macho as MACHO

from . import seeds

# Failure types any zip-based reader may legitimately surface when the input
# is not an archive at all; archive-internal feature failures must be
# normalised by the readers themselves.
_ZIP_INPUT_ERRORS: tuple[type[BaseException], ...] = (ValueError, OSError, zipfile.BadZipFile)

# In-process wall-clock budget for one mutation in the always-on suite.
FAST_BUDGET_SEC = 20.0
# Wall-clock budget for one mutation during a campaign run.
CAMPAIGN_BUDGET_SEC = 10.0


@dataclass(frozen=True)
class Run:
    """One mutated input handed to a target's invoke callable."""

    sandbox: Path
    input_path: Path
    data: bytes
    doc: Any = None


@dataclass(frozen=True)
class Target:
    """One parser surface under mutation."""

    name: str
    family: str
    description: str
    input_name: str
    build_seed: Callable[[], bytes]
    invoke: Callable[[Run], Any]
    # The only exceptions a malformed input may raise; empty means the parser
    # must degrade internally and never raise.
    allowed: tuple[type[BaseException], ...] = ()
    # Result is raw decompressed bytes bounded by ``output_cap_bytes``.
    bytes_result_cap: int | None = None
    # Extra honesty check: return a violation message or "".
    check: Callable[[Run, Any], str] | None = None
    # Mutate the parsed JSON document structurally in addition to the bytes.
    json_doc: bool = False
    # True when the parsed return value is finding-shaped output that must be
    # canary-checked; raw byte/structure surfaces (decompressed payloads,
    # bundle byte maps, unread artefact documents) carry seed content through
    # to the in-process caller by design, so only their log output is checked.
    canary_result: bool = True

    @property
    def zip_kind(self) -> bool:
        """True when the seed is a zip container (zip ops may apply)."""
        return self.input_name.endswith((".apk", ".aab", ".ipa", ".zip"))


def _check_json_vocabulary(result: Any) -> str:
    """Shared honesty check for adapter outputs: vocabularies stay canonical."""
    if not isinstance(result, list):
        return f"adapter returned {type(result).__name__}, expected list"
    for idx, finding in enumerate(result):
        severity = str(finding.get("severity") or "")
        if severity not in ("critical", "high", "medium", "low", "info"):
            return f"finding {idx} severity {severity!r} outside the canonical vocabulary"
        confidence = str(finding.get("confidence") or "")
        if confidence not in ("confirmed", "likely", "potential"):
            return f"finding {idx} confidence {confidence!r} outside the canonical vocabulary"
    return ""


def _check_dotnet_il(run: Run, result: Any) -> str:
    """Honesty invariants for the managed-IL extractor summary."""
    if not isinstance(result, dict):
        return f"extractor returned {type(result).__name__}, expected dict"
    if result["state"] not in ("ok", "unsupported", "not_managed", "interrupted"):
        return f"state {result['state']!r} outside the published vocabulary"
    if result["state"] in ("unsupported", "not_managed") and result["signals"]:
        return f"state {result['state']!r} must not carry signals"
    if len(result["signals"]) > XDI.DOTNET_SEMANTIC_MAX_SIGNALS:
        return f"{len(result['signals'])} signals exceed the published cap"
    if result["methods"] > XDI.DOTNET_SEMANTIC_MAX_METHOD_ROWS:
        return f"{result['methods']} recovered methods exceed the published cap"
    if len(result["module_name"]) > XDI.DOTNET_SEMANTIC_MAX_NAME_CHARS:
        return "module name exceeds the published length cap"
    if result["state"] == "unsupported" and not result["reason"]:
        return "unsupported state without a recorded reason"
    return ""


# --- target invocations -----------------------------------------------------


def _invoke_apk_identities(run: Run) -> Any:
    return OSV.extract_apk_identities(run.input_path)


def _invoke_aab_extract(run: Run) -> Any:
    return AAB.extract_aab(run.input_path, run.sandbox / "extract", cfg={})


def _invoke_ipa_inspect(run: Run) -> Any:
    return IPA.inspect_ipa(run.input_path)


def _invoke_axml_proto(run: Run) -> Any:
    return {
        "format": AAB.detect_manifest_format(run.data),
        "package": AAB.extract_package_from_proto_manifest(run.data),
    }


def _invoke_dex_buildconfigs(run: Run) -> Any:
    return SB.extract_dex_buildconfigs(run.data, app_package=seeds.SEED_PACKAGE)


def _invoke_dex_fingerprint(run: Run) -> Any:
    deps, coverage = SB.fingerprint_dex(run.input_path, cfg={})
    return {"deps": deps, "coverage": coverage}


def _invoke_elf(run: Run) -> Any:
    info = N.parse_elf_bytes(run.data)
    return info.header_facts() if info is not None else None


def _invoke_macho(run: Run) -> Any:
    info = MACHO.parse_macho(run.data)
    if info is None:
        return None
    return {
        "arch": info.arch,
        "findings": info.string_findings,
        "entitlement_keys": sorted(str(k) for k in info.entitlements),
    }


def _invoke_lz4(run: Run) -> Any:
    return SX.lz4_decompress_block(run.data)


def _invoke_xalz(run: Run) -> Any:
    return SX.decompress_xalz(run.data)


def _invoke_hermes(run: Run) -> Any:
    return SX.inspect_hermes_header(run.data)


def _invoke_il2cpp(run: Run) -> Any:
    return SX.inspect_il2cpp_metadata(run.data)


def _invoke_xamarin_blob(run: Run) -> Any:
    return SX.inspect_xamarin_blob(run.data)


def _invoke_dotnet_us_heap(run: Run) -> Any:
    return {
        "us_strings": SX._extract_dotnet_user_strings(run.data),
        "module_name": SX._extract_dotnet_module_name(run.data),
    }


def _invoke_dotnet_il(run: Run) -> Any:
    result = XDI.extract_dotnet_semantics(run.data)
    return {
        "state": result.state,
        "reason": result.reason,
        "module_name": result.module_name,
        "methods": len(result.methods_recovered),
        "calls": result.calls_recovered,
        "signals": [str(s.get("kind")) for s in result.signals],
        "signals_truncated": result.signals_truncated,
    }


def _invoke_plugin_artefact(run: Run) -> Any:
    health, doc = AH.read_artefact(run.sandbox, run.input_path.name, list_key="findings")
    if health.get("status") not in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY):
        return {"health": health, "doc": None}
    findings = doc.get("findings") if isinstance(doc, dict) else None
    adapt_error = ""
    if isinstance(findings, list):
        for idx, item in enumerate(findings):
            try:
                SC.from_plugin(item, engine="seed", artefact=run.input_path.name)
            except Exception as exc:  # adapter rejections are part of the contract
                if not isinstance(exc, ValueError):
                    raise
                adapt_error = adapt_error or f"item {idx}: {type(exc).__name__}"
    return {"health": health, "doc": doc, "adapt_error": adapt_error}


def _invoke_finding_schema(run: Run) -> Any:
    doc = run.doc
    if doc is None:
        # Direct-bytes execution (minimisation, seed replay): parse the input
        # itself; unparseable bytes never reach the adapter.
        try:
            doc = json.loads(run.data)
        except Exception:
            return None
    finding = SC.from_plugin(doc, engine="static", artefact="seed.json")
    return {"finding": finding.to_dict(), "errors": SC.validate_finding(finding)}


def _invoke_osv_results(run: Run) -> Any:
    doc = run.doc
    if doc is None:
        try:
            doc = json.loads(run.data)
        except Exception:
            return None
    return OSV.parse_osv_results(doc if isinstance(doc, dict) else {}, [seeds.seed_dependency()])


def _invoke_osv_db(run: Run) -> Any:
    stats: dict[str, Any] = {}
    findings = OSV.query_offline_db([seeds.seed_dependency()], run.input_path, stats=stats)
    return {"findings": findings, "stats": stats}


# --- target honesty checks --------------------------------------------------


def _check_aab(run: Run, result: Any) -> str:
    if not isinstance(result, dict):
        return f"extract_aab returned {type(result).__name__}, expected dict"
    extracted = int(result.get("bytes_extracted") or 0)
    if extracted > AAB.AAB_MAX_TOTAL_BYTES:
        return f"bytes_extracted {extracted} exceeds the {AAB.AAB_MAX_TOTAL_BYTES} byte cap"
    mapped = int(result.get("mapped_files") or 0)
    if mapped > AAB.AAB_MAX_FILES:
        return f"mapped_files {mapped} exceeds the {AAB.AAB_MAX_FILES} entry cap"
    apk_path = result.get("apk_path")
    if isinstance(apk_path, (str, Path)):
        apk_file = Path(apk_path)
        if apk_file.is_file() and apk_file.stat().st_size > AAB.AAB_MAX_TOTAL_BYTES:
            return "extracted APK exceeds the total byte cap"
    return ""


def _check_dex_fingerprint(run: Run, result: Any) -> str:
    coverage = result.get("coverage") if isinstance(result, dict) else None
    if not isinstance(coverage, dict):
        return "fingerprint_dex returned no coverage record"
    if bool(coverage.get("truncated")) == str(coverage.get("reason") or "").startswith("completed"):
        return "coverage truncated flag contradicts its reason"
    return ""


def _check_plugin_artefact(run: Run, result: Any) -> str:
    if not isinstance(result, dict):
        return "read_artefact result lost its health wrapper"
    health = result.get("health")
    status = str(health.get("status") or "")
    if status not in AH.FILE_HEALTH_STATUSES:
        return f"health status {status!r} outside the fixed vocabulary"
    doc = result.get("doc")
    if (status in (AH.STATUS_OK, AH.STATUS_VALID_EMPTY)) != (doc is not None):
        return "health status and parsed document disagree"
    return ""


def _check_finding_schema(run: Run, result: Any) -> str:
    if result is None:
        return ""  # unparseable input bytes: the JSON layer refused, adapter untouched
    errors = result.get("errors")
    if errors:
        return f"canonical schema rejected an adapted finding: {errors}"
    finding = result.get("finding")
    if not isinstance(finding, dict):
        return "schema adapter did not return a finding dict"
    return _check_json_vocabulary([finding])


def _check_osv_results(run: Run, result: Any) -> str:
    if result is None:
        return ""  # unparseable input bytes: nothing reached the parser
    return _check_json_vocabulary(result)


def _check_osv_db(run: Run, result: Any) -> str:
    stats = result.get("stats") if isinstance(result, dict) else None
    health = stats.get("db_health") if isinstance(stats, dict) else None
    if not isinstance(health, dict):
        return "query_offline_db produced no database health record"
    status = str(health.get("status") or "")
    if status not in ("complete", "truncated", "invalid", "not_scanned"):
        return f"database health status {status!r} outside the fixed vocabulary"
    if status == "complete":
        if int(health.get("records_malformed") or 0) or int(health.get("entries_skipped") or 0) \
                or int(health.get("archives_invalid") or 0):
            return "database health claims complete despite skipped or malformed records"
        if int(health.get("records_read") or 0) <= 0:
            return "database health claims complete with zero records read"
    return ""


def _check_bytes_cap(cap: int) -> Callable[[Run, Any], str]:
    def _check(run: Run, result: Any) -> str:
        if isinstance(result, (bytes, bytearray)) and len(result) > cap:
            return f"decompressed output {len(result)} exceeds the {cap} byte cap"
        return ""

    return _check


TARGETS: tuple[Target, ...] = (
    Target(
        name="apk.extract_apk_identities",
        family="apk",
        description="APK archive component-identity reader (META-INF, pom, native .so, DEX)",
        input_name="input.apk",
        build_seed=seeds.seed_apk_bytes,
        invoke=_invoke_apk_identities,
    ),
    Target(
        name="aab.extract_aab",
        family="aab",
        description="AAB archive bounded base-module extractor (protobuf manifest, BUNDLE-METADATA)",
        input_name="input.aab",
        build_seed=seeds.seed_aab_bytes,
        invoke=_invoke_aab_extract,
        allowed=_ZIP_INPUT_ERRORS,
        check=_check_aab,
    ),
    Target(
        name="ipa.inspect_ipa",
        family="ipa",
        description="IPA archive bounded inspector (plists, Mach-O, provisioning, privacy manifests)",
        input_name="input.ipa",
        build_seed=seeds.seed_ipa_bytes,
        invoke=_invoke_ipa_inspect,
        allowed=_ZIP_INPUT_ERRORS,
        # Returns raw bundle byte maps for the analyse layer; only findings
        # built from them pass through redaction.
        canary_result=False,
    ),
    Target(
        name="aab.proto_manifest",
        family="axml",
        description="AXML/protobuf AndroidManifest classification and package extraction",
        input_name="manifest.bin",
        build_seed=seeds._proto_manifest,
        invoke=_invoke_axml_proto,
    ),
    Target(
        name="sbom.extract_dex_buildconfigs",
        family="dex",
        description="DEX BuildConfig constant extractor",
        input_name="classes.dex",
        build_seed=seeds._dex_seed,
        invoke=_invoke_dex_buildconfigs,
    ),
    Target(
        name="sbom.fingerprint_dex",
        family="dex",
        description="APK DEX fingerprint scanner with bounded entry caps",
        input_name="input.apk",
        build_seed=seeds.seed_dex_apk_bytes,
        invoke=_invoke_dex_fingerprint,
        check=_check_dex_fingerprint,
    ),
    Target(
        name="native.parse_elf_bytes",
        family="elf",
        description="Bounded ELF header/dynamic/symbol parser",
        input_name="libseed.so",
        build_seed=lambda: seeds._minimal_elf64(),
        invoke=_invoke_elf,
    ),
    Target(
        name="macho.parse_macho",
        family="macho",
        description="Bounded Mach-O parser (load commands, symtab, dyld blobs, cstrings)",
        input_name="seed.bin",
        build_seed=seeds._minimal_macho64,
        invoke=_invoke_macho,
    ),
    Target(
        name="crossplatform.lz4_decompress_block",
        family="lz4",
        description="Pure-Python bounded LZ4 block decoder (decompression-bomb guards)",
        input_name="block.lz4",
        build_seed=seeds.seed_lz4_block_bytes,
        invoke=_invoke_lz4,
        allowed=(ValueError,),
        bytes_result_cap=SX.XPLAT_MAX_DECOMPRESSED_BYTES,
        check=_check_bytes_cap(SX.XPLAT_MAX_DECOMPRESSED_BYTES),
        canary_result=False,  # raw decompressed payload
    ),
    Target(
        name="crossplatform.decompress_xalz",
        family="lz4",
        description="Xamarin XALZ assembly payload decoder",
        input_name="assembly.bin",
        build_seed=seeds.seed_xalz_bytes,
        invoke=_invoke_xalz,
        allowed=(ValueError,),
        bytes_result_cap=SX.XPLAT_MAX_DECOMPRESSED_BYTES,
        check=_check_bytes_cap(SX.XPLAT_MAX_DECOMPRESSED_BYTES),
        canary_result=False,  # raw decompressed payload
    ),
    Target(
        name="crossplatform.inspect_hermes_header",
        family="xplat",
        description="React Native Hermes bytecode header reader",
        input_name="index.hbc",
        build_seed=seeds.seed_hermes_bytes,
        invoke=_invoke_hermes,
    ),
    Target(
        name="crossplatform.inspect_il2cpp_metadata",
        family="xplat",
        description="Unity IL2CPP global-metadata header reader",
        input_name="global-metadata.dat",
        build_seed=seeds.seed_il2cpp_bytes,
        invoke=_invoke_il2cpp,
    ),
    Target(
        name="crossplatform.inspect_xamarin_blob",
        family="xplat",
        description="Xamarin assembly-store (XABA/XALZ) header reader",
        input_name="assemblies.blob",
        build_seed=seeds.seed_xamarin_blob_bytes,
        invoke=_invoke_xamarin_blob,
    ),
    Target(
        name="crossplatform.dotnet_us_heap",
        family="xplat",
        description=".NET BSJB metadata #US heap and module-name extractor",
        input_name="assembly.dll",
        build_seed=seeds.seed_dotnet_us_heap_bytes,
        invoke=_invoke_dotnet_us_heap,
        canary_result=False,  # raw extracted strings; findings redact on scan
    ),
    Target(
        name="crossplatform.dotnet_il",
        family="xplat",
        description="Bounded managed-IL semantic extractor (PE/CLR/BSJB tables + IL decode)",
        input_name="assembly-il.dll",
        build_seed=seeds.seed_dotnet_il_bytes,
        invoke=_invoke_dotnet_il,
        check=_check_dotnet_il,
        canary_result=False,  # signals carry raw #US strings; findings redact on scan
    ),
    Target(
        name="artifact_health.read_artefact",
        family="plugin",
        description="Strict plugin/stage artefact reader (JSON, limits, symlink refusal)",
        input_name="findings.seed.json",
        build_seed=seeds.seed_plugin_artefact_bytes,
        invoke=_invoke_plugin_artefact,
        check=_check_plugin_artefact,
        canary_result=False,  # the unread plugin document is redacted on adapt
    ),
    Target(
        name="schema.from_plugin",
        family="json",
        description="Canonical finding schema adapter for engine findings",
        input_name="finding.json",
        build_seed=seeds.seed_finding_doc_bytes,
        invoke=_invoke_finding_schema,
        json_doc=True,
        allowed=(ValueError,),
        check=_check_finding_schema,
    ),
    Target(
        name="osv.parse_osv_results",
        family="json",
        description="OSV querybatch response parser (severity, CVSS, dedupe)",
        input_name="response.json",
        build_seed=lambda: json.dumps(seeds.seed_osv_response_doc(), indent=1).encode("utf-8"),
        invoke=_invoke_osv_results,
        json_doc=True,
        check=_check_osv_results,
        canary_result=False,  # intermediate list; redaction happens on adapt
    ),
    Target(
        name="osv.query_offline_db",
        family="osv",
        description="Compressed offline OSV database scanner with health verdicts",
        input_name="osvdb.zip",
        build_seed=seeds.seed_osv_db_zip_bytes,
        invoke=_invoke_osv_db,
        check=_check_osv_db,
        canary_result=False,  # intermediate list; redaction happens on adapt
    ),
)


def select_targets(*, families: list[str] | None = None, names: list[str] | None = None) -> list[Target]:
    """Select targets by family and/or exact name; unknown names raise."""
    selected = list(TARGETS)
    if families:
        wanted = {f.strip().lower() for f in families if f.strip()}
        unknown = wanted - {t.family for t in TARGETS}
        if unknown:
            raise ValueError(f"unknown mutation families: {sorted(unknown)}")
        selected = [t for t in selected if t.family in wanted]
    if names:
        known = {t.name for t in TARGETS}
        unknown = set(names) - known
        if unknown:
            raise ValueError(f"unknown mutation targets: {sorted(unknown)}")
        selected = [t for t in selected if t.name in set(names)]
    return selected


def families() -> list[str]:
    """All registered family labels in registration order."""
    out: list[str] = []
    for target in TARGETS:
        if target.family not in out:
            out.append(target.family)
    return out
