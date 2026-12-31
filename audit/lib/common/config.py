"""Shared configuration and environment handling.

This module owns the ``Config`` container, module-level config shim, `.env`
loading, and the warn-only config/baseline-agnostic schema validation that
guards ``load_config()``. Cross-module helpers are read through the ``common``
facade so existing monkeypatch seams (``C.CONFIG``, ``C.warn``, ...) keep
working after the god-module split.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path


class Config(dict):
    """Configuration container supporting direct key and dot-path retrieval.

    Subclasses dict to maintain compatibility with dict operations
    and the module-level CONFIG shim, while enabling path-based access such as
    ``cfg.get("report.evidence_locations", 15)``.

    Semantic note: when a key or path exists but resolves to ``None``, ``get()``
    treats it as unset and returns ``default`` rather than ``None``.
    """

    def get(self, key_or_path, default=None):
        try:
            if dict.__contains__(self, key_or_path):
                val = dict.get(self, key_or_path, default)
                return val if val is not None else default
        except TypeError:
            pass

        if isinstance(key_or_path, str) and "." in key_or_path:
            parts = key_or_path.split(".")
            curr = self
            for part in parts:
                if isinstance(curr, dict) and part in curr:
                    curr = curr[part]
                else:
                    return default
            return curr if curr is not None else default

        if isinstance(key_or_path, (list, tuple)):
            curr = self
            for part in key_or_path:
                if isinstance(curr, dict) and part in curr:
                    curr = curr[part]
                else:
                    return default
            return curr if curr is not None else default

        try:
            return dict.get(self, key_or_path, default)
        except TypeError:
            return default

    def copy(self) -> Config:
        import copy
        return Config(copy.deepcopy(dict(self)))


# DEPRECATED: Module-level CONFIG retained as a backward-compatible shim.
# Prefer passing an explicit Config instance (cfg=) to stage and helper functions.
CONFIG: Config = Config()


def as_config(cfg: Config | dict | None = None) -> Config:
    """Ensure a configuration object is an instance of Config.

    Falls back to the module-level CONFIG shim if None is provided.
    """
    from .. import common as C
    if cfg is None:
        if not isinstance(C.CONFIG, Config):
            C.CONFIG = Config(C.CONFIG)
        return C.CONFIG
    if isinstance(cfg, Config):
        return cfg
    if isinstance(cfg, dict):
        return Config(cfg)
    return Config()


def config_bool(cfg: Config | dict | None, key: str, default: bool = False) -> bool:
    """Return a strict boolean config value, never coercing strings or ints.

    Supports both flat keys and dotted paths (for example
    ``"plugins.inherit_env"``). When the key is absent or resolves to ``None``,
    ``default`` is returned silently. When the resolved value is a genuine
    ``bool``, it is returned unchanged. Any other value (such as ``"false"``,
    ``"0"``, ``"no"``, ``1``, or ``[]``) emits a warning naming only the key
    and value type (never the value itself) and returns ``default``, so
    ``default=False`` opt-in toggles always fail closed.

    For opt-out toggles whose ``default`` is ``True`` (such as
    ``report.correlation`` or ``report.baseline_v2``), returning ``default``
    preserves default-on behavior instead of silently disabling safeguards on
    malformed configuration.
    """
    val = as_config(cfg).get(key, None)
    if val is None:
        return bool(default)
    if isinstance(val, bool):
        return val
    _warn(
        f"config '{key}' expected bool, got {type(val).__name__}; "
        f"using default {bool(default)!r}",
        module="config",
    )
    return bool(default)


def _warn(msg: str, *, module: str = "") -> None:
    """Emit a warning through the facade (kept patch-compatible with C.warn)."""
    from .. import common as C
    C.warn(msg, module=module)


def _deep_merge(base: dict, override: dict) -> dict:
    """Merge nested config dictionaries without dropping defaults."""
    if not isinstance(override, dict):
        return base
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(base.get(key), dict):
            _deep_merge(base[key], value)
        else:
            base[key] = value
    return base


def load_env(path: Path | str | None = None) -> None:
    """Load KEY=VALUE pairs from .env into os.environ.

    API credentials live only in .env (git-ignored) or the process environment;
    config.json carries names, never values.  Existing environment variables
    win, and empty placeholder values are ignored.
    """
    from .. import common as C
    env_path = Path(path) if path else C.ROOT / ".env"
    if os.environ.get("SECAUDIT_PLUGIN_ISOLATED") == "1":
        return
    if not env_path.exists():
        return
    try:
        lines = env_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError as exc:
        _warn(f"cannot read {env_path}: {exc}")
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        if key and value and key not in os.environ:
            os.environ[key] = value


KNOWN_CONFIG_SCHEMA = {
    "project": {
        "name": (str,),
        "engagement": (str,),
        "authorization_ref": (str,),
    },
    "_secrets": (str,),
    "paths": {
        "apks": (str,),
        "work": (str,),
        "reports": (str,),
    },
    "tools": {
        "java_jdk21": (str,),
        "apktool": (str,),
        "jadx": (str,),
        "jadx_gui": (str,),
        "dependency_check": (str,),
        "zap_sh": (str,),
        "apksigner": (str,),
        "zipalign": (str,),
        "bundletool": (str,),
        "aapt": (str,),
        "aapt2": (str,),
        "emulator": (str,),
        "android_sdk": (str,),
        "sdkmanager": (str,),
    },
    "device": {
        "preference": (str,),
        "emulator_default": (str,),
        "emulator_noroot": (str,),
        "boot_timeout_sec": (int,),
        "emulator_headless": (bool,),
        "emulator_gpu": (str,),
        "install_flags": (str,),
    },
    "sbom": {
        "enabled": (bool,),
        "spdx": (bool,),
        "include_dex_fingerprints": (bool,),
        "dex_max_entry_bytes": (int,),
        "dex_max_total_bytes": (int,),
        "dex_max_entries": (int,),
        "deterministic": (bool,),
        "source_date_epoch": (int,),
    },
    "mobsf": {
        "container": (str,),
        "image": (str,),
        "image_digest": (str,),
        "api_url": (str,),
        "api_key_env": (str,),
        "data_dir": (str,),
        "mount_data_dir": (bool,),
        "startup_timeout_sec": (int,),
        "enabled": (bool,),
    },
    "zap": {
        "port": (int,),
        "proxy_port": (int,),
        "host": (str,),
        "mode": (str,),
        "scope": (str,),
        "api_key_env": (str,),
        "use_system_ca": (bool,),
    },
    "sca": {
        "include_dex_fingerprints": (bool,),
        "reachability": (dict,),
        "osv": (dict,),
    },
    "frida": {
        "checksums": (dict,),
        "hooks": (list,),
        "spawn_timeout_sec": (int,),
        "custom_hook_dirs": (list,),
        "max_custom_hook_bytes": (int,),
        "max_custom_hooks": (int,),
    },
    "scan": {
        "skip_thirdparty_paths": (list,),
        "thirdparty_weight": (int, float),
        "include_sdk_scan": (bool,),
        "sdk_findings_cap": (int,),
        "max_source_file_bytes": (int,),
        "max_apk_bytes": (int,),
        "max_apk_bytes_strict": (bool,),
        "graph_enabled": (bool,),
        "graph_max_nodes": (int,),
        "graph_max_edges": (int,),
        "secrets": (dict,),
        "crossplatform": (dict,),
        # Opt-in intra-procedural taint engine for rules that declare
        # taint-aware matching; the inner keys are validated below (like
        # scan.crossplatform), so the subtree is declared opaque here.
        "taint_analysis": (dict,),
        # Context-aware rule suppression for test paths, placeholder values,
        # and public-key allowlists; inner keys validated below.
        "suppression": (dict,),
    },
    "native": {
        "enabled": (bool,),
    },
    "analyzers": {
        "apkid": (dict,),
        "osv_scanner": (dict,),
        "semgrep": (dict,),
        "androguard": (dict,),
        "rizin": (dict,),
        "exodus": (dict,),
        "syft": (dict,),
        "r2frida": (dict,),
        "mitmproxy": (dict,),
        "objection": (dict,),
        "flowdroid": (dict,),
        "capa": (dict,),
        "ghidra": (dict,),
        "ipsw": (dict,),
    },
    "ai": {
        "enabled": (bool,),
        "provider": (str,),
        "binary": (str,),
        "model": (str,),
        "endpoint": (str,),
        "timeout_sec": (int,),
        "max_leads": (int,),
        "max_prompt_chars": (int,),
    },
    "dynamic": {
        "surface_unmatched_events": (bool,),
        "uninstall_after": (bool,),
        "enable_child_gating": (bool,),
        "clear_data": (bool,),
        "max_events": (int,),
        "max_events_per_hook": (int,),
        "exercise": (str,),
        "exercise_max_components": (int,),
        "exercise_ui_steps": (int,),
        "exercise_monkey_events": (int,),
    },
    "ios": {
        "enable_optional_tools": (bool,),
    },
    "cache": {
        "enabled": (bool,),
        "incremental_enabled": (bool,),
        "max_entries": (int,),
        "max_bytes": (int,),
    },
    "plugins": {
        "allow_network": (bool,),
        "inherit_env": (bool,),
        "network_isolation": (str,),
        "container_image": (str,),
        "container_image_digest": (str,),
        "ai": (dict,),
    },
    "budgets": {
        "inventory": (int, float),
        "static": (int, float),
        "apkid": (int, float),
        "semgrep": (int, float),
        "androguard": (int, float),
        "rizin": (int, float),
        "exodus": (int, float),
        "syft": (int, float),
        "r2frida": (int, float),
        "mitmproxy": (int, float),
        "objection": (int, float),
        "flowdroid": (int, float),
        "capa": (int, float),
        "ghidra": (int, float),
        "sca": (int, float),
        "sbom": (int, float),
        "mobsf": (int, float),
        "dynamic": (int, float),
        "report": (int, float),
    },
    "report": {
        "stale_after_days": (int,),
        "confidence_weights": (dict,),
        "dynamic_arbitration": (bool,),
        "correlation": (bool,),
        "evidence_locations": (int,),
        "baseline_v2": (bool,),
        "history_enabled": (bool,),
        "explain_score_in_report": (bool,),
        "include_comment_only": (bool,),
        "trust_legacy_artefacts": (bool,),
        "analyst_review": (bool,),
        "bundle_max_artefact_bytes": (int,),
        "deterministic": (bool,),
        "source_date_epoch": (int,),
        "cvss_enabled": (bool,),
        "owasp_top10_enabled": (bool,),
        "verification_enabled": (bool,),
        "compliance_frameworks": (list,),
        # Opt-in assessor branding; the block's inner keys are string fields
        # validated where they are consumed (the renderers), so the schema
        # keeps the subtree opaque like scan.secrets / sca.osv.
        "branding": (dict,),
    },
    # Assessment profiles for --coverage-profile: name -> profile definition.
    # The per-profile shape is validated below (required stage list, optional
    # list, description), not by the type table.
    "coverage_profiles": (dict,),
}


INERT_CONFIG_KEYS: set[tuple[str, str]] = {
    ("device", "emulator_noroot"),
    ("frida", "spawn_timeout_sec"),
    ("tools", "jadx_gui"),
    ("tools", "sdkmanager"),
    ("zap", "use_system_ca"),
}


def validate_config(cfg: dict) -> list[str]:
    """Warn-only schema validator for SecAudit configuration.

    Checks for unknown sections, unexpected keys, and invalid types.
    Emits C.warn() for every issue found and returns the list of warnings.
    Never raises an exception or aborts execution.
    """
    warnings: list[str] = []
    if not isinstance(cfg, dict):
        msg = "root configuration must be a dictionary"
        _warn(f"config schema warning: {msg}")
        return [msg]

    for section, sec_val in cfg.items():
        if section not in KNOWN_CONFIG_SCHEMA:
            warnings.append(f"unknown top-level section: '{section}'")
            continue

        schema_spec = KNOWN_CONFIG_SCHEMA[section]
        if schema_spec is None or isinstance(schema_spec, tuple):
            expected = schema_spec or (str,)
            if not isinstance(sec_val, expected):
                warnings.append(
                    f"'{section}' expected {expected[0].__name__}, got {type(sec_val).__name__}"
                )
            continue

        if not isinstance(schema_spec, dict) or not isinstance(sec_val, dict):
            warnings.append(f"section '{section}' must be an object/dict")
            continue

        for key, val in sec_val.items():
            if (section, key) in INERT_CONFIG_KEYS:
                warnings.append(f"'{section}.{key}' is documented but inert (has no effect)")
            if key not in schema_spec:
                warnings.append(f"unknown key in '{section}': '{key}'")
            else:
                expected_types = schema_spec[key]
                if isinstance(val, bool) and int in expected_types and bool not in expected_types:
                    warnings.append(
                        f"'{section}.{key}' expected int, got bool"
                    )
                elif not isinstance(val, expected_types):
                    warnings.append(
                        f"'{section}.{key}' expected {expected_types[0].__name__}, got {type(val).__name__}"
                    )

    scan = cfg.get("scan")
    if isinstance(scan, dict):
        skip_paths = scan.get("skip_thirdparty_paths")
        if isinstance(skip_paths, list):
            for entry in skip_paths:
                if isinstance(entry, str) and not entry.endswith("/"):
                    warnings.append(
                        f"scan.skip_thirdparty_paths entry '{entry}' must end in '/' (segment boundary)"
                    )
        tp_weight = scan.get("thirdparty_weight")
        if tp_weight is not None:
            if isinstance(tp_weight, bool) or not isinstance(tp_weight, (int, float)):
                warnings.append(
                    f"scan.thirdparty_weight expected float/int, got {type(tp_weight).__name__}"
                )
            elif not (0.0 <= float(tp_weight) <= 1.0):
                warnings.append(
                    f"scan.thirdparty_weight must be between 0.0 and 1.0, got {tp_weight}"
                )
        cap = scan.get("sdk_findings_cap")
        if cap is not None:
            if isinstance(cap, bool) or not isinstance(cap, int):
                warnings.append(
                    f"scan.sdk_findings_cap expected int, got {type(cap).__name__}"
                )
            elif cap < 1:
                warnings.append(
                    f"scan.sdk_findings_cap must be at least 1, got {cap}"
                )
        max_src = scan.get("max_source_file_bytes")
        if max_src is not None:
            if isinstance(max_src, bool) or not isinstance(max_src, int):
                warnings.append(
                    f"scan.max_source_file_bytes expected int, got {type(max_src).__name__}"
                )
            elif max_src < 1:
                warnings.append(
                    f"scan.max_source_file_bytes must be at least 1, got {max_src}"
                )
        for gkey in ("graph_max_nodes", "graph_max_edges"):
            gval = scan.get(gkey)
            if gval is not None:
                if isinstance(gval, bool) or not isinstance(gval, int):
                    warnings.append(
                        f"scan.{gkey} expected int, got {type(gval).__name__}"
                    )
                elif gval < 1:
                    warnings.append(
                        f"scan.{gkey} must be at least 1, got {gval}"
                    )
        sec = scan.get("secrets")
        if isinstance(sec, dict):
            min_ent = sec.get("min_entropy")
            if min_ent is not None:
                if isinstance(min_ent, bool) or not isinstance(min_ent, (int, float)):
                    warnings.append(
                        f"scan.secrets.min_entropy expected float/int, got {type(min_ent).__name__}"
                    )
                elif min_ent < 0.0:
                    warnings.append(
                        f"scan.secrets.min_entropy must be non-negative, got {min_ent}"
                    )
            min_len = sec.get("min_length")
            if min_len is not None:
                if isinstance(min_len, bool) or not isinstance(min_len, int):
                    warnings.append(
                        f"scan.secrets.min_length expected int, got {type(min_len).__name__}"
                    )
                elif min_len < 1:
                    warnings.append(
                        f"scan.secrets.min_length must be at least 1, got {min_len}"
                    )
            file_max = sec.get("resource_file_max_bytes")
            if file_max is not None:
                if isinstance(file_max, bool) or not isinstance(file_max, int):
                    warnings.append(
                        f"scan.secrets.resource_file_max_bytes expected int, got {type(file_max).__name__}"
                    )
                elif file_max < 1:
                    warnings.append(
                        f"scan.secrets.resource_file_max_bytes must be at least 1, got {file_max}"
                    )
            total_max = sec.get("resource_total_max_bytes")
            if total_max is not None:
                if isinstance(total_max, bool) or not isinstance(total_max, int):
                    warnings.append(
                        f"scan.secrets.resource_total_max_bytes expected int, got {type(total_max).__name__}"
                    )
                elif total_max < 1:
                    warnings.append(
                        f"scan.secrets.resource_total_max_bytes must be at least 1, got {total_max}"
                    )

    zap = cfg.get("zap")
    if isinstance(zap, dict):
        if "host" in zap:
            zhost = zap["host"]
            if isinstance(zhost, str):
                h_norm = zhost.strip().strip("[]").lower()
                # The ZAP REST API is reached over plain HTTP with the api key
                # attached to every call, so a non-loopback daemon would
                # expose the credential beyond the host.
                if not h_norm:
                    warnings.append(
                        "invalid zap.host ''; the ZAP API key rides a plaintext "
                        "HTTP API hop — must be loopback-only"
                    )
                elif h_norm != "localhost":
                    import ipaddress
                    try:
                        is_lb = ipaddress.ip_address(h_norm).is_loopback
                    except ValueError:
                        is_lb = False
                    if not is_lb:
                        warnings.append(
                            f"invalid zap.host '{zhost}'; the ZAP API key rides a "
                            "plaintext HTTP API hop — must be loopback-only"
                        )
        for pkey in ("port", "proxy_port"):
            if pkey in zap:
                pval = zap[pkey]
                if not isinstance(pval, bool) and isinstance(pval, int) and not (1 <= pval <= 65535):
                    warnings.append(
                        f"zap.{pkey} must be between 1 and 65535, got {pval}"
                    )
        if "mode" in zap:
            mode = zap["mode"]
            if mode not in ("safe", "protect", "standard", "attack"):
                warnings.append(
                    f"invalid zap.mode '{mode}'; expected one of safe|protect|standard|attack"
                )
        if "scope" in zap:
            scope = zap["scope"]
            if isinstance(scope, str) and scope.strip().lower() not in ("observed",):
                warnings.append(f"invalid zap.scope '{scope}'; expected observed")

    plugins_cfg = cfg.get("plugins")
    if isinstance(plugins_cfg, dict):
        iso = plugins_cfg.get("network_isolation")
        if iso is not None and (
            not isinstance(iso, str)
            or iso.strip().lower() not in ("auto", "off")
        ):
            warnings.append(
                f"invalid plugins.network_isolation {iso!r}; expected auto|off"
            )

    analyzers_cfg = cfg.get("analyzers")
    if isinstance(analyzers_cfg, dict):
        mitm = analyzers_cfg.get("mitmproxy")
        if isinstance(mitm, dict):
            mmode = mitm.get("mode")
            if mmode is not None:
                if not isinstance(mmode, str) or mmode.strip().lower() not in ("", "passive", "observe", "read-only"):
                    warnings.append(
                        f"invalid analyzers.mitmproxy.mode '{mmode}'; mitmproxy is strictly passive-only"
                    )
            mhost = mitm.get("listen_host")
            if mhost is not None:
                if not isinstance(mhost, str):
                    warnings.append(
                        f"analyzers.mitmproxy.listen_host expected str, got {type(mhost).__name__}"
                    )
                else:
                    h_norm = mhost.strip().lower()
                    if h_norm and h_norm != "localhost":
                        import ipaddress
                        try:
                            is_lb = ipaddress.ip_address(h_norm).is_loopback
                        except ValueError:
                            is_lb = False
                        if not is_lb:
                            warnings.append(
                                f"invalid analyzers.mitmproxy.listen_host '{mhost}'; the capture "
                                "listener receives the device's mirrored traffic in plaintext — "
                                "must be loopback-only"
                            )
        obj = analyzers_cfg.get("objection")
        if isinstance(obj, dict):
            omode = obj.get("mode")
            if omode is not None:
                if not isinstance(omode, str) or omode.strip().lower() not in ("", "attach", "spawn"):
                    warnings.append(
                        f"invalid analyzers.objection.mode '{omode}'; expected attach or spawn"
                    )
            ocmds = obj.get("commands")
            if ocmds is not None:
                if not isinstance(ocmds, list):
                    warnings.append(f"analyzers.objection.commands expected list, got {type(ocmds).__name__}")
                else:
                    from ..plugin_allowlists import OBJECTION_ALLOWED_COMMAND_SET

                    for item in ocmds:
                        if not isinstance(item, str) or " ".join(item.strip().lower().split()) not in OBJECTION_ALLOWED_COMMAND_SET:
                            warnings.append(
                                f"disallowed analyzers.objection.commands entry {item!r}; read-only allowlist only"
                            )
            omax = obj.get("max_findings")
            if omax is not None:
                # Accept digit-strings (e.g. "5") to mirror _positive_int in
                # objection_plugin.py, but still reject booleans/non-numeric.
                _omax_ok = False
                if isinstance(omax, bool):
                    pass
                elif isinstance(omax, int):
                    _omax_ok = omax >= 1
                elif isinstance(omax, str) and omax.strip().isdigit() and int(omax.strip()) >= 1:
                    _omax_ok = True
                if not _omax_ok:
                    warnings.append(
                        f"analyzers.objection.max_findings must be a positive integer, got {omax!r}"
                    )
            oprep = obj.get("prepare_target")
            if oprep is not None and not isinstance(oprep, bool):
                warnings.append(
                    f"analyzers.objection.prepare_target expected bool, got {type(oprep).__name__}"
                )

    sca = cfg.get("sca")
    if isinstance(sca, dict):
        osv = sca.get("osv")
        if isinstance(osv, dict):
            enabled = osv.get("enabled")
            if enabled is not None and not isinstance(enabled, bool):
                warnings.append(f"sca.osv.enabled expected bool, got {type(enabled).__name__}")
            url = osv.get("url")
            if url is not None:
                if not isinstance(url, str):
                    warnings.append(f"sca.osv.url expected str, got {type(url).__name__}")
                elif not url.startswith("https://"):
                    warnings.append(f"sca.osv.url must be an HTTPS URL, got '{url}'")
            timeout = osv.get("timeout_sec")
            if timeout is not None:
                if isinstance(timeout, bool) or not isinstance(timeout, int):
                    warnings.append(f"sca.osv.timeout_sec expected int, got {type(timeout).__name__}")
                elif timeout < 1:
                    warnings.append(f"sca.osv.timeout_sec must be at least 1, got {timeout}")
            max_b = osv.get("max_response_bytes")
            if max_b is not None:
                if isinstance(max_b, bool) or not isinstance(max_b, int):
                    warnings.append(f"sca.osv.max_response_bytes expected int, got {type(max_b).__name__}")
                elif max_b < 1:
                    warnings.append(f"sca.osv.max_response_bytes must be at least 1, got {max_b}")
            max_d = osv.get("max_details")
            if max_d is not None:
                if isinstance(max_d, bool) or not isinstance(max_d, int):
                    warnings.append(f"sca.osv.max_details expected int, got {type(max_d).__name__}")
                elif max_d < 1:
                    warnings.append(f"sca.osv.max_details must be at least 1, got {max_d}")
            off_db = osv.get("offline_db_path")
            if off_db is not None and not isinstance(off_db, str):
                warnings.append(f"sca.osv.offline_db_path expected str, got {type(off_db).__name__}")
            off_dir = osv.get("offline_db_dir")
            if off_dir is not None and not isinstance(off_dir, str):
                warnings.append(f"sca.osv.offline_db_dir expected str, got {type(off_dir).__name__}")
            max_db_b = osv.get("max_offline_db_bytes")
            if max_db_b is not None:
                if isinstance(max_db_b, bool) or not isinstance(max_db_b, int):
                    warnings.append(f"sca.osv.max_offline_db_bytes expected int, got {type(max_db_b).__name__}")
                elif max_db_b < 1:
                    warnings.append(f"sca.osv.max_offline_db_bytes must be at least 1, got {max_db_b}")

    mobsf = cfg.get("mobsf")
    if isinstance(mobsf, dict):
        api_url = mobsf.get("api_url")
        # The stage sends the REST API key on every call and the toolkit has no
        # TLS channel for MobSF (the container is published plain-HTTP on host
        # loopback only), so a non-loopback endpoint is unprotectable here.
        # Loopback spellings mirror the zap.host check: localhost, IPv4/IPv6
        # loopback literals, bracketed IPv6 (urlsplit().hostname strips the
        # brackets and lowercases).
        if api_url is not None and isinstance(api_url, str):
            from urllib.parse import urlsplit

            try:
                parsed = urlsplit(api_url.strip())
            except ValueError:
                parsed = None
            host = (parsed.hostname or "").strip().strip("[]").lower() if parsed else ""
            if parsed is None or not parsed.scheme or not host:
                warnings.append(
                    f"invalid mobsf.api_url '{api_url}'; expected an absolute "
                    "http(s) URL whose host is loopback-only"
                )
            elif host != "localhost":
                import ipaddress
                try:
                    is_lb = ipaddress.ip_address(host).is_loopback
                except ValueError:
                    is_lb = False
                if not is_lb:
                    warnings.append(
                        f"invalid mobsf.api_url '{api_url}'; must be loopback-only — "
                        "the REST API key and scan traffic cross this hop and the "
                        "toolkit provides no TLS option for the MobSF endpoint"
                    )

    rep = cfg.get("report")
    if isinstance(rep, dict):
        if "confidence_weights" in rep:
            cw = rep["confidence_weights"]
            if isinstance(cw, dict):
                for band, w_val in cw.items():
                    if band not in ("confirmed", "likely", "potential"):
                        warnings.append(
                            f"unknown confidence level '{band}' in report.confidence_weights; "
                            "expected confirmed|likely|potential"
                        )
                    elif isinstance(w_val, bool) or not isinstance(w_val, (int, float)):
                        warnings.append(
                            f"report.confidence_weights.{band} expected float/int, got {type(w_val).__name__}"
                        )
                    elif not (0.0 <= float(w_val) <= 1.0):
                        warnings.append(
                            f"report.confidence_weights.{band} must be between 0.0 and 1.0, got {w_val}"
                        )
        if "dynamic_arbitration" in rep:
            da = rep["dynamic_arbitration"]
            if not isinstance(da, bool):
                warnings.append(
                    f"report.dynamic_arbitration expected bool, got {type(da).__name__}"
                )
        if "correlation" in rep:
            corr = rep["correlation"]
            if not isinstance(corr, bool):
                warnings.append(
                    f"report.correlation expected bool, got {type(corr).__name__}"
                )
        if "evidence_locations" in rep:
            el = rep["evidence_locations"]
            if isinstance(el, bool) or not isinstance(el, int) or el <= 0:
                warnings.append(
                    f"report.evidence_locations expected positive integer, got {el!r}"
                )
        if "baseline_v2" in rep:
            bv2 = rep["baseline_v2"]
            if not isinstance(bv2, bool):
                warnings.append(
                    f"report.baseline_v2 expected bool, got {type(bv2).__name__}"
                )
        if "explain_score_in_report" in rep:
            esr = rep["explain_score_in_report"]
            if not isinstance(esr, bool):
                warnings.append(
                    f"report.explain_score_in_report expected bool, got {type(esr).__name__}"
                )
        if "include_comment_only" in rep:
            ico = rep["include_comment_only"]
            if not isinstance(ico, bool):
                warnings.append(
                    f"report.include_comment_only expected bool, got {type(ico).__name__}"
                )
        if "trust_legacy_artefacts" in rep:
            tla = rep["trust_legacy_artefacts"]
            if not isinstance(tla, bool):
                warnings.append(
                    f"report.trust_legacy_artefacts expected bool, got {type(tla).__name__}"
                )
        if "analyst_review" in rep:
            ar = rep["analyst_review"]
            if not isinstance(ar, bool):
                warnings.append(
                    f"report.analyst_review expected bool, got {type(ar).__name__}"
                )
        if "bundle_max_artefact_bytes" in rep:
            bmax = rep["bundle_max_artefact_bytes"]
            if isinstance(bmax, bool) or not isinstance(bmax, int) or bmax <= 0:
                warnings.append(
                    f"report.bundle_max_artefact_bytes expected positive integer, got {bmax!r}"
                )

    cache_cfg = cfg.get("cache")
    if isinstance(cache_cfg, dict):
        max_ent = cache_cfg.get("max_entries")
        if max_ent is not None:
            if isinstance(max_ent, bool) or not isinstance(max_ent, int):
                warnings.append(f"cache.max_entries expected int, got {type(max_ent).__name__}")
            elif max_ent < 0:
                warnings.append(f"cache.max_entries must be non-negative, got {max_ent}")
        max_b = cache_cfg.get("max_bytes")
        if max_b is not None:
            if isinstance(max_b, bool) or not isinstance(max_b, int):
                warnings.append(f"cache.max_bytes expected int, got {type(max_b).__name__}")
            elif max_b < 0:
                warnings.append(f"cache.max_bytes must be non-negative, got {max_b}")

    budgets_cfg = cfg.get("budgets")
    if isinstance(budgets_cfg, dict):
        for stage_k, budget_v in budgets_cfg.items():
            if stage_k not in KNOWN_CONFIG_SCHEMA["budgets"]:
                continue
            if isinstance(budget_v, bool) or not isinstance(budget_v, (int, float)):
                warnings.append(
                    f"budgets.{stage_k} expected number, got {type(budget_v).__name__}"
                )
            elif float(budget_v) <= 0.0:
                warnings.append(f"budgets.{stage_k} must be positive, got {budget_v}")

    scan_cfg = cfg.get("scan")
    if isinstance(scan_cfg, dict):
        xplat_cfg = scan_cfg.get("crossplatform")
        if isinstance(xplat_cfg, dict):
            for xk in ("max_file_bytes", "max_total_bytes", "chunk_bytes", "max_decompressed_bytes", "max_total_decompressed_bytes"):
                if xk in xplat_cfg and xplat_cfg[xk] is not None:
                    xv = xplat_cfg[xk]
                    if isinstance(xv, bool) or not isinstance(xv, int) or xv <= 0:
                        warnings.append(
                            f"scan.crossplatform.{xk} expected positive integer, got {xv!r}"
                        )
            if "dotnet_semantic" in xplat_cfg and not isinstance(xplat_cfg["dotnet_semantic"], bool):
                warnings.append(
                    f"scan.crossplatform.dotnet_semantic expected boolean, got {xplat_cfg['dotnet_semantic']!r}"
                )
        taint_cfg = scan_cfg.get("taint_analysis")
        if isinstance(taint_cfg, dict):
            if "enabled" in taint_cfg and not isinstance(taint_cfg["enabled"], bool):
                warnings.append(
                    f"scan.taint_analysis.enabled expected boolean, got {type(taint_cfg['enabled']).__name__}"
                )
            for tk in ("max_hops", "max_statements"):
                if tk in taint_cfg and taint_cfg[tk] is not None:
                    tv = taint_cfg[tk]
                    if isinstance(tv, bool) or not isinstance(tv, int) or tv < 0:
                        warnings.append(
                            f"scan.taint_analysis.{tk} expected non-negative integer, got {tv!r}"
                        )
        sup_cfg = scan_cfg.get("suppression")
        if isinstance(sup_cfg, dict):
            if "enabled" in sup_cfg and not isinstance(sup_cfg["enabled"], bool):
                warnings.append(
                    f"scan.suppression.enabled expected boolean, got {type(sup_cfg['enabled']).__name__}"
                )
            for sk in ("test_source_patterns", "placeholder_value_patterns", "public_key_allowlist"):
                if sk in sup_cfg and sup_cfg[sk] is not None:
                    sv = sup_cfg[sk]
                    if not isinstance(sv, list):
                        warnings.append(
                            f"scan.suppression.{sk} expected list of regex strings, got {type(sv).__name__}"
                        )
                    else:
                        for idx, pat in enumerate(sv):
                            if not isinstance(pat, str):
                                warnings.append(
                                    f"scan.suppression.{sk}[{idx}] expected regex string, got {type(pat).__name__}"
                                )
                            elif pat:
                                try:
                                    re.compile(pat)
                                except re.error as exc:
                                    warnings.append(
                                        f"scan.suppression.{sk}[{idx}] invalid regex {pat!r}: {exc}"
                                    )

    dyn_cfg = cfg.get("dynamic")
    if isinstance(dyn_cfg, dict):
        if "exercise" in dyn_cfg and dyn_cfg["exercise"] is not None:
            ex_mode = dyn_cfg["exercise"]
            if isinstance(ex_mode, str) and ex_mode.strip().lower() not in ("none", "components", "ui", "full"):
                warnings.append(
                    f"invalid dynamic.exercise '{ex_mode}'; expected one of none|components|ui|full (falling back to 'none')"
                )
        for dkey, dmin, dmax in (
            ("exercise_max_components", 1, 200),
            ("exercise_ui_steps", 0, 100),
            ("exercise_monkey_events", 0, 500),
            # Event-collection caps: zero would disable collection entirely and
            # a typo'd 10^12 would let one session exhaust host memory, so both
            # bounds are enforced the same way as the exercise limits.
            ("max_events", 1, 1_000_000),
            ("max_events_per_hook", 1, 1_000_000),
        ):
            if dkey in dyn_cfg and dyn_cfg[dkey] is not None:
                dval = dyn_cfg[dkey]
                if isinstance(dval, bool) or not isinstance(dval, int):
                    pass
                elif dval < dmin:
                    warnings.append(
                        f"dynamic.{dkey} must be at least {dmin}, got {dval} (falling back to default)"
                    )
                elif dval > dmax:
                    warnings.append(
                        f"dynamic.{dkey} must be at most {dmax}, got {dval} (will be capped at {dmax})"
                    )
        # Cross-field: a per-hook cap above the total cap can never bind on its
        # own (the total bound is reached first), so say so instead of silently
        # clamping it at runtime.  Warning-only is deliberate: validate_config
        # never fails a run (the schema warnings are advisory by contract); the
        # runtime clamp in dynamic.event_caps() makes the advice true.
        max_total = dyn_cfg.get("max_events")
        max_hook = dyn_cfg.get("max_events_per_hook")
        if (
            isinstance(max_total, int) and not isinstance(max_total, bool)
            and isinstance(max_hook, int) and not isinstance(max_hook, bool)
            and max_total >= 1 and max_hook >= 1 and max_hook > max_total
        ):
            warnings.append(
                f"dynamic.max_events_per_hook ({max_hook}) is above dynamic.max_events "
                f"({max_total}); it will be clamped to {max_total}"
            )

    frida_cfg = cfg.get("frida")
    if isinstance(frida_cfg, dict):
        roots = frida_cfg.get("custom_hook_dirs")
        if roots is not None:
            if not isinstance(roots, list):
                warnings.append(
                    f"frida.custom_hook_dirs expected list, got {type(roots).__name__}"
                )
            else:
                for entry in roots:
                    if not isinstance(entry, str) or not entry.strip():
                        warnings.append(
                            f"frida.custom_hook_dirs entries must be non-empty directory paths, got {entry!r}"
                        )
        for fkey, fmin in (("max_custom_hook_bytes", 1), ("max_custom_hooks", 1)):
            if fkey in frida_cfg and frida_cfg[fkey] is not None:
                fval = frida_cfg[fkey]
                if isinstance(fval, bool) or not isinstance(fval, int) or fval < fmin:
                    warnings.append(
                        f"frida.{fkey} expected positive integer, got {fval!r}"
                    )

    # Assessment profiles: each entry needs a lowercase name and a non-empty
    # required-stage list; anything else in the record is free-form prose
    # metadata.  Warning-only, like the rest of this validator: a malformed
    # profile is skipped by the resolver at run time, never fatal here.
    profiles_cfg = cfg.get("coverage_profiles")
    if isinstance(profiles_cfg, dict):
        for pname, pspec in profiles_cfg.items():
            if not isinstance(pspec, dict):
                warnings.append(f"coverage_profiles.{pname} must be an object")
                continue
            required = pspec.get("required")
            if not isinstance(required, list) or not required:
                warnings.append(f"coverage_profiles.{pname}.required must be a non-empty list")
            else:
                for stage in required:
                    if not isinstance(stage, str) or not stage.strip():
                        warnings.append(
                            f"coverage_profiles.{pname}.required entries must be stage names, got {stage!r}"
                        )
            optional = pspec.get("optional")
            if optional is not None and not isinstance(optional, list):
                warnings.append(f"coverage_profiles.{pname}.optional must be a list")
            else:
                for stage in optional or []:
                    if not isinstance(stage, str) or not stage.strip():
                        warnings.append(
                            f"coverage_profiles.{pname}.optional entries must be stage names, got {stage!r}"
                        )
            description = pspec.get("description")
            if description is not None and not isinstance(description, str):
                warnings.append(f"coverage_profiles.{pname}.description must be a string")

    for w in warnings:
        _warn(f"config schema warning: {w}")

    return warnings


DEFAULT_FRIDA_HOOKS: list[str] = [
    "01_crypto",
    "02_storage",
    "03_network",
    "04_ssl",
    "05_root",
    "06_webview",
    "07_ipc",
    "08_logs",
    "09_emulator",
    "10_privacy",
    "11_deviceprivacy",
    "12_sqlite",
    "13_provider_file",
    "14_ui_capture",
    "15_native_load",
    "16_analytics",
]


def default_config() -> dict:
    """The in-code configuration defaults, built fresh on every call.

    ``audit/config.json`` is the documented surface and always wins; this
    dictionary is what a *missing* or unreadable config file falls back to, so
    it must stay a superset of it in structure and type, with matching values
    except for the deliberate divergences listed in
    ``scripts/check_config_defaults.py`` (which CI runs, and which reports an
    exemption that has stopped differing so the list cannot rot).

    Every literal is rebuilt per call, so a caller mutating the result can
    never affect another caller or the next ``load_config()``.
    """
    from .. import common as C
    return {
        "project": {"name": "", "engagement": "", "authorization_ref": ""},
        "paths": {"apks": "apks", "work": "work", "reports": "reports"},
        "tools": {
            "java_jdk21": "",
            "apktool": "tools/apktool/apktool.jar",
            "jadx": "tools/jadx/bin/jadx",
            "dependency_check": "tools/dependency-check/bin/dependency-check.sh",
            "zap_sh": "tools/zap/zap.sh",
            "apksigner": "",
            "bundletool": "",
            "aapt2": "",
            "android_sdk": "",
        },
        "device": {"preference": "emulator", "emulator_default": "Root",
                   "install_flags": "-r -t",
                   "boot_timeout_sec": 300,
                   "emulator_headless": False,
                   "emulator_gpu": ""},
        "mobsf": {"container": "mobsf-audit",
                  "image": "opensecurity/mobile-security-framework-mobsf:latest",
                  # sha256:<64 lowercase hex digits> pins the engine ("" runs
                  # the floating tag); see mobsf.image_ref()/digest_problem().
                  # The shipped value pins the build the :latest tag resolved
                  # to when the pin was adopted; moving engines means
                  # measuring the tag again and bumping this value
                  # deliberately in both config surfaces.
                  "image_digest": "sha256:03343c048aa9991b264ecb6ebe702ef3fece00f17a080001e4371639947cc1c0",
                  "api_url": "http://127.0.0.1:8000",
                  "api_key_env": "MOBSF_API_KEY",
                  "data_dir": ".mobsf",
                  "mount_data_dir": False,
                  "startup_timeout_sec": 180,
                  "enabled": False},
        "zap": {"port": 8090, "proxy_port": 8090, "host": "127.0.0.1",
                "mode": "safe", "scope": "observed",
                "api_key_env": "ZAP_API_KEY"},
        "sca": {
            "include_dex_fingerprints": True,
            # Conservative dependency reachability evidence for SCA advisories
            # (bounded reference index over decompiled bytecode; unknown
            # dominates every ambiguous path).
            "reachability": {
                "enabled": True,
            },
            "osv": {
                "enabled": False,
                "url": "https://api.osv.dev/v1/querybatch",
                "timeout_sec": 10,
                "max_response_bytes": 5242880,
                "max_details": 50,
                "offline_db_path": "",
            }
        },
        "sbom": {
            "enabled": True,
            "spdx": True,
            "include_dex_fingerprints": True,
            "dex_max_entry_bytes": 67108864,
            "dex_max_total_bytes": 134217728,
            "dex_max_entries": 40,
            # Opt-in reproducible SBOM mode: content-derived serial/namespace
            # identifiers and a pinned timestamp instead of fresh UUIDs and
            # the wall clock.  The timestamp comes from SOURCE_DATE_EPOCH or
            # sbom.source_date_epoch; without either the documents carry the
            # current time (identifiers stay content-derived either way).
            "deterministic": False,
            # Pinned UTC POSIX timestamp for deterministic mode; 0 = unset
            # (SOURCE_DATE_EPOCH wins when both are given).
            "source_date_epoch": 0,
        },
        "frida": {
            "checksums": {},
            "hooks": list(DEFAULT_FRIDA_HOOKS),
            # Trusted roots a --hook custom Frida script may resolve inside
            # (relative entries resolve against the toolkit root).  Custom
            # hooks are device-side instrumentation only: the scripts are
            # read as text, hashed into the run manifest, and concatenated
            # into the agent bundle sent to the device — never executed on
            # the host.
            "custom_hook_dirs": ["audit/frida"],
            "max_custom_hook_bytes": 262144,
            "max_custom_hooks": 16,
        },
        "scan": {
            "skip_thirdparty_paths": [],
            "thirdparty_weight": 0.5,
            "include_sdk_scan": False,
            "sdk_findings_cap": 20,
            # Per-file byte cap on decompiled Java/Kotlin/smali source reads:
            # a machine-generated file above the cap is skipped and recorded in
            # the static coverage block (count, bounded path list, reason)
            # instead of being read whole, so a single huge file cannot consume
            # the stage budget and starve the remaining scan.
            "max_source_file_bytes": 2097152,
            # Archive-level APK size cap enforced at the inventory and static
            # stage entry points, before apktool/jadx run: an archive above
            # the cap is warned about (or refused, with max_apk_bytes_strict,
            # via the stage-unavailable contract) so an oversized archive
            # cannot consume the decode/decompile budget by default.
            "max_apk_bytes": 104857600,
            "max_apk_bytes_strict": False,
            "graph_enabled": True,
            "graph_max_nodes": 500,
            "graph_max_edges": 2000,
            "secrets": {
                "min_entropy": 3.5,
                "min_length": 16,
                "resource_file_max_bytes": 2097152,
                "resource_total_max_bytes": 20971520,
            },
            "crossplatform": {
                "max_file_bytes": 67108864,
                "max_total_bytes": 134217728,
                "chunk_bytes": 1048576,
                # Optional managed-IL semantic recovery for Xamarin/.NET MAUI
                # assemblies (bounded ECMA-335 metadata/IL parsing); the
                # string-level extractors always run regardless of this flag.
                "dotnet_semantic": True,
            },
            # Opt-in intra-procedural taint engine for rules that declare
            # taint-aware matching ("taint": True in the rule table): bounded
            # untrusted-input -> sink propagation within a single method
            # (max_hops assignment hops, max_statements extraction bound),
            # additive evidence only — it never suppresses a regex finding,
            # never promotes confidence, and degrades to the regex-only
            # result on any engine error.
            "taint_analysis": {
                "enabled": False,
                "max_hops": 5,
                "max_statements": 200,
            },
            # Context-aware suppression for test paths, placeholder literals,
            # and known-public key allowlists.
            "suppression": {
                "enabled": True,
                "test_source_patterns": [
                    r"(?:^|/)(?:androidTest|test|tests|mock|mocks|fake|fakes|stub|stubs)(?:/|$)",
                    r"(?:Mock|Fake|Stub|Tests?)\.(?:java|kt)$",
                ],
                "placeholder_value_patterns": [
                    r"(?i)^(?:change[_-]?me(?:[0-9]{1,4})?|changeit|replace[_-]?me|your[_-][a-z0-9_]+[_-]here|todo|placeholder|dummy(?:[0-9]{1,4})?|sample(?:[0-9]{1,4})?|test(?:[_-]?key|[_-]?token|[_-]?secret|[_-]?password|[0-9]{1,4})?)$",
                    r"(?i)^<[a-z0-9_ -]+>$",
                    r"^(?:x{3,32}|\*{3,32}|\.{3,32}|-{3,32}|_{3,32}|#{3,32})$",
                ],
                "public_key_allowlist": [],
            },
        },
        "native": {"enabled": True},
        "analyzers": {
            "apkid": {"enabled": True, "timeout_sec": 60},
            "osv_scanner": {
                "enabled": False,
                "binary": "osv-scanner",
                "offline_db_dir": "",
                "max_db_bytes": 2147483648,
                # Budget for hashing the offline DB into the artefact's
                # identity record: files are hashed smallest-first until the
                # budget is spent; anything left is counted, not hashed, and
                # the record says so.  0 disables DB hashing entirely.
                "db_digest_max_bytes": 134217728,
                "timeout_sec": 120,
            },
            "semgrep": {
                "enabled": False,
                "binary": "semgrep",
                "rules_dir": "audit/plugins/semgrep/rules",
                "max_output_bytes": 16777216,
                "timeout_sec": 180,
            },
            "androguard": {
                "enabled": False,
                "python_bin": "",
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "skip_thirdparty": True,
                "timeout_sec": 180,
            },
            "rizin": {
                "enabled": False,
                "binary": "rizin",
                "skip_thirdparty": True,
                "max_so_bytes": 100663296,
                "max_total_bytes": 268435456,
                "max_libraries": 40,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "exodus": {
                "enabled": False,
                "trackers_file": "",
                "match_network_signatures": False,
                "scan_workdir_sources": "auto",
                "max_db_bytes": 16777216,
                "max_dex_entry_bytes": 67108864,
                "max_dex_total_bytes": 268435456,
                "max_dex_entries": 40,
                "max_source_files": 50000,
                "max_findings": 500,
                "timeout_sec": 120,
            },
            "syft": {
                "enabled": False,
                "binary": "syft",
                "export_cyclonedx": True,
                "max_apk_bytes": 536870912,
                "max_output_bytes": 33554432,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "r2frida": {
                "enabled": False,
                "binary": "r2",
                "package": "",
                "serial": "",
                "mode": "spawn",
                "include_system_libs": False,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "mitmproxy": {
                "enabled": False,
                "binary": "mitmdump",
                "mode": "passive",
                "capture_file": "",
                "listen_host": "127.0.0.1",
                "listen_port": 8081,
                "duration_sec": 30,
                "serial": "",
                "package": "",
                "max_file_bytes": 67108864,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "objection": {
                "enabled": False,
                "binary": "objection",
                "mode": "attach",
                "prepare_target": False,
                "session_file": "",
                "serial": "",
                "package": "",
                "commands": [
                    "env",
                    "android keystore list",
                    "android hooking list activities",
                    "android hooking list services",
                    "android hooking list receivers",
                    "memory list modules",
                ],
                "command_timeout_sec": 25,
                "max_file_bytes": 16777216,
                "max_output_bytes": 16777216,
                "max_findings": 500,
                "timeout_sec": 180,
            },
            "flowdroid": {
                "enabled": False,
                "binary": "",
                "jar": "",
                "flowspec": "audit/data/flowspec.json",
                "max_output_bytes": 33554432,
                "max_findings": 200,
                "timeout_sec": 300,
            },
            "capa": {
                "enabled": False,
                "analyst_mode": False,
                "binary": "capa",
                "max_libraries": 10,
                "max_output_bytes": 16777216,
                "max_findings": 300,
                "timeout_sec": 600,
            },
            "ghidra": {
                "enabled": False,
                "analyst_mode": False,
                "binary": "analyzeHeadless",
                "ghidra_home": "",
                "max_libraries": 5,
                "max_output_bytes": 33554432,
                "max_findings": 300,
                "timeout_sec": 600,
            },
        },
        "plugins": {
            "allow_network": False,
            "inherit_env": False,
            # "auto" launches denied-network plugin children inside a fresh
            # network namespace (plain `--net`, or the rootless
            # `--user --map-root-user --net` form) where the host allows it;
            # "off" leaves the manifest's network: denied convention-only.
            "network_isolation": "auto",
            "container_image": "secaudit-analyzers:latest",
            # Image-ID pin (sha256:<64 hex>, as `docker image inspect
            # --format {{.Id}} <image>` prints) for the analyzer sidecar:
            # a rebuilt or substituted image that no longer matches is
            # refused loudly instead of run silently; empty = floating tag
            # (allowed, but warned about every run that uses the sidecar).
            "container_image_digest": "",
            "ai": {"allow_remote": False},
        },
        "ai": {
            "enabled": False,
            "provider": "ollama",
            "binary": "ollama",
            "model": "",
            "endpoint": "http://127.0.0.1:11434",
            "timeout_sec": 120,
            "max_leads": 10,
            "max_prompt_chars": 4000,
        },
        "dynamic": {
            "surface_unmatched_events": False,
            "uninstall_after": True,
            "enable_child_gating": False,
            "clear_data": True,
            "max_events": 20000,
            "max_events_per_hook": 5000,
            "exercise": "none",
            "exercise_max_components": 25,
            "exercise_ui_steps": 15,
            "exercise_monkey_events": 25,
        },
        "ios": {
            "enable_optional_tools": False,
        },
        "cache": {
            "enabled": True,
            "incremental_enabled": False,
            "max_entries": 20,
            "max_bytes": 2147483648,
        },
        "budgets": {k: int(v) if float(v).is_integer() else v for k, v in C.DEFAULT_STAGE_BUDGETS.items()},
        "report": {
            "stale_after_days": 30,
            "confidence_weights": {"confirmed": 1.0, "likely": 0.75, "potential": 0.35},
            "dynamic_arbitration": True,
            "correlation": True,
            "evidence_locations": 15,
            "baseline_v2": True,
            "history_enabled": False,
            "explain_score_in_report": True,
            "include_comment_only": False,
            # Opt-in acceptance of identity-less (pre-identity) artefacts on an
            # identity-aware work directory.  Loader output only: the optional
            # analyzers' *input* gates (decoded trees, static/native inputs,
            # SBOM) refuse unattributable inputs regardless of this flag —
            # running over them would mint new evidence labelled as this
            # target's, which no trust override should mint.
            "trust_legacy_artefacts": False,
            # Opt-in rendering of the analyst review sidecar
            # (work/<slug>/analyst_review.json): review verdicts annotate
            # findings additively and never move the score, baseline, or gates.
            "analyst_review": False,
            # Per-artefact inclusion cap for evidence bundles; an oversized
            # artefact is skipped and named in the bundle manifest's "skipped"
            # list instead of being included or read unbounded into memory.
            "bundle_max_artefact_bytes": 67108864,
            # Opt-in reproducible report mode: the report's own generation
            # timestamps are derived from SOURCE_DATE_EPOCH or
            # report.source_date_epoch instead of the wall clock (finding
            # content, scoring and rendering are unchanged either way).
            "deterministic": False,
            # Pinned UTC POSIX timestamp for deterministic mode; 0 = unset
            # (SOURCE_DATE_EPOCH wins when both are given).
            "source_date_epoch": 0,
            # Opt-in heuristic CVSS v3.1 base-score estimates derived from
            # static finding context (additive; never replaces the 0-100 score).
            "cvss_enabled": False,
            # Opt-in OWASP Mobile Top 10 (M1-M10) summary overlay in reports
            # (additive; MASVS taxonomy remains primary).
            "owasp_top10_enabled": False,
            # Opt-in manual verification sidecar (work/<slug>/verification.json)
            # merge during finding load; never feeds finding_id or scoring.
            "verification_enabled": False,
            # Opt-in compliance framework overlays (e.g. ["pci_dss", "gdpr", "soc2"]);
            # empty by default so standard reports remain unchanged.
            "compliance_frameworks": [],
            # Client-safe report identity and opt-in branding: every field
            # defaults to empty, so the shipped report is neutral — no
            # engagement line, no byline, no footer, no logo — and a third
            # party adopting the toolkit ships none of its engagement naming
            # into their clients' reports.  The logo embeds as a data URI
            # (PNG/JPEG only, byte-capped) so the strict-CSP HTML and the
            # offline PDF pipeline stay self-contained.
            "branding": {
                "organization_name": "",
                "footer_text": "",
                "logo_path": "",
            },
        },
        # Assessment profiles: the shipped surface mirrors the code's built-ins
        # (lib/coverage.py BUILTIN_PROFILES) so an operator can copy and narrow
        # one; a config-defined profile of the same name overrides the
        # built-in.  Keep both sides in step — the config-defaults drift gate
        # compares them.
        "coverage_profiles": {
            "android_static": {
                "description": (
                    "Android offline static assessment (no device, no external "
                    "services); the dependency scan is declared optional"
                ),
                "required": ["inventory", "static", "sbom"],
                "optional": ["sca"],
            },
            "ios_static": {
                "description": (
                    "iOS static assessment (Info.plist, entitlements, Mach-O, "
                    "cross-platform assets); the Android-only dependency stage and "
                    "the runtime/proxy stages are intentionally out of scope"
                ),
                "required": ["inventory", "static", "sbom"],
            },
            "full_local": {
                "description": (
                    "Full local assessment: every static stage plus the MobSF "
                    "cross-check, the dependency scan, the device runtime and the "
                    "passive proxy (ZAP)"
                ),
                "required": ["inventory", "static", "sca", "sbom", "mobsf", "dynamic", "zap"],
            },
            "mitmproxy_dynamic": {
                "description": (
                    "Device runtime assessment whose traffic capture is the offline "
                    "mitmproxy observer instead of the ZAP proxy"
                ),
                "required": ["inventory", "static", "sbom", "dynamic", "mitmproxy"],
            },
        },
    }


def load_config(path: Path | str | None = None) -> Config:
    """Load ``audit/config.json`` over the in-code defaults."""
    from .. import common as C
    C.load_env()
    cfg_path = Path(path) if path else C.AUDIT / "config.json"
    defaults = default_config()
    cfg = Config(json.loads(json.dumps(defaults)))
    if cfg_path.exists():
        try:
            file_data = json.loads(cfg_path.read_text(encoding="utf-8"))
            _deep_merge(cfg, file_data)
            # If the loaded config overrides zap.port without specifying
            # zap.proxy_port, keep proxy_port aligned with zap.port because
            # ZAP's mainProxy serves both API and proxy on one port by default.
            if (
                isinstance(file_data, dict)
                and isinstance(file_data.get("zap"), dict)
                and "port" in file_data["zap"]
                and "proxy_port" not in file_data["zap"]
                and isinstance(cfg.get("zap"), dict)
            ):
                port_val = file_data["zap"]["port"]
                if not isinstance(port_val, bool) and isinstance(port_val, int) and 1 <= port_val <= 65535:
                    cfg["zap"]["proxy_port"] = port_val
        except (OSError, ValueError) as exc:
            _warn(f"cannot read {cfg_path}: {exc}; using defaults")
    C.validate_config(cfg)
    shim = C.CONFIG
    if not isinstance(shim, Config):
        shim = Config()
        C.CONFIG = shim
    shim.clear()
    shim.update(cfg)
    return cfg
