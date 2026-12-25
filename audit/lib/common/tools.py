"""Tool discovery and version resolution for external binaries."""
from __future__ import annotations

import os
import re
import zipfile
from pathlib import Path
from typing import Iterable

from .config import Config


def get_android_sdk(cfg: Config | dict | None = None) -> Path | None:  # noqa: F821 - facade type
    """Find Android SDK root directory."""
    from .. import common as C
    candidates = []
    c = C.as_config(cfg)
    cfg_sdk = c.get("tools.android_sdk")
    if cfg_sdk:
        candidates.append(Path(cfg_sdk))
    for env_var in ("ANDROID_HOME", "ANDROID_SDK_ROOT"):
        val = os.environ.get(env_var)
        if val:
            candidates.append(Path(val))
    candidates.extend([
        Path.home() / "Android" / "Sdk",
        Path.home() / "Apps" / "Android" / "sdk",
        Path("/opt/android-sdk"),
        Path("/usr/lib/android-sdk"),
    ])
    for cand in candidates:
        if cand.exists() and (cand / "build-tools").exists():
            return cand
    for cand in candidates:
        if cand.exists():
            return cand
    return None


def find_sdk_tool(tool_name: str, cfg: Config | dict | None = None) -> str | None:  # noqa: F821 - facade type
    """Find an Android SDK build-tools binary (e.g. apksigner, aapt, aapt2, zipalign, emulator)."""
    from .. import common as C
    c = C.as_config(cfg)
    cfg_val = c.get(f"tools.{tool_name}")
    if not cfg_val and c is not C.CONFIG:
        cfg_val = C.CONFIG.get(f"tools.{tool_name}")
    if cfg_val and Path(cfg_val).exists():
        return str(Path(cfg_val).resolve())

    sys_path = C.which(tool_name)
    if sys_path:
        return sys_path

    sdk = get_android_sdk(cfg=c)
    if sdk:
        bt = sdk / "build-tools"
        if bt.exists():
            matches = sorted(bt.glob(f"*/{tool_name}"), reverse=True)
            if matches:
                return str(matches[0])
        for sub in ("platform-tools", "cmdline-tools/latest/bin", "emulator"):
            cand = sdk / sub / tool_name
            if cand.exists():
                return str(cand)

    return None


def _committed_tool_paths() -> dict[str, str]:
    """Tool paths declared by the committed ``audit/config.json``.

    The module-level ``CONFIG`` is only populated by ``load_config()``, so a
    caller that passes a partial config (or none at all) must still resolve the
    vendored tools instead of falling back to a bare command name. The file is
    re-read on every call (it is small) so a changed or unreadable config can
    never poison resolution for the rest of the process; ``read_json`` swallows
    every read/parse failure and yields no defaults in that case.
    """
    from .. import common as C
    data = C.read_json(C.AUDIT / "config.json", {})
    tools = data.get("tools") if isinstance(data, dict) else None
    if not isinstance(tools, dict):
        return {}
    return {
        str(k): str(v).strip()
        for k, v in tools.items()
        if isinstance(v, str) and v.strip()
    }


def _configured_tool(cfg: "Config | dict", name: str) -> tuple[bool, str]:  # noqa: F821 - facade type
    """Return ``(key_present, value)`` for ``tools.<name>`` in one config layer.

    Presence is checked directly instead of via truthiness: a declared empty
    string is the documented opt-out meaning "resolve this tool from PATH (or
    JAVA_HOME) instead of a configured path" (see README), so it must not fall
    through to the next layer.
    """
    from .. import common as C
    tools = C.as_config(cfg).get("tools")
    if not isinstance(tools, dict) or name not in tools:
        return False, ""
    return True, str(tools[name] or "").strip()


def _tool_setting(name: str, cfg: Config | dict | None = None) -> tuple[bool, str]:  # noqa: F821 - facade type
    """Resolve the raw ``tools.<name>`` setting across all config layers.

    Order: the supplied config, then the loaded global ``CONFIG`` (skipped when
    the caller passed that very object), then the committed
    ``audit/config.json`` defaults. Returns ``(present, raw)`` where ``present``
    is True when any layer declares the key, even as ``""``.
    """
    from .. import common as C
    c = C.as_config(cfg)
    present, raw = _configured_tool(c, name)
    if not present and c is not C.CONFIG:
        present, raw = _configured_tool(C.CONFIG, name)
    if not present:
        committed = _committed_tool_paths()
        if name in committed:
            present, raw = True, committed[name]
    return present, raw


def tool(name: str, cfg: Config | dict | None = None) -> str:
    """Resolve a configured tool path.

    Bare command names are looked up on PATH (so a committed config never has
    to contain machine-specific absolute paths), while project-relative paths
    are anchored at the repository root. Resolution order is: the supplied
    config, the loaded global config, the committed ``audit/config.json``
    defaults, then PATH. A tool key explicitly set to ``""`` in the supplied
    config is an opt-out that forces the PATH lookup; passing the global
    ``CONFIG`` object itself as ``cfg`` skips the self-referential fallback.
    """
    from .. import common as C
    _present, raw = _tool_setting(name, cfg)
    val = raw or name
    if os.path.isabs(val):
        return val
    if "/" in val or os.sep in val:
        return str(C.ROOT / val)
    return C.which(val) or val


def java_bin(cfg: Config | dict | None = None) -> str:
    """Locate a Java executable without hardcoding a distro-specific path."""
    from .. import common as C
    # Same layering as tool(): supplied config -> global CONFIG -> committed
    # config.json. An explicit "" (or an absent key) means "no configured JDK":
    # fall through to JAVA_HOME, the usual JDK install dirs, then PATH.
    present, raw = _tool_setting("java_jdk21", cfg)
    candidates: list[str] = []
    if present and raw:
        candidates.append(C.tool("java_jdk21", cfg=cfg))

    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        candidates.append(str(Path(java_home) / "bin" / "java"))

    # Prefer a supported JDK when several are installed; Java 21 is what the
    # bundled apktool/dependency-check releases are tested against.
    for base in (Path("/usr/lib/jvm"), Path("/usr/lib64/jvm")):
        if not base.exists():
            continue
        for jdk in sorted(base.glob("java-21-*"), reverse=True):
            candidates.append(str(jdk / "bin" / "java"))
        for jdk in sorted(base.glob("java-*"), reverse=True):
            candidates.append(str(jdk / "bin" / "java"))

    found = C.which("java")
    if found:
        candidates.append(found)
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return str(Path(candidate))
    return "java"


def java_env(cfg: Config | dict | None = None) -> dict:
    """Environment overlay with JAVA_HOME derived from the resolved Java."""
    from .. import common as C
    java = Path(C.java_bin(cfg=cfg))
    if java.is_file() and java.parent.name == "bin":
        return {"JAVA_HOME": str(java.parent.parent)}
    return {}


def venv_bin(name: str) -> str:
    from .. import common as C
    return str(C.ROOT / ".venv" / "bin" / name)


def _tool_version_fast(tool_name: str, cfg: Config | dict | None = None) -> str:
    """Resolve tool version metadata cleanly without paying cold JVM startup costs."""
    from .. import common as C
    manifest = C.read_json(C.AUDIT / "tool_versions.json")
    manifest_map = manifest if isinstance(manifest, dict) else {}

    cfg_key = "dependency_check" if tool_name == "dependency-check" else tool_name
    raw_path = C.tool(cfg_key, cfg=cfg)
    p = Path(raw_path)

    if tool_name == "apktool":
        if p.is_file():
            try:
                with zipfile.ZipFile(p) as z:
                    if "apktool.properties" in z.namelist():
                        props = z.read("apktool.properties").decode("utf-8", errors="replace")
                        m = re.search(r"^\s*application\.version\s*=\s*(.+?)\s*$", props, re.M)
                        if m and m.group(1):
                            return m.group(1).strip()
            except Exception:
                pass
            try:
                if p.stat().st_size <= 2_000_000:
                    return f"sha256:{C.sha256_file(p)[:16]}"
            except OSError:
                pass
        return str(manifest_map.get("apktool") or "unavailable")

    if tool_name == "jadx":
        lib_dir = p.parent.parent / "lib"
        if lib_dir.is_dir():
            for jar in sorted(lib_dir.glob("jadx-*.jar")):
                m = re.match(r"^jadx-([0-9][A-Za-z0-9._-]*?)(?:-all)?\.jar$", jar.name)
                if m:
                    return m.group(1)
        if p.is_file():
            try:
                if p.stat().st_size <= 2_000_000:
                    return f"sha256:{C.sha256_file(p)[:16]}"
            except OSError:
                pass
        return str(manifest_map.get("jadx") or "unavailable")

    if tool_name in manifest_map:
        return str(manifest_map[tool_name])
    if p.is_file():
        try:
            if p.stat().st_size <= 2_000_000:
                return f"sha256:{C.sha256_file(p)[:16]}"
        except OSError:
            pass
    return "unavailable"


def resolve_tool_versions(
    cfg: Config | dict | None = None,
    *,
    tools: tuple[str, ...] = ("apktool", "jadx"),
) -> dict[str, str]:
    """Return a deterministic mapping of tool names to resolved version strings."""
    return {name: _tool_version_fast(name, cfg=cfg) for name in tools}


def analyzers_venv_bin(bin_name: str, *, require_executable: bool = True) -> str | None:
    """Resolve a bare CLI executable from the optional ``.venv-analyzers/bin`` dir."""
    from .. import common as C
    raw = str(bin_name or "").strip()
    if not raw or "/" in raw or os.sep in raw or (os.altsep and os.altsep in raw):
        return None
    cand = C.ROOT / ".venv-analyzers" / "bin" / raw
    try:
        if cand.is_file() and (not require_executable or os.access(cand, os.X_OK)):
            return str(cand)
    except OSError:
        return None
    return None


def which(bin_name: str) -> str | None:
    import shutil
    return shutil.which(bin_name)


DEFAULT_ANALYZER_CONTAINER_IMAGE = "secaudit-analyzers:latest"
_CONTAINER_IMAGE_RE = None
_CONTAINER_PATH_RE = None

# The only digest shape the sidecar pin accepts: image IDs are sha256 and a
# canonical lowercase form keeps comparisons unambiguous (mirrors the MobSF
# engine pin).
_ANALYZER_DIGEST_RE = None

# Floating-image and digest-pin warnings already emitted in this process, so
# a sidecar resolved once per plugin per scan cannot spam the console.  The
# sets are keyed by the offending value; tests clear them directly.
_FLOATING_IMAGE_WARNED: set[str] = set()
_DIGEST_PROBLEM_WARNED: set[str] = set()


def _is_safe_image_ref(image: str) -> bool:
    import re
    global _CONTAINER_IMAGE_RE
    if _CONTAINER_IMAGE_RE is None:
        _CONTAINER_IMAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$")
    return bool(_CONTAINER_IMAGE_RE.fullmatch(image))


def _validate_container_mount(host_path: Path | str, container_path: str) -> tuple[str, str]:
    import re
    global _CONTAINER_PATH_RE
    if _CONTAINER_PATH_RE is None:
        _CONTAINER_PATH_RE = re.compile(r"^/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)*$")
    raw_host = str(host_path)
    if not raw_host or "\x00" in raw_host or any(ord(ch) < 32 for ch in raw_host):
        raise ValueError(f"invalid container mount host path: {raw_host!r}")
    cpath = str(container_path or "")
    if (
        not cpath
        or "\x00" in cpath
        or ":" in cpath
        or ".." in cpath.split("/")
        or not _CONTAINER_PATH_RE.fullmatch(cpath)
    ):
        raise ValueError(f"invalid container mount destination path: {container_path!r}")
    abs_host = os.path.abspath(raw_host)
    if ":" in abs_host:
        raise ValueError(f"invalid container mount host path containing ':': {abs_host!r}")
    return abs_host, cpath


def analyzer_container_image(cfg: Config | dict | None = None) -> str:
    """Return configured analyzer sidecar image, or empty string when disabled."""
    from .. import common as C
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else {}))
    plugins_sec = c.get("plugins")
    if isinstance(plugins_sec, dict) and "container_image" in plugins_sec:
        raw = plugins_sec.get("container_image")
        if raw is None or isinstance(raw, bool) or not isinstance(raw, str):
            return ""
    else:
        raw = DEFAULT_ANALYZER_CONTAINER_IMAGE
    image = raw.strip()
    if not image or not _is_safe_image_ref(image):
        return ""
    return image


def _analyzer_digest_re():
    global _ANALYZER_DIGEST_RE
    if _ANALYZER_DIGEST_RE is None:
        import re
        _ANALYZER_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
    return _ANALYZER_DIGEST_RE


def _plugins_section(cfg: Config | dict | None) -> dict:
    """The ``plugins`` section as a dict, or {} for any malformed value.

    ``validate_config`` only warns about a wrong-typed section, so every
    read must guard by shape itself instead of assuming the validator
    rejected the file.
    """
    from .. import common as C
    plugins = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else {})).get("plugins")
    return plugins if isinstance(plugins, dict) else {}


def analyzer_container_digest(cfg: Config | dict | None = None) -> str:
    """The ``plugins.container_image_digest`` pin, normalised, or "".

    A bare hex string is accepted and prefixed with ``sha256:``; anything
    that is not ``sha256:<64 lowercase hex digits>`` returns "" — an unusable
    digest is never built into a broken reference
    (:func:`analyzer_container_digest_problem` names that case separately).
    The pin is the *image ID* (``docker image inspect --format {{.Id}}``) of
    the locally built sidecar: the analyzer container is not pulled from a
    registry, so a registry-style RepoDigest cannot pin it.
    """
    plugins_sec = _plugins_section(cfg)
    raw = str(plugins_sec.get("container_image_digest") or "").strip()
    if not raw:
        return ""
    candidate = raw if ":" in raw else f"sha256:{raw}"
    return candidate if _analyzer_digest_re().match(candidate) else ""


def analyzer_container_digest_problem(cfg: Config | dict | None = None) -> str:
    """Why ``plugins.container_image_digest`` is unusable, or "" when unset or valid.

    Distinguishes a malformed value from an unset one so a typo cannot
    suppress the floating-image warning by looking like a pin.
    """
    plugins_sec = _plugins_section(cfg)
    raw = str(plugins_sec.get("container_image_digest") or "").strip()
    if not raw:
        return ""
    candidate = raw if ":" in raw else f"sha256:{raw}"
    if _analyzer_digest_re().match(candidate):
        return ""
    if ":" in raw and not raw.startswith("sha256:"):
        return f"unsupported algorithm ({raw.split(':', 1)[0]}) - only sha256 is supported"
    return "expected sha256:<64 lowercase hex digits>"


def _resolve_analyzer_container(
    cfg: Config | dict | None = None,
) -> tuple[str | None, str | None]:
    """Resolve the sidecar against Docker: ``(image_ref, image_id)`` or ``(None, None)``.

    One ``docker image inspect`` decides availability exactly as before.  On
    top of it, the digest pin is enforced here — the single point every
    container-route consumer goes through — so the pin's verdicts cannot
    diverge between callers:

    * a malformed pin refuses the route with a loud warning (a typo must
      never degrade into a floating image);
    * a well-formed pin that does not match the inspected image ID refuses
      the route with a loud warning (a rebuilt or substituted image can
      never run silently under a stale pin);
    * no pin warns once per process while the *floating* sidecar is
      actually used, naming the config key and the command that prints the
      value to pin.
    """
    from .. import common as C
    image = analyzer_container_image(cfg)
    if not image:
        return None, None
    is_custom = image != DEFAULT_ANALYZER_CONTAINER_IMAGE
    docker_bin = C.which("docker")
    if not docker_bin:
        if is_custom:
            C.warn(f"plugins.container_image={image!r} configured, but 'docker' is not on PATH")
        return None, None

    problem = analyzer_container_digest_problem(cfg)
    if problem:
        raw = str(_plugins_section(cfg).get("container_image_digest") or "").strip()
        if raw not in _DIGEST_PROBLEM_WARNED:
            _DIGEST_PROBLEM_WARNED.add(raw)
            C.warn(f"plugins.container_image_digest={raw!r} is unusable ({problem}) - "
                   "refusing the analyzer container route until the pin is fixed or removed")
        return None, None

    try:
        # The image ID is parsed from stdout, so the capture must stay
        # byte-exact (masking opt-out).
        res = C.run_bounded(
            [docker_bin, "image", "inspect", "--format", "{{.Id}}", image],
            timeout=5,
            redact_output=False,
        )
        if res.timed_out or res.returncode != 0 or not (res.stdout or "").strip():
            if is_custom:
                detail = (res.stderr or res.stdout or "").strip()[:160]
                C.warn(f"plugins.container_image={image!r} unavailable ({detail or 'image not found'})")
            return None, None
        image_id = (res.stdout or "").strip()
    except Exception as exc:
        if is_custom:
            C.warn(f"plugins.container_image={image!r} check failed: {exc}")
        return None, None

    pin = analyzer_container_digest(cfg)
    if pin and not image_id.startswith(pin):
        if image_id not in _FLOATING_IMAGE_WARNED:
            _FLOATING_IMAGE_WARNED.add(image_id)
            C.warn(f"plugins.container_image_digest={pin!r} does not match the installed "
                   f"{image!r} image (id {image_id}) - refusing the analyzer container route; "
                   "rebuild the image and update the pin deliberately")
        return None, None
    if not pin and image not in _FLOATING_IMAGE_WARNED:
        _FLOATING_IMAGE_WARNED.add(image)
        C.warn(f"analyzer sidecar {image!r} is not digest-pinned - set "
               "plugins.container_image_digest to the image ID printed by "
               f"`docker image inspect --format {{{{.Id}}}} {image}` "
               "so a rebuilt image cannot run silently")
    return image, image_id


def has_analyzer_container(cfg: Config | dict | None = None) -> str | None:
    """Return the sidecar image name when Docker is available and the image exists locally.

    A configured digest pin is enforced here: an unusable pin, or one that
    does not match the installed image, refuses the route (None) with a loud
    warning instead of silently running a floating image.
    """
    ref, _image_id = _resolve_analyzer_container(cfg)
    return ref


def analyzer_container_identity(cfg: Config | dict | None = None) -> dict[str, str] | None:
    """Engine-provenance record for a run that went through the sidecar route.

    Returns ``{"analyzer_container": <image ref>, "analyzer_container_id":
    <image ID>}`` when the configured sidecar resolves under Docker (the
    same resolution — and the same digest-pin enforcement —
    :func:`has_analyzer_container` applies), and ``None`` when the route is
    unused or refused.  Adapters merge this into the artefact's
    ``tool_versions`` so the run manifest records the immutable identity of
    the image that actually executed the analyzer.
    """
    ref, image_id = _resolve_analyzer_container(cfg)
    if not ref or not image_id:
        return None
    return {"analyzer_container": ref, "analyzer_container_id": image_id}


def provenance_tool_versions(
    pairs: Iterable[tuple[str, object]] | None,
    container: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build the shallow ``{str: str}`` engine-provenance record an artefact carries.

    The plugin host forwards exactly this shape into ``run_manifest.json``
    (and drops everything else), so adapters build it here once: empty or
    absent engine versions are omitted — an absent key reads as "not
    measured" rather than an empty-string version — non-bool scalars are
    coerced, keys are normalized, and the result is sorted so the record is
    byte-stable across runs.  ``container`` is the mapping
    :func:`analyzer_container_identity` returns for a run that executed
    through the analyzer sidecar; its identity keys ride alongside the
    engine versions.
    """
    out: dict[str, str] = {}
    for key, value in pairs or ():
        k = str(key or "").strip()
        if not k or isinstance(value, bool):
            continue
        text = str(value).strip() if value is not None else ""
        if text:
            out[k] = text
    for k, v in (container or {}).items():
        ks, vs = str(k or "").strip(), str(v or "").strip()
        if ks and vs:
            out[ks] = vs
    return {k: out[k] for k in sorted(out)}


def docker_analyzer_run_cmd(
    image: str,
    tool_cmd: list[str] | tuple[str, ...],
    *,
    mounts: tuple[tuple[Path | str, str], ...] = (),
    env: dict[str, str] | None = None,
    container_name: str | None = None,
) -> list[str]:
    """Build an offline, read-only, hardened ``docker run`` argv for a system-wide analyzer CLI."""
    from .. import common as C
    docker_bin = C.which("docker") or "docker"
    cmd: list[str] = [
        docker_bin,
        "run",
        "--rm",
        "--init",
        "--network=none",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--security-opt",
        "label=disable",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--pids-limit=64",
    ]
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
    if container_name:
        cmd.extend(["--name", container_name])
    for host_path, container_path in mounts:
        abs_host, safe_cpath = _validate_container_mount(host_path, container_path)
        cmd.extend(["-v", f"{abs_host}:{safe_cpath}:ro"])
    if env:
        for k, v in sorted(env.items()):
            if k in (
                "SYFT_CHECK_FOR_APP_UPDATE",
                "DO_NOT_TRACK",
                "OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY",
            ):
                cmd.extend(["-e", f"{k}={v}"])
    cmd.append(image)
    cmd.extend(list(tool_cmd))
    return cmd


def docker_rm_force(container_name: str) -> None:
    """Best-effort cleanup for a timed-out or overflowed analyzer sidecar container."""
    from .. import common as C
    if not container_name:
        return
    docker_bin = C.which("docker")
    if not docker_bin:
        return
    try:
        C.run_bounded(
            [docker_bin, "rm", "-f", container_name],
            timeout=5,
        )
    except Exception:
        pass
