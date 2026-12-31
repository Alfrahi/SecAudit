"""OSV (Open Source Vulnerabilities) client and dependency identity extraction.

Extracts component coordinates from bundled JARs/AARs (`META-INF/maven/*/*/pom.properties`
and `META-INF/*.version`), APK root `META-INF/*.version` / `pom.properties` markers,
and bounded native `.so` version banners / ELF `DT_SONAME` headers.

Can query either a configured offline OSV JSON vulnerability database (``offline_db_path``)
with zero network access, or the opt-in OSV batch API (``https://api.osv.dev/v1/querybatch``,
``sca.osv.enabled: false`` by default to preserve the offline-first posture).
"""
from __future__ import annotations

import hashlib
import io
import json
import math
import os
import re
import stat
import time
import urllib.parse
import zipfile
import zlib
from pathlib import Path

from . import common as C
from . import native as N
from . import versioning as VER

DEFAULT_OSV_URL = "https://api.osv.dev/v1/querybatch"
DEFAULT_TIMEOUT_SEC = 10
DEFAULT_MAX_BYTES = 5 * 1024 * 1024
DEFAULT_MAX_DETAILS = 50
MAX_POM_ENTRY_SIZE = 1024 * 1024
MAX_CLASSES_JAR_SIZE = 25 * 1024 * 1024
MAX_VERSION_ENTRY_SIZE = 4096
MAX_VERSION_FILES = 512
MAX_APK_POM_FILES = 512
MAX_APK_NATIVE_LIBS = 128
MAX_NATIVE_SO_BYTES = 16 * 1024 * 1024
MAX_APK_NATIVE_TOTAL_BYTES = 64 * 1024 * 1024
MAX_OFFLINE_DB_BYTES = 256 * 1024 * 1024
MAX_OFFLINE_DB_ENTRY_BYTES = 16 * 1024 * 1024
MAX_OFFLINE_DB_FILES = 100_000

_MAVEN_COORD_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$")
_VERSION_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+\-_]{0,127}$")
_IGNORED_VERSIONS = frozenset({"unspecified", "null", "none", "unknown", "n/a", "na"})

# Map non-canonical DEX-fingerprint coordinates to authoritative Maven coordinates when matching advisories.
MAVEN_COORDINATE_ALIASES: dict[tuple[str, str], tuple[str, str]] = {
    ("com.squareup.okhttp3", "okhttp3"): ("com.squareup.okhttp3", "okhttp"),
}


def maven_lookup_names(group: str, artifact: str) -> list[tuple[str, str]]:
    """Every Maven ``(group, artifact)`` an advisory match must consider.

    Returns the dependency's own coordinates plus every alias-linked name in
    both directions: a DEX fingerprint may report the non-canonical artifact
    (``okhttp3``) while advisories are published under the canonical one
    (``okhttp``), and vice versa.  The online query builder and the offline
    database matcher both consume this one helper, so the two paths can never
    disagree about which coordinates are looked up.
    """
    names = [(str(group), str(artifact))]
    alias = MAVEN_COORDINATE_ALIASES.get((str(group), str(artifact)))
    if alias and alias not in names:
        names.append(alias)
    for orig, canon in MAVEN_COORDINATE_ALIASES.items():
        if (str(group), str(artifact)) == canon and orig not in names:
            names.append(orig)
    return names

_NATIVE_BANNER_CHUNK_BYTES = 1024 * 1024
_NATIVE_BANNER_OVERLAP = 256

_NATIVE_SIGNATURES: tuple[dict, ...] = (
    {
        "artifact": "boringssl",
        "patterns": (
            re.compile(rb"\bBoringSSL(?:[/\s]+([0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]+\.[0-9]+\.[0-9]+))?\b"),
        ),
        "sonames": (),
    },
    {
        "artifact": "openssl",
        "patterns": (
            re.compile(rb"\bOpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[a-z0-9.\-]{0,16})"),
        ),
        "sonames": ("libssl.so", "libcrypto.so"),
    },
    {
        "artifact": "sqlcipher",
        "patterns": (
            re.compile(rb"\bSQLCipher(?:\s+version)?\s+([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\b"),
            re.compile(rb"\bsqlcipher[_/-]([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\b"),
        ),
        "sonames": ("libsqlcipher.so",),
    },
    {
        "artifact": "sqlite",
        "patterns": (
            re.compile(rb"\bSQLite(?:\s+(?:version|library))?\s+([34]\.[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)\b"),
            re.compile(rb"\bsqlite(?:3)?[_/-]([34]\.[0-9]{1,2}\.[0-9]{1,2}(?:\.[0-9]{1,2})?)\b"),
        ),
        "sonames": ("libsqlite3.so", "libsqliteX.so", "libsqlite.so"),
    },
    {
        "artifact": "libpng",
        "patterns": (
            re.compile(rb"\blibpng\s+(?:version\s+)?([0-9]+\.[0-9]+\.[0-9]+[a-z0-9.\-]{0,12})"),
            re.compile(rb"\blibpng[-/]([0-9]+\.[0-9]+\.[0-9]+)\b"),
        ),
        "sonames": ("libpng16.so", "libpng15.so", "libpng12.so", "libpng.so"),
    },
    {
        "artifact": "curl",
        "patterns": (
            re.compile(rb"\blibcurl/([0-9]+\.[0-9]+\.[0-9]+[-_.a-zA-Z0-9]{0,12})"),
        ),
        "sonames": ("libcurl.so",),
    },
    {
        "artifact": "ffmpeg",
        "patterns": (
            re.compile(rb"\bFFmpeg\s+(?:version\s+)?(?:[nNvV])?([0-9]+\.[0-9]+(?:\.[0-9]+)?[-_.a-zA-Z0-9]{0,16})"),
            re.compile(rb"\blibav(?:codec|format|util|filter|device|swscale|swresample)\s+(?:version\s+)?([0-9]+\.[0-9]+\.[0-9]+)\b"),
        ),
        "sonames": ("libffmpeg.so", "libavcodec.so", "libavformat.so", "libavutil.so", "libswscale.so", "libswresample.so"),
    },
    {
        "artifact": "zlib",
        "patterns": (
            re.compile(rb"\b(?:deflate|inflate)\s+([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\s+Copyright\b"),
            re.compile(rb"\bzlib(?:/|\s+version\s+|\s+)([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\b"),
        ),
        "sonames": ("libz.so", "libzlib.so"),
    },
    {
        "artifact": "libwebp",
        "patterns": (
            re.compile(rb"\blibwebp(?:\s+version)?[-/\s]+([0-9]+\.[0-9]+\.[0-9]+)\b"),
        ),
        "sonames": ("libwebp.so", "libwebpdemux.so", "libwebpmux.so"),
    },
    {
        "artifact": "libjpeg-turbo",
        "patterns": (
            re.compile(rb"\blibjpeg-turbo(?:\s+version)?[-/\s]+([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)"),
        ),
        "sonames": ("libturbojpeg.so", "libjpeg.so"),
    },
    {
        "artifact": "expat",
        "patterns": (
            re.compile(rb"\bexpat_([0-9]+\.[0-9]+\.[0-9]+)\b"),
        ),
        "sonames": ("libexpat.so",),
    },
    {
        "artifact": "libxml2",
        "patterns": (
            re.compile(rb"\blibxml2(?:\s+version)?[-/\s]+([0-9]+\.[0-9]+\.[0-9]+)\b"),
        ),
        "sonames": ("libxml2.so",),
    },
)

_PURL_ECOSYSTEM_MAP: dict[str, str] = {
    "maven": "Maven",
    "npm": "npm",
    "pypi": "PyPI",
    "golang": "Go",
    "cargo": "crates.io",
    "cocoapods": "CocoaPods",
    "pub": "Pub",
    "nuget": "NuGet",
    "rubygems": "RubyGems",
    "generic": "Generic",
}

_GENERIC_ECOSYSTEMS = frozenset({"generic", "oss-fuzz", "c/c++", "linux", "android", ""})


def sha1_file(path: Path) -> str:
    """Compute the SHA-1 digest of a file in lowercase hex (for package/OSV lookup, not cryptographic security)."""
    h = hashlib.sha1(usedforsecurity=False)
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


def _is_valid_coord(val: str | None) -> bool:
    """Return True if val is a well-formed Maven groupId or artifactId token."""
    return bool(val and ".." not in val and _MAVEN_COORD_RE.match(val))


def parse_meta_inf_version_name(entry_name: str) -> tuple[str, str] | None:
    """Parse ``META-INF/<group>_<artifact>.version`` into ``(group, artifact)``.

    Returns ``None`` for nested paths, traversal sequences, or non-coordinate stems.
    """
    norm = (entry_name or "").replace("\\", "/").lstrip("./")
    if not norm.startswith("META-INF/") or not norm.lower().endswith(".version"):
        return None
    rel = norm[len("META-INF/"):]
    if not rel or "/" in rel or ".." in rel:
        return None
    stem = rel[:-len(".version")]
    if "_" not in stem:
        return None

    last_dot = stem.rfind(".")
    split_idx = stem.find("_", last_dot + 1) if last_dot > 0 else -1
    if split_idx <= 0:
        split_idx = stem.find("_")
    if split_idx <= 0:
        return None

    group = stem[:split_idx]
    artifact = stem[split_idx + 1:]
    if not (_is_valid_coord(group) and _is_valid_coord(artifact)):
        return None
    return group, artifact


def _parse_version_text(raw: bytes) -> str | None:
    """Decode and validate a plain-text version string from ``META-INF/*.version``."""
    text = raw.decode("utf-8", errors="replace").lstrip("\ufeff").strip()
    if not text or "\n" in text or "\r" in text:
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        text = lines[0] if len(lines) == 1 else ""
    if not text or text.lower() in _IGNORED_VERSIONS:
        return None
    if not _VERSION_VALUE_RE.match(text):
        return None
    return text


def _read_zip_entry_bounded(z: zipfile.ZipFile, zinfo: zipfile.ZipInfo, max_bytes: int) -> bytes | None:
    """Read a zip entry up to ``max_bytes``, rejecting symlinks and zip-bomb overflows."""
    if zinfo.is_dir():
        return None
    if stat.S_ISLNK(zinfo.external_attr >> 16):
        return None
    norm = zinfo.filename.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        return None
    chunks: list[bytes] = []
    total = 0
    try:
        with z.open(zinfo, "r") as fp:
            while True:
                buf = fp.read(min(65536, max_bytes + 1 - total))
                if not buf:
                    break
                chunks.append(buf)
                total += len(buf)
                if total > max_bytes:
                    return None
    except Exception:
        return None
    return b"".join(chunks)


def _extract_maven_from_zip(
    z: zipfile.ZipFile,
    *,
    allow_version_files: bool = True,
) -> tuple[str | None, str | None, str | None]:
    """Read Maven coordinates from ``pom.properties`` or ``META-INF/*.version`` inside an archive."""
    names = z.namelist()
    pom_entries = sorted(
        n for n in names if n.startswith("META-INF/maven/") and n.endswith("pom.properties")
    )
    for entry_name in pom_entries:
        raw = _read_zip_entry_bounded(z, z.getinfo(entry_name), MAX_POM_ENTRY_SIZE)
        if raw is None:
            continue
        content = raw[:65536].decode("utf-8", errors="replace")
        g, a, v = _read_pom_properties(content)
        if g and a:
            return g, a, v

    if allow_version_files:
        ver_entries = sorted(n for n in names if parse_meta_inf_version_name(n) is not None)
        for entry_name in ver_entries:
            parsed = parse_meta_inf_version_name(entry_name)
            if parsed is None:
                continue
            raw = _read_zip_entry_bounded(z, z.getinfo(entry_name), MAX_VERSION_ENTRY_SIZE)
            if raw is None:
                continue
            ver = _parse_version_text(raw)
            if ver:
                return parsed[0], parsed[1], ver

    return None, None, None


def _soname_matches(soname: str, prefix: str) -> bool:
    """Match an ELF DT_SONAME against an upstream shared library prefix."""
    if not soname:
        return False
    base = Path(soname).name.lower()
    pref = prefix.lower()
    return base == pref or base.startswith(pref + ".")


def _scan_native_banners(data: bytes) -> dict[str, str]:
    """Scan bounded raw bytes for known C/C++ native library version banners."""
    found: dict[str, str] = {}
    for sig in _NATIVE_SIGNATURES:
        art = str(sig["artifact"])
        for pat in sig["patterns"]:
            m = pat.search(data)
            if not m:
                continue
            ver = ""
            if m.lastindex and m.group(1):
                ver = m.group(1).decode("ascii", errors="ignore").strip().rstrip(".-_")
                if ver in ("0.0.0", "0.0"):
                    ver = ""
            # Prefer a versioned match over an unversioned marker if we encounter one later.
            if art not in found or (ver and not found[art]):
                found[art] = ver
            if ver:
                break
    # BoringSSL embeds OpenSSL 1.1.0 compatibility constants; do not double-count as OpenSSL.
    if "boringssl" in found and "openssl" in found and found["openssl"].startswith("1.1.0"):
        found.pop("openssl", None)
    return found


def _scan_native_file_banners(path: Path, max_bytes: int = MAX_NATIVE_SO_BYTES) -> dict[str, str]:
    """Stream-scan a native ``.so`` on disk up to ``max_bytes`` with overlap."""
    combined: dict[str, str] = {}
    total = 0
    tail = b""
    try:
        with path.open("rb") as fp:
            while total < max_bytes:
                to_read = min(_NATIVE_BANNER_CHUNK_BYTES, max_bytes - total)
                chunk = fp.read(to_read)
                if not chunk:
                    break
                total += len(chunk)
                window = tail + chunk
                hits = _scan_native_banners(window)
                for art, ver in hits.items():
                    if art not in combined or (ver and not combined[art]):
                        combined[art] = ver
                if "boringssl" in combined and "openssl" in combined and combined["openssl"].startswith("1.1.0"):
                    combined.pop("openssl", None)
                tail = window[-_NATIVE_BANNER_OVERLAP:] if len(window) >= _NATIVE_BANNER_OVERLAP else window
    except OSError:
        return {}
    return combined


def extract_native_identities_from_bytes(
    data: bytes,
    *,
    file_name: str = "",
    soname: str = "",
    sha1: str = "",
    include_multi: bool = True,
) -> list[dict]:
    """Identify bundled open-source C/C++ components from native binary bytes and ``DT_SONAME``.

    Returns generic purl dependency records (``pkg:generic/<artifact>@<version>`` or
    unversioned ``pkg:generic/<artifact>`` when only ``DT_SONAME`` matches). Unrecognized
    proprietary ``.so`` binaries return an empty list.
    """
    eff_soname = soname
    if not eff_soname and len(data) >= 52 and data[:4] == b"\x7fELF":
        info = N.parse_elf_bytes(data, path=Path(file_name or "<native.so>"))
        if info is not None:
            eff_soname = info.soname

    banners = _scan_native_banners(data)
    return _build_native_records(
        banners,
        file_name=file_name,
        soname=eff_soname,
        sha1=sha1,
        include_multi=include_multi,
    )


def _build_native_records(
    banners: dict[str, str],
    *,
    file_name: str,
    soname: str = "",
    sha1: str = "",
    include_multi: bool = True,
) -> list[dict]:
    """Construct canonical native dependency records from detected banners and ``DT_SONAME``."""
    matched: list[tuple[str, str, str]] = []
    seen_art: set[str] = set()

    # Check if DT_SONAME directly identifies a known upstream shared library.
    soname_art = ""
    if soname:
        for sig in _NATIVE_SIGNATURES:
            if any(_soname_matches(soname, p) for p in sig["sonames"]):
                soname_art = str(sig["artifact"])
                break

    for sig in _NATIVE_SIGNATURES:
        art = str(sig["artifact"])
        if art in banners:
            seen_art.add(art)
            ver = banners[art] or None
            matched.append((art, ver or "", "banner"))

    if soname_art and soname_art not in seen_art:
        # Never treat ELF ABI SONAME integers (.4, .16) as upstream library patch versions.
        if not (soname_art == "openssl" and "boringssl" in seen_art):
            matched.append((soname_art, "", "soname"))

    if not matched:
        return []

    if soname_art:
        # Order SONAME's own library first so single-identity callers pick the primary SONAME target.
        matched.sort(key=lambda item: (0 if item[0] == soname_art else 1))

    if not include_multi:
        matched = matched[:1]

    records: list[dict] = []
    for art, ver, how in matched:
        purl = f"pkg:generic/{art}@{ver}" if ver else f"pkg:generic/{art}"
        rec: dict = {
            "fileName": file_name or Path(soname or art).name,
            "group": None,
            "artifact": art,
            "version": ver or None,
            "sha1": sha1,
            "identifiers": [purl],
            "source": "native-binary",
            # Component-identity confidence, deliberately separate from any
            # vulnerability confidence: a version banner or DT_SONAME is a
            # self-reported heuristic, never machine-written build metadata.
            # Only a banner that states a version reaches "likely"; an
            # unversioned banner or a bare SONAME stays "potential".
            "identity": {
                "basis": how,
                "versioned": bool(ver),
                "confidence": "likely" if (how == "banner" and ver) else "potential",
                "heuristic": True,
            },
        }
        if soname:
            rec["soname"] = soname
        if how == "soname" and not ver and soname:
            rec["note"] = f"Identified via ELF DT_SONAME {soname} (exact version unavailable)"
        records.append(rec)
    return records


def extract_identity(path: Path) -> dict:
    """Extract identity metadata and SHA-1 checksum from a bundled library.

    For ``.jar`` and ``.aar`` files, reads Maven coordinates from
    ``META-INF/maven/*/*/pom.properties`` or falls back to ``META-INF/*.version``
    (including nested ``classes.jar`` inside ``.aar``).
    For ``.apk`` files, falls back to root ``META-INF/*.version`` or ``pom.properties``.
    For native ``.so`` files, computes SHA-1 and inspects ELF ``DT_SONAME`` and
    bounded embedded version banners (returning the primary library match under
    this single-dict contract; callers needing all statically co-bundled native
    libraries should call ``extract_native_identities_from_bytes()`` or
    ``extract_apk_identities()``), leaving unrecognized ``.so`` files with
    checksum only.
    """
    path = Path(path)
    file_name = path.name
    sha1 = sha1_file(path)
    group, artifact, version = None, None, None
    source: str | None = None
    soname = ""
    identifiers: list[str] = []

    lower_name = file_name.lower()
    if lower_name.endswith((".jar", ".aar", ".apk")):
        try:
            with zipfile.ZipFile(path) as z:
                group, artifact, version = _extract_maven_from_zip(z, allow_version_files=True)
                if not (group and artifact) and lower_name.endswith(".aar") and "classes.jar" in z.namelist():
                    classes_data = _read_zip_entry_bounded(z, z.getinfo("classes.jar"), MAX_CLASSES_JAR_SIZE)
                    if classes_data is not None:
                        with zipfile.ZipFile(io.BytesIO(classes_data)) as cz:
                            group, artifact, version = _extract_maven_from_zip(cz, allow_version_files=True)
        except Exception:
            pass
    elif lower_name.endswith(".so"):
        elf_info = N.parse_elf(path, max_bytes=N.NATIVE_MAX_BYTES)
        soname = elf_info.soname if elf_info is not None else ""
        banners = _scan_native_file_banners(path, max_bytes=MAX_NATIVE_SO_BYTES)
        native_recs = _build_native_records(
            banners,
            file_name=file_name,
            soname=soname,
            sha1=sha1,
            include_multi=False,
        )
        if native_recs:
            return native_recs[0]

    if group and artifact:
        if version:
            identifiers.append(f"pkg:maven/{group}/{artifact}@{version}")
        else:
            identifiers.append(f"pkg:maven/{group}/{artifact}")

    out: dict = {
        "fileName": file_name,
        "group": group,
        "artifact": artifact,
        "version": version,
        "sha1": sha1,
        "identifiers": identifiers,
    }
    if source:
        out["source"] = source
    return out


def extract_apk_identities(
    apk_path: Path,
    *,
    include_native: bool = True,
    max_version_files: int = MAX_VERSION_FILES,
    max_pom_files: int = MAX_APK_POM_FILES,
    max_native_files: int = MAX_APK_NATIVE_LIBS,
) -> list[dict]:
    """Extract bundled component identities directly from an APK archive.

    Reads:
    1. ``META-INF/<group>_<artifact>.version`` markers written by AGP/Gradle;
    2. Root ``META-INF/maven/*/*/pom.properties`` entries when present;
    3. Bounded embedded version banners / ELF ``DT_SONAME`` from ``lib/<abi>/*.so``.
    All archive reads are strictly bounded against symlinks and zip bombs.
    """
    apk_path = Path(apk_path)
    if not apk_path.is_file():
        return []

    deps: list[dict] = []
    try:
        with zipfile.ZipFile(apk_path) as z:
            infolist = z.infolist()
            ver_entries = sorted(
                (zi for zi in infolist if parse_meta_inf_version_name(zi.filename) is not None),
                key=lambda zi: zi.filename,
            )
            for zi in ver_entries[:max_version_files]:
                parsed = parse_meta_inf_version_name(zi.filename)
                if parsed is None:
                    continue
                raw = _read_zip_entry_bounded(z, zi, MAX_VERSION_ENTRY_SIZE)
                if raw is None:
                    continue
                ver = _parse_version_text(raw)
                if not ver:
                    continue
                group, artifact = parsed
                deps.append({
                    "fileName": zi.filename,
                    "group": group,
                    "artifact": artifact,
                    "version": ver,
                    "sha1": "",
                    "identifiers": [f"pkg:maven/{group}/{artifact}@{ver}"],
                    "source": "meta-inf-version",
                })

            pom_entries = sorted(
                (
                    zi for zi in infolist
                    if zi.filename.startswith("META-INF/maven/") and zi.filename.endswith("pom.properties")
                ),
                key=lambda zi: zi.filename,
            )
            for zi in pom_entries[:max_pom_files]:
                raw = _read_zip_entry_bounded(z, zi, MAX_POM_ENTRY_SIZE)
                if raw is None:
                    continue
                content = raw[:65536].decode("utf-8", errors="replace")
                g, a, v = _read_pom_properties(content)
                if not (g and a and _is_valid_coord(g) and _is_valid_coord(a)):
                    continue
                purl = f"pkg:maven/{g}/{a}@{v}" if v else f"pkg:maven/{g}/{a}"
                deps.append({
                    "fileName": zi.filename,
                    "group": g,
                    "artifact": a,
                    "version": v,
                    "sha1": "",
                    "identifiers": [purl],
                    "source": "apk-maven-pom",
                })

            if include_native:
                native_entries = sorted(
                    (
                        zi for zi in infolist
                        if zi.filename.startswith("lib/") and zi.filename.lower().endswith(".so")
                    ),
                    key=lambda zi: zi.filename,
                )
                native_total = 0
                for zi in native_entries[:max_native_files]:
                    if native_total >= MAX_APK_NATIVE_TOTAL_BYTES:
                        break
                    remaining = MAX_APK_NATIVE_TOTAL_BYTES - native_total
                    per_cap = min(MAX_NATIVE_SO_BYTES, remaining)
                    if per_cap <= 52:
                        break
                    raw = _read_zip_entry_bounded(z, zi, per_cap)
                    if raw is None:
                        continue
                    native_total += len(raw)
                    try:
                        sha1 = hashlib.sha1(raw, usedforsecurity=False).hexdigest().lower()
                        matched = extract_native_identities_from_bytes(
                            raw,
                            file_name=zi.filename,
                            sha1=sha1,
                            include_multi=True,
                        )
                    except Exception as exc:
                        C.warn(f"Native identity scan skipped {zi.filename}: {exc}")
                        continue
                    parts = zi.filename.split("/")
                    abi = parts[1] if len(parts) >= 3 else ""
                    for rec in matched:
                        if abi:
                            rec["abi"] = abi
                        deps.append(rec)
    except Exception as exc:
        C.warn(f"APK identity scan failed for {apk_path.name}: {exc}")

    return deps


def build_queries(dependencies: list[dict]) -> tuple[list[dict], list[dict]]:
    """Build OSV querybatch payloads for given dependencies.

    Only dependencies with valid Maven ecosystem coordinates (group, artifact,
    version) produce query items. OSV querybatch schema does not accept raw
    file checksum queries.  Coordinate aliases are expanded exactly as the
    offline database matcher expands them (one query per alias-linked name),
    so an online lookup can never miss an advisory the offline path finds
    under a different spelling of the same coordinate.  A dependency with
    several lookup names appears once per query in ``matching_dependencies``
    to keep the results list index-aligned; duplicate advisories collapse
    later in :func:`parse_osv_results`.
    Returns a tuple of (queries, matching_dependencies).
    """
    queries: list[dict] = []
    query_deps: list[dict] = []

    for dep in dependencies:
        group = dep.get("group")
        artifact = dep.get("artifact")
        version = dep.get("version")

        if group and artifact and version:
            for g, a in maven_lookup_names(str(group), str(artifact)):
                queries.append({
                    "package": {
                        "ecosystem": "Maven",
                        "name": f"{g}:{a}",
                    },
                    "version": str(version),
                })
                query_deps.append(dep)

    return queries, query_deps


def parse_cvss_vector(vector: str) -> float | None:
    """Calculate a CVSS Base Score from a 3.0/3.1 or 4.0 vector string.

    The computation lives in :mod:`lib.versioning` (shared with the
    OSV-Scanner adapter); a vector that parses under neither specification
    yields ``None`` so callers fall back to advisory-level severity text.
    """
    if isinstance(vector, str) and vector.startswith("CVSS:4.0"):
        return VER.parse_cvss4_vector(vector)
    return VER.parse_cvss_vector(vector)


def parse_osv_severity_entry(score_val: object) -> float | None:
    """Extract a finite, in-range CVSS score from one OSV ``severity`` entry.

    Numeric scores are finite- and range-validated (the non-finite
    ``nan``/``inf`` families and out-of-range numbers are not valid CVSS
    scores and must never reach a report); vector strings are parsed for
    CVSS 3.x and 4.0.  Anything unusable returns ``None`` so the caller can
    fall back to the next severity entry.
    """
    if isinstance(score_val, bool):
        return None
    if isinstance(score_val, (int, float)):
        num = float(score_val)
        return num if math.isfinite(num) and 0.0 <= num <= 10.0 else None
    if not isinstance(score_val, str):
        return None
    text = score_val.strip()
    if not text:
        return None
    if text.upper().startswith("CVSS:"):
        return parse_cvss_vector(text)
    if "_" in text:
        # float() accepts Python's underscore separators ("1_0" -> 10.0);
        # such spellings are not numeric feed data.
        return None
    try:
        num = float(text)
    except ValueError:
        return None
    return num if math.isfinite(num) and 0.0 <= num <= 10.0 else None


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
    last_err: Exception | None = None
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
    raw_results = data.get("results")
    # A mutated or hostile response can put any JSON type in "results" or
    # "vulns"; only real lists are iterable, anything else degrades to empty.
    results = raw_results if isinstance(raw_results, list) else []
    findings: list[dict] = []
    seen = set()
    details_map = details_map or {}

    for i, res in enumerate(results):
        if not isinstance(res, dict):
            continue
        raw_vulns = res.get("vulns")
        vulns = raw_vulns if isinstance(raw_vulns, list) else []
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

            raw_aliases = full_v.get("aliases")
            aliases = [
                str(a).strip() for a in (raw_aliases if isinstance(raw_aliases, list) else [])
                if str(a).strip()
            ]
            if vuln_id not in aliases:
                aliases.append(vuln_id)

            if vuln_id.upper().startswith("CVE-"):
                cve = vuln_id
            else:
                cve = next((a for a in aliases if a.upper().startswith("CVE-")), vuln_id)

            db_spec = full_v.get("database_specific") or {}
            db_sev = db_spec.get("severity") if isinstance(db_spec, dict) else None
            sev = None
            notes: list[str] = []
            cvss_score = None

            # Component-identity confidence feeds vulnerability confidence: a
            # dependency identified only by a native version banner or ELF
            # SONAME is a heuristic match, so an advisory matched through it
            # can never read as confirmed on its own.  Vendor forks and
            # backported patches are invisible to the self-reported version,
            # so the finding asks for review instead of asserting a proven
            # vulnerable (or proven patched) build.
            identity_meta = dep.get("identity") if isinstance(dep, dict) else None
            if not isinstance(identity_meta, dict):
                identity_meta = {}
            identity_basis = str(identity_meta.get("basis") or "")
            identity_confidence = str(identity_meta.get("confidence") or "")
            confidence = "confirmed"
            if identity_basis:
                confidence = (
                    identity_confidence
                    if identity_confidence in ("likely", "potential") else "likely"
                )
                notes.append(
                    "Component identified from the native "
                    f"{identity_basis.replace('_', ' ')} (heuristic): vendor forks "
                    "and backported patches cannot be distinguished from the "
                    "reported upstream version; review the bundled build before "
                    "treating this advisory as confirmed"
                )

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
                        cvss_score = parse_osv_severity_entry(s_item.get("score"))
                        if cvss_score is not None:
                            break

            if sev is None:
                if cvss_score is not None:
                    sev = ("critical" if cvss_score >= 9.0 else
                           "high" if cvss_score >= 7.0 else
                           "medium" if cvss_score >= 4.0 else "low")
                else:
                    sev = "medium"
                    notes.append(
                        "Severity defaulted to medium "
                        "(no CVSS/database severity provided by OSV)"
                    )

            summary = str(full_v.get("summary") or full_v.get("details") or "").strip()
            evidence = f"{vuln_id}: {summary[:300]}".strip()
            snippet = f"{dep_name} {version}".strip() if version else dep_name
            title = f"{cve} in {dep_name}"

            raw_refs = full_v.get("references")
            refs_raw = raw_refs if isinstance(raw_refs, list) else []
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
                "confidence": confidence,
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
            if identity_basis:
                finding["identity_basis"] = identity_basis
                finding["identity_confidence"] = confidence
            if notes:
                finding["note"] = "; ".join(notes)
            findings.append(finding)

    return findings


def _parse_version_key(ver: str) -> tuple:
    """Convert a Maven/SemVer/OpenSSL version string into a sortable tuple key.

    Thin seam over :func:`lib.versioning.parse_version_key` (shared with the
    OSV-Scanner adapter): distinguishes dash-separated pre-release qualifiers
    (``1.0.0-alpha01 < 1.0.0``) from OpenSSL-style patch letters attached to
    digits (``1.1.1 < 1.1.1a < 1.1.1w``).
    """
    return VER.parse_version_key(ver)


def _compare_versions(a: str, b: str) -> int:
    """Compare two version strings: return -1 if a < b, 0 if equal, 1 if a > b."""
    return VER.compare_versions(a, b)


def _version_in_range(version: str, rng: dict) -> bool:
    """Evaluate an OSV ECOSYSTEM/SEMVER range object against a version string.

    SEMVER ranges order with strict SemVer 2.0.0 semantics (the OSV schema
    requires it); ECOSYSTEM ranges keep the hybrid Maven/OpenSSL ordering.
    """
    rtype = str(rng.get("type") or "").upper()
    if rtype not in ("ECOSYSTEM", "SEMVER"):
        return False
    scheme = "semver" if rtype == "SEMVER" else "maven"

    def _cmp(a: str, b: str) -> int:
        return VER.compare_versions(a, b, scheme=scheme)

    events = rng.get("events") or []
    if not isinstance(events, list):
        return False

    matched = False
    active_intro: str | None = None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        if "introduced" in ev:
            intro = str(ev["introduced"]).strip()
            if intro == "0" or (intro and _cmp(version, intro) >= 0):
                active_intro = intro
                matched = True
        if "fixed" in ev and active_intro is not None:
            fixed = str(ev["fixed"]).strip()
            if fixed and _cmp(version, fixed) >= 0:
                matched = False
                active_intro = None
        if "last_affected" in ev and active_intro is not None:
            last_aff = str(ev["last_affected"]).strip()
            if last_aff and _cmp(version, last_aff) > 0:
                matched = False
                active_intro = None
        if "limit" in ev and active_intro is not None:
            limit = str(ev["limit"]).strip()
            if limit and limit != "*" and _cmp(version, limit) >= 0:
                matched = False
                active_intro = None
    return matched


def _dep_offline_targets(dep: dict) -> tuple[str | None, set[tuple[str, str]], set[str]]:
    """Build offline lookup keys for a dependency: ``(version, {(eco_l, name_l)}, {base_purl_l})``."""
    ver = str(dep.get("version") or "").strip() or None
    eco_names: set[tuple[str, str]] = set()
    base_purls: set[str] = set()

    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    if group and artifact:
        for g, a in maven_lookup_names(group, artifact):
            eco_names.add(("maven", f"{g}:{a}".lower()))
    elif artifact:
        for eco in _GENERIC_ECOSYSTEMS:
            if eco:
                eco_names.add((eco, artifact.lower()))

    for raw_ident in dep.get("identifiers") or []:
        ident = str(raw_ident or "").strip()
        if not ident.startswith("pkg:"):
            continue
        base_purl = ident.split("?", 1)[0].split("#", 1)[0]
        if "@" in base_purl[4:]:
            base_part, ident_ver = base_purl.rsplit("@", 1)
            if not ver and ident_ver:
                ver = urllib.parse.unquote(ident_ver).strip()
        else:
            base_part = base_purl
        base_purls.add(base_part.lower())

        rest = base_part[4:]
        if "/" in rest:
            ptype, path_part = rest.split("/", 1)
            ptype_l = ptype.lower()
            path_part = urllib.parse.unquote(path_part)
            if ptype_l == "maven" and "/" in path_part:
                mg, ma = path_part.split("/", 1)
                eco_names.add(("maven", f"{mg}:{ma}".lower()))
            elif ptype_l == "generic":
                pkg_name = path_part.split("/")[-1].lower()
                for eco in _GENERIC_ECOSYSTEMS:
                    if eco:
                        eco_names.add((eco, pkg_name))
            elif ptype_l in _PURL_ECOSYSTEM_MAP:
                eco_names.add((_PURL_ECOSYSTEM_MAP[ptype_l].lower(), path_part.lower()))

    return ver, eco_names, base_purls


def _iter_advisories_from_obj(obj: object):
    """Yield individual OSV advisory dicts from a parsed JSON document or wrapper."""
    if isinstance(obj, dict):
        if "id" in obj and isinstance(obj.get("affected"), list):
            yield obj
            return
        for key in ("vulns", "advisories", "results", "records"):
            sub = obj.get(key)
            if isinstance(sub, list):
                for item in sub:
                    yield from _iter_advisories_from_obj(item)
                return
        for val in obj.values():
            if isinstance(val, list):
                for item in val:
                    yield from _iter_advisories_from_obj(item)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_advisories_from_obj(item)


def _affected_matches_target(
    aff: dict,
    eco_names: set[tuple[str, str]],
    base_purls: set[str],
) -> bool:
    """Return True if an OSV ``affected`` item refers to one of a dependency's identifiers."""
    pkg = aff.get("package")
    if not isinstance(pkg, dict):
        return False
    pkg_purl = str(pkg.get("purl") or "").strip().split("?", 1)[0].split("#", 1)[0]
    if pkg_purl:
        base_pkg_purl = pkg_purl.rsplit("@", 1)[0] if "@" in pkg_purl[4:] else pkg_purl
        if base_pkg_purl.lower() in base_purls:
            return True
    eco = str(pkg.get("ecosystem") or "").strip().lower()
    name = str(pkg.get("name") or "").strip().lower()
    if (eco, name) in eco_names:
        return True
    # Support advisories written with Android/C/Generic names matching pkg:generic/<name>.
    if eco in _GENERIC_ECOSYSTEMS and name and any(e in _GENERIC_ECOSYSTEMS and n == name for e, n in eco_names):
        return True
    return False


def _advisory_matches_dep(
    record: dict,
    dep_ver: str,
    eco_names: set[tuple[str, str]],
    base_purls: set[str],
) -> bool:
    """Return True if an OSV advisory affects ``(eco_names, base_purls)`` at ``dep_ver``."""
    if record.get("withdrawn"):
        return False
    affected = record.get("affected")
    if not isinstance(affected, list):
        return False
    for aff in affected:
        if not isinstance(aff, dict):
            continue
        if not _affected_matches_target(aff, eco_names, base_purls):
            continue
        versions = aff.get("versions") or []
        if isinstance(versions, list) and any(str(v).strip() == dep_ver for v in versions):
            return True
        ranges = aff.get("ranges") or []
        if isinstance(ranges, list):
            for rng in ranges:
                if isinstance(rng, dict) and _version_in_range(dep_ver, rng):
                    return True
    return False


def query_offline_db(
    dependencies: list[dict],
    db_path: str | Path,
    *,
    max_db_bytes: int = MAX_OFFLINE_DB_BYTES,
    stats: dict | None = None,
) -> list[dict]:
    """Query a local OSV JSON file, directory, or ``.zip`` archive with zero network calls.

    Supports OSV ecosystem dumps (``all.zip`` / ``Maven/all.zip``), directories of
    advisory JSON/ZIP files (compatible with ``osv-scanner --local-db-path``), and
    single OSV JSON advisory or index files.

    The scan records its own health in ``stats["db_health"]`` so callers can
    qualify a zero-finding verdict: ``complete`` (every advisory record was
    read), ``truncated`` (a cap stopped the scan, or some records/entries were
    skipped), or ``invalid`` (the corpus is unreadable or yielded no readable
    advisory record at all).  Counts and bounded reasons accompany the status.
    """
    path = Path(db_path).expanduser()
    if path.is_symlink() or not path.exists():
        raise FileNotFoundError(f"configured offline OSV database does not exist: {path}")

    health: dict = {
        "status": "complete",
        "records_read": 0,
        "records_malformed": 0,
        "entries_skipped": 0,
        "archives_invalid": 0,
        "reasons": [],
    }

    def _health_reason(reason: str) -> None:
        text = C.redact(str(reason))[:200]
        if text and text not in health["reasons"] and len(health["reasons"]) < 5:
            health["reasons"].append(text)

    def _mark_partial(reason: str) -> None:
        # Skipped content downgrades the database from a fully-read corpus:
        # results computed while part of it was unreadable must never read as
        # a complete-database verdict.
        if health["status"] != "invalid":
            health["status"] = "truncated"
        _health_reason(reason)

    def _mark_invalid(reason: str) -> None:
        health["status"] = "invalid"
        _health_reason(reason)

    dep_targets: list[tuple[int, dict, str, set[tuple[str, str]], set[str]]] = []
    all_eco_names: set[tuple[str, str]] = set()
    all_base_purls: set[str] = set()
    for dep in dependencies:
        ver, eco_names, base_purls = _dep_offline_targets(dep)
        if not ver or (not eco_names and not base_purls):
            continue
        idx = len(dep_targets)
        dep_targets.append((idx, dep, ver, eco_names, base_purls))
        all_eco_names.update(eco_names)
        all_base_purls.update(base_purls)

    if stats is not None:
        stats.update({
            "mode": "offline_db",
            "queries_count": len(dep_targets),
            "db_entries_scanned": 0,
            "db_health": health,
        })

    if not dep_targets:
        # Nothing to match: the database is deliberately left unread, so the
        # health verdict must not claim a scan that never happened.
        if stats is not None:
            stats["db_health"] = {**health, "status": "not_scanned"}
        return []

    matched_vulns: list[list[dict]] = [[] for _ in dep_targets]
    seen_ids_per_dep: list[set[str]] = [set() for _ in dep_targets]
    total_bytes = 0
    files_scanned = 0

    def _process_raw_json(raw: bytes, label: str) -> None:
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception:
            health["records_malformed"] += 1
            _mark_partial(f"malformed advisory JSON in {label}")
            return
        if not isinstance(doc, (dict, list)):
            health["records_malformed"] += 1
            _mark_partial(f"non-object advisory document in {label}")
            return
        for rec in _iter_advisories_from_obj(doc):
            health["records_read"] += 1
            vid = str(rec.get("id") or "").strip()
            if not vid or rec.get("withdrawn"):
                continue
            affected = rec.get("affected") or []
            if not isinstance(affected, list):
                continue
            # Fast coarse pre-filter before evaluating per-dependency version ranges.
            if not any(
                isinstance(aff, dict) and _affected_matches_target(aff, all_eco_names, all_base_purls)
                for aff in affected
            ):
                continue
            for idx, _dep, ver, eco_names, base_purls in dep_targets:
                if vid in seen_ids_per_dep[idx]:
                    continue
                if _advisory_matches_dep(rec, ver, eco_names, base_purls):
                    seen_ids_per_dep[idx].add(vid)
                    matched_vulns[idx].append(rec)

    def _scan_zip(zpath: Path, *, strict: bool = False) -> None:
        nonlocal total_bytes, files_scanned
        try:
            with zipfile.ZipFile(zpath) as z:
                inspected = 0
                max_inspect = MAX_OFFLINE_DB_FILES * 4
                for zi in z.infolist():
                    if files_scanned >= MAX_OFFLINE_DB_FILES or total_bytes >= max_db_bytes or inspected >= max_inspect:
                        _mark_partial(f"offline OSV database cap reached inside {zpath.name}")
                        break
                    inspected += 1
                    if zi.is_dir() or not zi.filename.lower().endswith(".json"):
                        continue
                    if stat.S_ISLNK(zi.external_attr >> 16):
                        continue
                    norm = zi.filename.replace("\\", "/")
                    if norm.startswith("/") or ".." in norm.split("/"):
                        continue
                    remaining = max_db_bytes - total_bytes
                    cap = min(MAX_OFFLINE_DB_ENTRY_BYTES, remaining)
                    if cap <= 0:
                        _mark_partial(f"offline OSV database byte cap reached inside {zpath.name}")
                        break
                    raw = _read_zip_entry_bounded(z, zi, cap)
                    if raw is None:
                        health["entries_skipped"] += 1
                        _mark_partial(f"unreadable or oversized entry {zi.filename!r} in {zpath.name}")
                        continue
                    files_scanned += 1
                    total_bytes += len(raw)
                    _process_raw_json(raw, f"{zpath.name}/{zi.filename}")
        except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
            # A damaged corpus must not surface as a generic stage failure:
            # recording it as an invalid database keeps the zero-result
            # verdict qualified no matter which archive failed.
            health["archives_invalid"] += 1
            _mark_invalid(f"unreadable offline OSV archive {zpath.name}: {exc}")
            if strict:
                C.warn(f"offline OSV database archive is unreadable: {zpath.name}")

    def _scan_json_file(jpath: Path) -> None:
        nonlocal total_bytes, files_scanned
        if files_scanned >= MAX_OFFLINE_DB_FILES or total_bytes >= max_db_bytes:
            _mark_partial("offline OSV database file/byte cap reached")
            return
        if jpath.is_symlink():
            return
        try:
            st = jpath.stat()
        except OSError as exc:
            health["entries_skipped"] += 1
            _mark_partial(f"unreadable database file {jpath.name}: {exc}")
            return
        if not stat.S_ISREG(st.st_mode):
            # Only regular files are opened: a special file (fifo, device)
            # named *.json would otherwise block the scan indefinitely.
            health["entries_skipped"] += 1
            _mark_partial(f"database file {jpath.name} is not a regular file")
            return
        remaining = max_db_bytes - total_bytes
        cap = min(MAX_OFFLINE_DB_ENTRY_BYTES, remaining)
        if cap <= 0 or st.st_size > cap:
            health["entries_skipped"] += 1
            _mark_partial(
                f"database file {jpath.name} exceeds the entry cap "
                f"({st.st_size} bytes available, {cap} bytes allowed)"
            )
            return
        files_scanned += 1
        try:
            with jpath.open("rb") as fp:
                raw = fp.read(cap + 1)
        except OSError as exc:
            health["entries_skipped"] += 1
            _mark_partial(f"unreadable database file {jpath.name}: {exc}")
            return
        if len(raw) > cap:
            health["entries_skipped"] += 1
            _mark_partial(f"database file {jpath.name} grew past the entry cap while reading")
            return
        total_bytes += len(raw)
        _process_raw_json(raw, jpath.name)

    if path.is_file():
        if path.suffix.lower() == ".zip":
            _scan_zip(path, strict=True)
        else:
            _scan_json_file(path)
    elif path.is_dir():
        walk_stopped = False

        def _on_walk_error(exc: OSError) -> None:
            # A directory that cannot be entered is corpus we never saw:
            # record the hole and keep reading the rest of the corpus, so
            # the verdict is truncated rather than falsely complete.
            _mark_partial(f"database directory could not be walked: {exc}")

        for root, dirs, files in os.walk(path, followlinks=False, onerror=_on_walk_error):
            if walk_stopped:
                break
            dirs[:] = sorted(d for d in dirs if not (Path(root) / d).is_symlink())
            for fname in sorted(files):
                if files_scanned >= MAX_OFFLINE_DB_FILES or total_bytes >= max_db_bytes:
                    _mark_partial("offline OSV database file/byte cap reached while walking the database directory")
                    walk_stopped = True
                    break
                fpath = Path(root) / fname
                if fpath.is_symlink():
                    continue
                low = fname.lower()
                if low.endswith(".json"):
                    _scan_json_file(fpath)
                elif low.endswith(".zip"):
                    _scan_zip(fpath, strict=False)

    if health["records_read"] == 0:
        # A corpus that yields not one readable advisory record cannot back a
        # zero-finding verdict, whatever the cause (empty directory, wrong
        # path shape, every record malformed).
        _mark_invalid("offline OSV database yielded no readable advisory records")

    results = [{"vulns": vlist} for vlist in matched_vulns]
    query_deps = [entry[1] for entry in dep_targets]
    unique_vids = {vid for s in seen_ids_per_dep for vid in s}

    if stats is not None:
        stats["db_entries_scanned"] = files_scanned
        stats["vuln_ids_count"] = len(unique_vids)
        stats["details_fetched"] = 0
        stats["details_failed"] = 0

    return parse_osv_results({"results": results}, query_deps)


_FLAT_OSV_KEYS = (
    "offline_db_path",
    "offline_db_dir",
    "max_offline_db_bytes",
    "url",
    "timeout_sec",
    "max_response_bytes",
    "max_details",
)


def resolve_osv_cfg(
    cfg: dict | C.Config | None = None,
) -> tuple[dict, dict | C.Config, str]:
    """Normalize an OSV sub-dict or full config into ``(osv_cfg, orig_cfg, enabled_key)``.

    Supports nested ``sca.osv.*`` dicts, flat dotted ``sca.osv.*`` overrides
    (non-``None`` flat keys win over nested values; flat ``None`` values for
    ``_FLAT_OSV_KEYS`` do not clear nested settings such as ``offline_db_path``
    or custom ``url``), and already-unwrapped ``osv`` sub-dicts. Non-dict
    ``sca`` / ``sca.osv`` sections degrade to empty dicts rather than raising
    ``AttributeError``.
    """
    full_keys = ("enabled", *_FLAT_OSV_KEYS)
    if cfg is None:
        orig_cfg: dict | C.Config = C.CONFIG
        is_full = True
    elif isinstance(cfg, (dict, C.Config)):
        orig_cfg = cfg
        is_full = "sca" in cfg or any(f"sca.osv.{k}" in cfg for k in full_keys)
    else:
        return {}, {}, "enabled"

    if not is_full:
        return dict(orig_cfg), orig_cfg, "enabled"

    sca_raw = orig_cfg.get("sca")
    osv_raw = sca_raw.get("osv") if isinstance(sca_raw, dict) else None
    resolved = dict(osv_raw) if isinstance(osv_raw, dict) else {}
    for k in _FLAT_OSV_KEYS:
        fk = f"sca.osv.{k}"
        if fk in orig_cfg and orig_cfg[fk] is not None:
            resolved[k] = orig_cfg[fk]
    return resolved, orig_cfg, "sca.osv.enabled"


def query_batch(
    dependencies: list[dict],
    cfg: dict | None = None,
    stats: dict | None = None,
) -> list[dict]:
    """Execute OSV vulnerability lookup (offline DB if configured, else HTTPS querybatch)."""
    cfg, orig_cfg, enabled_key = resolve_osv_cfg(cfg)

    if stats is not None:
        stats.clear()
        stats.update({
            "queries_count": 0,
            "vuln_ids_count": 0,
            "details_fetched": 0,
            "details_failed": 0,
        })

    offline_db = str(cfg.get("offline_db_path") or cfg.get("offline_db_dir") or "").strip()
    if offline_db:
        raw_max = cfg.get("max_offline_db_bytes")
        if raw_max is None or isinstance(raw_max, bool):
            max_db_bytes = MAX_OFFLINE_DB_BYTES
        else:
            try:
                max_db_bytes = max(1, int(raw_max))
            except (TypeError, ValueError):
                max_db_bytes = MAX_OFFLINE_DB_BYTES
        return query_offline_db(dependencies, offline_db, max_db_bytes=max_db_bytes, stats=stats)

    if not C.config_bool(orig_cfg, enabled_key, False):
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
    raw_results = data.get("results")
    results = raw_results if isinstance(raw_results, list) else []

    # Check if minimal ID-only objects were returned, requiring detailed record lookups
    vuln_ids = set()
    needs_detail = False
    for res in results:
        if isinstance(res, dict):
            raw_vulns = res.get("vulns")
            for v in (raw_vulns if isinstance(raw_vulns, list) else []):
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
