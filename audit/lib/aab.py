"""First-class Android App Bundle (.aab) ingestion helper.

Extracts a universal APK via ``bundletool`` when available, or falls back to
bounded pure-Python zip extraction of the ``base/`` module into
``work/<slug>/aab_extract/base-static.apk`` for static/SCA/SBOM analysis.
"""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import zipfile
import zlib
from pathlib import Path
from typing import Any

from . import common as C

AAB_MAX_ENTRY_BYTES = 128 * 1024 * 1024
AAB_MAX_TOTAL_BYTES = 512 * 1024 * 1024
AAB_MAX_FILES = 20000
_PROTO_MANIFEST_CAP = 8 * 1024 * 1024
_PKG_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+$")


def is_aab(path: Path | str) -> bool:
    """Return True if *path* has a ``.aab`` suffix (case-insensitive)."""
    return str(path).lower().endswith(".aab")


def find_bundletool(cfg: C.Config | dict | None = None) -> str | None:
    """Return path to ``bundletool`` binary/jar if configured or on PATH."""
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else {}))
    configured = str(c.get("tools.bundletool", "") or "").strip()
    if configured:
        raw_p = Path(configured)
        if raw_p.is_absolute():
            if raw_p.is_file():
                return str(raw_p)
        else:
            if ".." not in raw_p.parts:
                rel_p = (C.ROOT / raw_p).resolve()
                if rel_p.is_file():
                    return str(rel_p)
            found_cfg = C.which(configured)
            if found_cfg:
                return found_cfg
    return C.which("bundletool")


def _safe_zip_member(name: str) -> bool:
    """Reject empty, NUL-bearing, Windows-backslash, absolute, and ``..`` traversal names."""
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        return False
    parts = Path(name).parts
    return ".." not in parts


def _read_bounded_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    """Read a zip entry enforcing *max_bytes* regardless of spoofed header size."""
    if info.file_size > max_bytes:
        raise ValueError(f"{info.filename} exceeds entry size cap ({max_bytes} bytes)")
    buf = bytearray()
    try:
        with zf.open(info, "r") as src:
            while chunk := src.read(65536):
                if len(buf) + len(chunk) > max_bytes:
                    raise ValueError(f"{info.filename} exceeded entry size cap during decompression")
                buf.extend(chunk)
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, zlib.error, EOFError, OSError) as exc:
        # A structurally valid archive can still carry an unreadable member
        # (unsupported compression, patched/encrypted flag bits, corrupt
        # deflate stream, lying CRC/sizes).  The bounded reader's documented
        # failure type is ValueError, so every member-level read failure is
        # normalised to one instead of leaking the archive-internal exception.
        raise ValueError(f"{info.filename} is not readable: {exc}") from exc
    return bytes(buf)


def _open_zip_read(path: Path) -> zipfile.ZipFile:
    """Open an untrusted zip for reading, normalising unsupported-feature failures.

    Container headers declaring features zipfile cannot decode (a too-new
    extract version, patched data, encryption) raise ``NotImplementedError`` /
    ``RuntimeError`` outside zipfile's own ``BadZipFile`` vocabulary.  This
    parser's documented failure type for malformed input is ``ValueError``, so
    those are normalised; ``BadZipFile`` (not an archive at all) passes
    through unchanged.
    """
    try:
        return zipfile.ZipFile(path, "r")
    except (NotImplementedError, RuntimeError, zlib.error) as exc:
        raise ValueError(f"{Path(path).name} is not readable: {exc}") from exc


def detect_manifest_format(raw: bytes) -> str:
    """Classify decoded vs binary AXML vs Aapt2 protobuf ``AndroidManifest.xml``."""
    if not raw:
        return "missing"
    head = raw.lstrip()[:64]
    if head.startswith((b"<?xml", b"<manifest")):
        return "xml"
    if len(raw) >= 4 and raw[:4] in (b"\x03\x00\x08\x00", b"\x03\x00\x00\x00"):
        return "axml"
    return "protobuf"


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    val = 0
    shift = 0
    limit = len(buf)
    for _ in range(10):
        if pos >= limit:
            break
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("truncated or overlong varint")


def _iter_proto_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """Parse flat protobuf message fields ``(field_number, wire_type, value)``."""
    out: list[tuple[int, int, Any]] = []
    pos = 0
    n = len(buf)
    while pos < n:
        tag, pos = _read_varint(buf, pos)
        fn = tag >> 3
        wt = tag & 0x7
        if fn <= 0:
            raise ValueError("invalid protobuf field number")
        if wt == 0:
            val, pos = _read_varint(buf, pos)
            out.append((fn, wt, val))
        elif wt == 1:
            if pos + 8 > n:
                raise ValueError("truncated fixed64")
            out.append((fn, wt, buf[pos:pos + 8]))
            pos += 8
        elif wt == 2:
            ln, pos = _read_varint(buf, pos)
            if ln < 0 or pos + ln > n:
                raise ValueError("truncated length-delimited field")
            out.append((fn, wt, buf[pos:pos + ln]))
            pos += ln
        elif wt == 5:
            if pos + 4 > n:
                raise ValueError("truncated fixed32")
            out.append((fn, wt, buf[pos:pos + 4]))
            pos += 4
        else:
            raise ValueError(f"unsupported wire type {wt}")
    return out


def extract_package_from_proto_manifest(raw: bytes) -> str | None:
    """Extract ``<manifest package="...">`` from an Aapt2 protobuf ``XmlNode`` or XML."""
    fmt = detect_manifest_format(raw)
    if fmt == "xml":
        m = re.search(rb'<manifest\b[^>]*\bpackage\s*=\s*["\']([^"\']+)["\']', raw[:65536])
        if m:
            pkg = m.group(1).decode("utf-8", errors="replace").strip()
            return pkg if _PKG_NAME_RE.fullmatch(pkg) else None
        return None
    if fmt != "protobuf" or len(raw) > _PROTO_MANIFEST_CAP:
        return None
    try:
        node_fields = _iter_proto_fields(raw)
    except ValueError:
        return None
    # aapt.pb.XmlNode: field 1 = XmlElement element
    for fn, wt, val in node_fields:
        if fn != 1 or wt != 2:
            continue
        try:
            elem_fields = _iter_proto_fields(val)
        except ValueError:
            continue
        elem_name = ""
        attrs: list[bytes] = []
        for efn, ewt, eval_ in elem_fields:
            if efn == 3 and ewt == 2:  # XmlElement.name
                elem_name = eval_.decode("utf-8", errors="replace").strip()
            elif efn == 4 and ewt == 2:  # XmlElement.attribute (repeated XmlAttribute)
                attrs.append(eval_)
        if elem_name != "manifest":
            continue
        for attr_bytes in attrs:
            try:
                afields = _iter_proto_fields(attr_bytes)
            except ValueError:
                continue
            attr_ns = ""
            aname = ""
            aval = ""
            for afn, awt, aval_bytes in afields:
                if afn == 1 and awt == 2:  # XmlAttribute.namespace_uri
                    attr_ns = aval_bytes.decode("utf-8", errors="replace").strip()
                elif afn == 2 and awt == 2:  # XmlAttribute.name
                    aname = aval_bytes.decode("utf-8", errors="replace").strip()
                elif afn == 3 and awt == 2:  # XmlAttribute.value
                    aval = aval_bytes.decode("utf-8", errors="replace").strip()
            if aname == "package" and not attr_ns and _PKG_NAME_RE.fullmatch(aval):
                return aval
    return None


def _bundletool_cmd(bt: str, aab: Path, apks_out: Path, *, cfg: C.Config | dict | None = None) -> list[str]:
    base_cmd = [C.java_bin(cfg=cfg), "-jar", bt] if bt.lower().endswith(".jar") else [bt]
    return base_cmd + [
        "build-apks",
        f"--bundle={aab}",
        f"--output={apks_out}",
        "--mode=universal",
        "--overwrite",
    ]


def _atomic_write_bytes(dest: Path, data: bytes) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp-", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp_path, dest)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def extract_aab(
    aab_path: Path,
    work_dir: Path,
    *,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """Extract an ``.aab`` into ``work_dir/aab_extract/`` and return metadata.

    Returns a dict with ``apk_path`` (Path to universal or synthetic base APK),
    ``extract_dir``, ``mode`` (``bundletool_universal`` or ``pure_python_base``),
    ``split_dynamic_limited`` (bool), ``aab_sha256``, ``source_aab``, optional
    ``package``, ``manifest_format``, and optional ``limitation`` note.
    """
    aab = Path(aab_path)
    if not aab.is_file():
        raise FileNotFoundError(f"AAB not found: {aab}")

    extract_dir = Path(work_dir) / "aab_extract"
    extract_dir.mkdir(parents=True, exist_ok=True)
    aab_sha = C.sha256_file(aab)
    meta_file = extract_dir / "aab_meta.json"
    bt = find_bundletool(cfg)

    cached = C.read_json(meta_file)
    if isinstance(cached, dict) and cached.get("aab_sha256") == aab_sha:
        cached_apk = Path(str(cached.get("apk_path") or ""))
        cached_mode = str(cached.get("mode") or "")
        if cached_apk.is_file() and (cached_mode == "bundletool_universal" or not bt):
            out = dict(cached)
            out["apk_path"] = cached_apk
            out["extract_dir"] = extract_dir
            return out

    if bt:
        apks_out = extract_dir / "bundle.apks"
        univ_apk = extract_dir / "universal.apk"
        try:
            res = C.run(_bundletool_cmd(bt, aab, apks_out, cfg=cfg), timeout=180)
        except (FileNotFoundError, OSError) as exc:
            C.warn(f"bundletool unavailable ({exc}); falling back to pure-Python AAB base extraction")
            res = None
        try:
            if res is not None and res.returncode == 0 and apks_out.is_file():
                with _open_zip_read(apks_out) as zf:
                    if "universal.apk" in zf.namelist():
                        univ_info = zf.getinfo("universal.apk")
                        univ_bytes = _read_bounded_zip_entry(zf, univ_info, AAB_MAX_TOTAL_BYTES)
                        _atomic_write_bytes(univ_apk, univ_bytes)
                        pkg_guess = ""
                        try:
                            from . import inventory as INV
                            pkg_guess = INV.package_of(univ_apk, cfg=cfg) or ""
                        except Exception:
                            pkg_guess = ""
                        meta: dict[str, Any] = {
                            "source_aab": str(aab.resolve()),
                            "aab_sha256": aab_sha,
                            "apk_path": str(univ_apk.resolve()),
                            "extract_dir": str(extract_dir.resolve()),
                            "mode": "bundletool_universal",
                            "split_dynamic_limited": False,
                            "manifest_format": "axml",
                            "package": pkg_guess,
                        }
                        C.write_json(meta_file, meta)
                        return {**meta, "apk_path": univ_apk, "extract_dir": extract_dir}
        finally:
            apks_out.unlink(missing_ok=True)
        if res is not None:
            C.warn("bundletool failed to produce universal.apk; falling back to pure-Python AAB base extraction")

    base_apk = extract_dir / "base-static.apk"
    bmeta_dir = extract_dir / "bundle-metadata"
    mapped_files = 0
    total_bytes = 0
    truncated = False
    manifest_fmt = "missing"
    pkg_guess = ""

    fd_tmp, tmp_base_name = tempfile.mkstemp(prefix=".tmp-base-", suffix=".apk", dir=str(extract_dir))
    os.close(fd_tmp)
    tmp_base = Path(tmp_base_name)
    try:
        with _open_zip_read(aab) as src_zf, zipfile.ZipFile(
            tmp_base, "w", compression=zipfile.ZIP_DEFLATED
        ) as dst_zf:
            for idx, info in enumerate(src_zf.infolist()):
                if idx >= AAB_MAX_FILES:
                    C.warn(f"{aab.name}: AAB entry cap reached ({AAB_MAX_FILES})")
                    truncated = True
                    break
                if info.is_dir() or not _safe_zip_member(info.filename):
                    continue
                # Reject symlinks encoded in external_attr (POSIX S_IFLNK = 0o120000)
                if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                    continue
                fn = info.filename
                arcname: str | None = None
                write_bmeta = False
                if fn == "base/manifest/AndroidManifest.xml":
                    arcname = "AndroidManifest.xml"
                elif fn.startswith("base/dex/") and fn.endswith(".dex"):
                    arcname = Path(fn).name
                elif fn.startswith(("base/lib/", "base/assets/", "base/res/")):
                    arcname = fn[len("base/"):]
                elif fn.startswith("base/root/"):
                    rel_root = fn[len("base/root/"):]
                    if rel_root and not rel_root.upper().endswith((".SF", ".RSA", ".DSA", ".EC")):
                        arcname = rel_root
                elif fn.startswith("META-INF/") and fn.lower().endswith(".version"):
                    arcname = fn
                elif fn.startswith("BUNDLE-METADATA/"):
                    write_bmeta = True
                else:
                    continue

                if total_bytes + info.file_size > AAB_MAX_TOTAL_BYTES:
                    C.warn(f"{aab.name}: AAB extraction byte cap reached ({AAB_MAX_TOTAL_BYTES} bytes)")
                    truncated = True
                    break
                payload = _read_bounded_zip_entry(src_zf, info, AAB_MAX_ENTRY_BYTES)
                if total_bytes + len(payload) > AAB_MAX_TOTAL_BYTES:
                    C.warn(f"{aab.name}: AAB extraction byte cap exceeded during decompression")
                    truncated = True
                    break
                total_bytes += len(payload)

                if write_bmeta:
                    rel_bm = fn[len("BUNDLE-METADATA/"):]
                    if rel_bm and _safe_zip_member(rel_bm):
                        dest_bm = (bmeta_dir / rel_bm).resolve()
                        try:
                            if dest_bm.is_relative_to(bmeta_dir.resolve()):
                                dest_bm.parent.mkdir(parents=True, exist_ok=True)
                                dest_bm.write_bytes(payload)
                        except OSError:
                            pass
                    continue

                if arcname:
                    if arcname == "AndroidManifest.xml":
                        manifest_fmt = detect_manifest_format(payload)
                        if not pkg_guess:
                            pkg_guess = extract_package_from_proto_manifest(payload) or ""
                    dst_zf.writestr(arcname, payload)
                    mapped_files += 1
        os.replace(tmp_base, base_apk)
    except BaseException:
        tmp_base.unlink(missing_ok=True)
        raise

    limitation = (
        "bundletool absent: extracted base module for static/SCA/SBOM; "
        "split-APK dynamic install not available"
    )
    if manifest_fmt == "protobuf":
        limitation += "; base AndroidManifest.xml is protobuf-encoded (install bundletool for full manifest/resource decoding)"

    meta_out: dict[str, Any] = {
        "source_aab": str(aab.resolve()),
        "aab_sha256": aab_sha,
        "apk_path": str(base_apk.resolve()),
        "extract_dir": str(extract_dir.resolve()),
        "mode": "pure_python_base",
        "mapped_files": mapped_files,
        "bytes_extracted": total_bytes,
        "truncated": truncated,
        "manifest_format": manifest_fmt,
        "package": pkg_guess,
        "split_dynamic_limited": True,
        "limitation": limitation,
    }
    C.write_json(meta_file, meta_out)
    return {**meta_out, "apk_path": base_apk, "extract_dir": extract_dir}


def resolve_aab_meta(target: Path, *, cfg: C.Config | dict | None = None) -> dict[str, Any] | None:
    """Return cached ``aab_meta.json`` for *target* (or its extracted APK) if available."""
    p = Path(target)
    if p.name in ("base-static.apk", "universal.apk") and p.parent.name == "aab_extract":
        doc = C.read_json(p.parent / "aab_meta.json")
        return doc if isinstance(doc, dict) else None
    if is_aab(p):
        wd = C.workdir_for(p, cfg=cfg, update_index=False)
        doc = C.read_json(wd / "aab_extract" / "aab_meta.json")
        return doc if isinstance(doc, dict) else None
    return None


def migrate_aab_extract(
    aab_meta: dict[str, Any],
    target_workdir: Path,
    *,
    cfg: C.Config | dict | None = None,
) -> tuple[Path, dict[str, Any]]:
    """Relocate ``aab_extract/`` into *target_workdir*, replacing stale caches cleanly.

    ``extract_dir`` is read from ``aab_meta.json``, which is derived from the
    target archive, so it is untrusted input: only a non-symlink directory
    named ``aab_extract`` inside the configured work directory may be moved
    or deleted. Any other source is refused and the bundle is re-extracted
    at the target from ``source_aab`` when that file is available, instead
    of trusting whatever cache already sits at the target.
    """
    target_dir = Path(target_workdir)
    target_dir.mkdir(parents=True, exist_ok=True)
    new_extract = target_dir / "aab_extract"
    apk_name = Path(str(aab_meta["apk_path"])).name
    old_extract_raw = aab_meta.get("extract_dir")
    old_extract = Path(str(old_extract_raw)) if old_extract_raw else new_extract

    new_is_symlink = new_extract.is_symlink()
    try:
        new_resolved = new_extract.resolve()
    except (OSError, RuntimeError):
        new_resolved = None
    try:
        old_resolved = old_extract.resolve()
    except (OSError, RuntimeError):
        old_resolved = None
    try:
        work_root = C.work_dir(cfg=cfg).resolve()
    except (OSError, RuntimeError):
        work_root = None
    old_trusted = (
        old_resolved is not None
        and work_root is not None
        and not old_extract.is_symlink()
        and old_extract.name == "aab_extract"
        and old_resolved.is_relative_to(work_root)
    )

    refuse_migration = False
    if old_extract.is_dir() and old_resolved != new_resolved:
        if not old_trusted or new_is_symlink:
            C.warn("refusing to migrate aab_extract from outside the work directory")
            refuse_migration = True
        else:
            old_parent = old_extract.parent
            if new_extract.exists():
                existing_meta = C.read_json(new_extract / "aab_meta.json")
                existing_apk = new_extract / apk_name
                same_hash = (
                    isinstance(existing_meta, dict)
                    and existing_meta.get("aab_sha256")
                    and existing_meta.get("aab_sha256") == aab_meta.get("aab_sha256")
                    and existing_apk.is_file()
                    and not existing_apk.is_symlink()
                )
                if same_hash:
                    shutil.rmtree(old_extract, ignore_errors=True)
                else:
                    shutil.rmtree(new_extract, ignore_errors=True)
                    shutil.move(str(old_extract), str(new_extract))
            else:
                shutil.move(str(old_extract), str(new_extract))
            if old_parent.is_dir() and not old_parent.is_symlink() and not any(old_parent.iterdir()):
                shutil.rmtree(old_parent, ignore_errors=True)

    new_apk = new_extract / apk_name
    if new_is_symlink:
        C.warn("refusing to use a symlinked aab_extract at the migration target")
        return new_apk, {**aab_meta, "apk_path": new_apk, "extract_dir": new_extract}
    if (refuse_migration or not new_apk.is_file()) and aab_meta.get("source_aab"):
        src_aab = Path(str(aab_meta["source_aab"]))
        if src_aab.is_file():
            re_meta = extract_aab(src_aab, target_dir, cfg=cfg)
            return Path(re_meta["apk_path"]), re_meta

    updated_meta = {
        **aab_meta,
        "apk_path": new_apk,
        "extract_dir": new_extract,
    }
    if refuse_migration:
        # No trusted source was available to re-extract from. Only a
        # destination cache already recording this bundle's hash may be
        # kept; otherwise return the relocated paths without persisting a
        # meta record that vouches for a cache we refused to replace.
        existing_meta = C.read_json(new_extract / "aab_meta.json") if new_extract.is_dir() else None
        cache_matches = (
            isinstance(existing_meta, dict)
            and bool(existing_meta.get("aab_sha256"))
            and existing_meta.get("aab_sha256") == aab_meta.get("aab_sha256")
            and new_apk.is_file()
            and not new_apk.is_symlink()
        )
        if not cache_matches:
            return new_apk, updated_meta
    if new_extract.is_dir():
        C.write_json(
            new_extract / "aab_meta.json",
            {
                **updated_meta,
                "apk_path": str(new_apk.resolve()),
                "extract_dir": str(new_extract.resolve()),
            },
        )
    return new_apk, updated_meta


def resolve_aab_if_needed(
    target: Path,
    *,
    cfg: C.Config | dict | None = None,
    write_marker: bool = True,
) -> tuple[Path, dict[str, Any] | None]:
    """If *target* is an ``.aab``, extract it into ``workdir_for(target)`` and return the APK path.

    When extraction learns the package name (via ``bundletool`` or protobuf
    manifest inspection) and ``workdir_for(target)`` currently points to the stem
    directory, migrates ``aab_extract/`` into ``work/<package-slug>/`` and keeps
    ``apk.path`` / ``work/index.json`` anchored on the original ``.aab`` path so
    every stage writes into one unified work directory.
    """
    if not is_aab(target):
        return target, None
    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else {}))
    wd = C.workdir_for(target, cfg=c)
    meta = extract_aab(target, wd, cfg=c)

    pkg = str(meta.get("package") or "").strip()
    resolved_aab = str(Path(target).resolve())
    if pkg:
        pkg_dir = C.work_dir(cfg=c) / C.slugify(pkg)
        if pkg_dir != wd:
            _, meta = migrate_aab_extract(meta, pkg_dir, cfg=c)
            wd = pkg_dir

    wd.mkdir(parents=True, exist_ok=True)
    if write_marker:
        (wd / "apk.path").write_text(resolved_aab, encoding="utf-8")
        C.update_work_index(target, wd, cfg=c)
    if meta.get("split_dynamic_limited"):
        C.warn(f"{Path(target).name}: {meta['limitation']}")
    return Path(meta["apk_path"]), meta
