"""Optional Frida-Gadget APK repackaging helper for authorized non-rooted testing."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import shutil
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

from . import common as C
from . import inventory as INV

ANDROID_NS = "http://schemas.android.com/apk/res/android"
SUPPORTED_ARCHES = ("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
VALID_ON_LOAD = ("wait", "resume")
DEFAULT_GADGET_PORT = 27042


def _validate_gadget_args(
    arch: str,
    listen_host: str,
    port: int,
    on_load: str,
) -> tuple[str, str, int, str]:
    arch_s = str(arch or "").strip()
    if arch_s not in SUPPORTED_ARCHES:
        raise ValueError(
            f"unsupported gadget arch {arch_s!r}; expected one of {', '.join(SUPPORTED_ARCHES)}"
        )
    host_s = str(listen_host or "127.0.0.1").strip()
    try:
        ip_obj = ipaddress.ip_address("127.0.0.1" if host_s.lower() == "localhost" else host_s)
    except ValueError as exc:
        raise ValueError(f"invalid gadget listen_host {host_s!r}") from exc
    if not ip_obj.is_loopback:
        raise ValueError(f"gadget listen_host must be loopback-only (got {host_s!r})")
    port_i = int(port)
    if not (1 <= port_i <= 65535):
        raise ValueError(f"gadget port out of range 1..65535: {port_i}")
    on_load_s = str(on_load or "wait").strip().lower()
    if on_load_s not in VALID_ON_LOAD:
        raise ValueError(f"invalid gadget on_load {on_load_s!r}; expected wait or resume")
    return arch_s, str(ip_obj), port_i, on_load_s


def _resolve_entry_class(manifest_path: Path) -> tuple[str, str]:
    """Return ``(package, target_class_fqcn)`` for launcher Activity or Application."""
    if not manifest_path.is_file():
        return "", ""
    ET.register_namespace("android", ANDROID_NS)
    try:
        root = C.safe_xml_parse(manifest_path).getroot()
    except (ET.ParseError, ValueError):
        return "", ""
    pkg = str(root.attrib.get("package") or "").strip()
    app = root.find("application")
    if app is None:
        return pkg, ""

    def _fq(name: str) -> str:
        n = str(name or "").strip()
        if not n:
            return ""
        if n.startswith(".") and pkg:
            return pkg + n
        if "." not in n and pkg:
            return f"{pkg}.{n}"
        return n

    # Prefer launcher Activity (handles activity-alias targetActivity too)
    for tag in ("activity", "activity-alias"):
        for el in app.findall(tag):
            for inf in el.findall("intent-filter"):
                has_main = any(
                    a.attrib.get(f"{{{ANDROID_NS}}}name") == "android.intent.action.MAIN"
                    for a in inf.findall("action")
                )
                has_launcher = any(
                    c.attrib.get(f"{{{ANDROID_NS}}}name") == "android.intent.category.LAUNCHER"
                    for c in inf.findall("category")
                )
                if has_main and has_launcher:
                    raw_target = (
                        el.attrib.get(f"{{{ANDROID_NS}}}targetActivity")
                        if tag == "activity-alias"
                        else el.attrib.get(f"{{{ANDROID_NS}}}name")
                    ) or el.attrib.get(f"{{{ANDROID_NS}}}name") or ""
                    fq = _fq(raw_target)
                    if fq:
                        return pkg, fq

    app_name = app.attrib.get(f"{{{ANDROID_NS}}}name") or ""
    if app_name:
        return pkg, _fq(app_name)
    first_act = app.find("activity")
    if first_act is not None:
        fq = _fq(first_act.attrib.get(f"{{{ANDROID_NS}}}name") or "")
        if fq:
            return pkg, fq
    return pkg, ""


def _patch_manifest_for_gadget(manifest_path: Path) -> bool:
    """Ensure INTERNET permission and ``extractNativeLibs=true`` in decoded manifest."""
    if not manifest_path.is_file():
        return False
    ET.register_namespace("android", ANDROID_NS)
    try:
        tree = C.safe_xml_parse(manifest_path)
    except (ET.ParseError, ValueError):
        return False
    root = tree.getroot()
    changed = False

    has_internet = any(
        el.attrib.get(f"{{{ANDROID_NS}}}name") == "android.permission.INTERNET"
        for el in root.findall("uses-permission")
    )
    if not has_internet:
        perm_el = ET.Element("uses-permission", {f"{{{ANDROID_NS}}}name": "android.permission.INTERNET"})
        root.insert(0, perm_el)
        changed = True

    app = root.find("application")
    if app is not None:
        ex_key = f"{{{ANDROID_NS}}}extractNativeLibs"
        if app.attrib.get(ex_key) != "true":
            app.attrib[ex_key] = "true"
            changed = True

    if changed:
        tree.write(manifest_path, encoding="utf-8", xml_declaration=True)
    return changed


def _find_smali_file(unpacked: Path, fqcn: str) -> Path | None:
    if not fqcn:
        return None
    rel = fqcn.replace(".", "/") + ".smali"
    for smali_dir in sorted(unpacked.glob("smali*")):
        if smali_dir.is_dir():
            cand = smali_dir / rel
            if cand.is_file():
                return cand
    return None


def _inject_smali_load_library(smali_path: Path) -> bool:
    """Idempotently inject ``System.loadLibrary("frida-gadget")`` into ``<clinit>``."""
    text = smali_path.read_text(encoding="utf-8", errors="replace")
    if '"frida-gadget"' in text and "loadLibrary" in text:
        return False

    load_seq = (
        '    const-string v0, "frida-gadget"\n'
        '    invoke-static {v0}, Ljava/lang/System;->loadLibrary(Ljava/lang/String;)V\n'
    )
    clinit_re = re.compile(
        r"(^\.method\s+[^\n]*\bconstructor\s+<clinit>\(\)V\s*\n"
        r"(?:\s*\.(?:locals|registers)\s+\d+\s*\n)?"
        r"(?:\s*\.prologue\s*\n)?)",
        re.MULTILINE,
    )
    m = clinit_re.search(text)
    if m:
        header = m.group(1)
        # Ensure at least 1 local/register is available for v0
        header_fixed = re.sub(
            r"(\.(?:locals|registers)\s+)0(\b)",
            r"\g<1>1\g<2>",
            header,
            count=1,
        )
        if ".locals" not in header_fixed and ".registers" not in header_fixed:
            header_fixed = header_fixed.rstrip("\n") + "\n    .locals 1\n"
        patched = text[:m.start()] + header_fixed + load_seq + text[m.end():]
    else:
        clinit_block = (
            "\n.method static constructor <clinit>()V\n"
            "    .locals 1\n"
            + load_seq
            + "    return-void\n"
            ".end method\n"
        )
        if "# virtual methods" in text:
            patched = text.replace("# virtual methods", clinit_block + "\n# virtual methods", 1)
        elif "# direct methods" in text:
            patched = text.replace("# direct methods", "# direct methods\n" + clinit_block, 1)
        else:
            patched = text.rstrip() + "\n" + clinit_block

    smali_path.write_text(patched, encoding="utf-8")
    return True


def patch_apk_with_gadget_info(
    apk: Path,
    gadget_so: Path,
    *,
    arch: str = "arm64-v8a",
    listen_host: str = "127.0.0.1",
    port: int = DEFAULT_GADGET_PORT,
    on_load: str = "wait",
    inject_smali: bool = True,
    cfg: C.Config | dict | None = None,
) -> dict[str, Any]:
    """Repackage and re-sign *apk* with *gadget_so* into ``work/<slug>/gadget/``."""
    apk_path = Path(apk)
    so_path = Path(gadget_so)
    if not apk_path.is_file():
        raise FileNotFoundError(f"APK not found: {apk_path}")
    if apk_path.suffix.lower() in (".aab", ".ipa"):
        raise C.StageUnavailable(
            f"patch-gadget only supports .apk inputs (got {apk_path.name})"
        )
    if not so_path.is_file():
        raise FileNotFoundError(f"frida-gadget .so not found: {so_path}")

    arch_s, host_s, port_i, on_load_s = _validate_gadget_args(arch, listen_host, port, on_load)
    if host_s != "127.0.0.1":
        C.warn(
            f"gadget listen_host {host_s!r} is not 127.0.0.1; "
            "'adb forward tcp:PORT tcp:PORT' connects to device 127.0.0.1"
        )

    c = C.as_config(cfg if cfg is not None else (C.CONFIG if C.CONFIG else C.load_config()))
    wd = C.workdir_for(apk_path, cfg=c)
    gadget_dir = wd / "gadget"
    unpacked = gadget_dir / "unpacked"
    if unpacked.exists():
        shutil.rmtree(unpacked)
    gadget_dir.mkdir(parents=True, exist_ok=True)

    apktool_bin = C.tool("apktool", cfg=c)
    if not Path(apktool_bin).is_file() and not C.which(apktool_bin):
        raise C.StageUnavailable(f"apktool not found at {apktool_bin}")

    def _apktool_cmd(*apktool_args: str) -> list[str]:
        if apktool_bin.lower().endswith(".jar"):
            # apktool unpacks its bundled aapt2 into the JVM temp dir and execs
            # it, so a host that mounts /tmp noexec makes every *build* fail with
            # "Exec failed, error: 13 (Permission denied)".  Point the JVM at an
            # exec-capable directory under the work dir instead.
            return [C.java_bin(cfg=c), f"-Djava.io.tmpdir={gadget_dir}",
                    "-jar", apktool_bin, *apktool_args]
        return [apktool_bin, *apktool_args]

    res = C.run(_apktool_cmd("d", "-f", str(apk_path), "-o", str(unpacked)), timeout=180)
    if res.returncode != 0:
        # Operator-facing failure text: keep the tail bounded and masked
        # (idempotent with the wrapper boundary).
        raise RuntimeError(
            f"apktool decode failed: {C.redact((res.stderr or '').strip()[-2000:])}")

    lib_dir = unpacked / "lib" / arch_s
    lib_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(so_path, lib_dir / "libfrida-gadget.so")
    # Android PackageInstaller only extracts lib/<abi>/lib*.so files; Frida-Gadget
    # discovers its JSON config at libfrida-gadget.config.so alongside the .so.
    gadget_cfg_path = lib_dir / "libfrida-gadget.config.so"
    gadget_cfg_path.write_text(
        json.dumps({
            "interaction": {
                "type": "listen",
                "address": host_s,
                "port": port_i,
                "on_load": on_load_s,
            }
        }, indent=2) + "\n",
        encoding="utf-8",
    )

    manifest_path = unpacked / "AndroidManifest.xml"
    manifest_patched = _patch_manifest_for_gadget(manifest_path)
    pkg, entry_cls = _resolve_entry_class(manifest_path)
    injected_smali_rel = ""
    if inject_smali and entry_cls:
        smali_file = _find_smali_file(unpacked, entry_cls)
        if smali_file is not None:
            _inject_smali_load_library(smali_file)
            injected_smali_rel = smali_file.relative_to(unpacked).as_posix()
        else:
            C.warn(f"gadget: smali file for {entry_cls} not found; load libfrida-gadget manually or pass --no-inject-smali")

    unsigned_apk = gadget_dir / f"{apk_path.stem}-gadget-unsigned.apk"
    res_b = C.run(_apktool_cmd("b", str(unpacked), "-o", str(unsigned_apk)), timeout=180)
    if res_b.returncode != 0 or not unsigned_apk.is_file():
        raise RuntimeError(
            f"apktool build failed: {C.redact((res_b.stderr or '').strip()[-2000:])}")

    aligned_apk = gadget_dir / f"{apk_path.stem}-gadget-aligned.apk"
    zipalign = C.find_sdk_tool("zipalign", cfg=c)
    sign_input = unsigned_apk
    if zipalign and Path(zipalign).is_file():
        res_z = C.run([zipalign, "-f", "-p", "4", str(unsigned_apk), str(aligned_apk)], timeout=60)
        if res_z.returncode == 0 and aligned_apk.is_file():
            sign_input = aligned_apk

    signed_apk = gadget_dir / f"{apk_path.stem}-gadget-signed.apk"
    apksigner = INV.apksigner_bin(cfg=c)
    signed = False
    if apksigner and Path(apksigner).is_file():
        kt = INV.keytool_bin(cfg=c)
        if not kt:
            raise C.StageUnavailable(
                "keytool not found on PATH or JAVA_HOME (required for debug keystore signing)"
            )
        # Use ephemeral per-run keystore & mode-0600 password file so no credentials hit argv or persist.
        with tempfile.TemporaryDirectory(prefix="secaudit-gadget-ks-") as ks_tmp:
            ks_dir = Path(ks_tmp)
            ks = ks_dir / "ephemeral-debug.keystore"
            pw_file = ks_dir / "ks.pass"
            key_pw_file = ks_dir / "key.pass"
            # apksigner's PasswordRetriever consumes one reader per option, so
            # the store and the key password need two files even when the
            # password is the same - sharing one file fails apksigner 0.9 with
            # "end of file reached" and the gadget APK is never signed.
            pw_bytes = (secrets.token_urlsafe(24) + "\n").encode("ascii")
            for p_file in (pw_file, key_pw_file):
                fd_pw = C.open_nofollow_regular(
                    p_file,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                    0o600,
                    verify_owner=True,
                )
                try:
                    os.write(fd_pw, pw_bytes)
                finally:
                    os.close(fd_pw)
            res_k = C.run([
                kt, "-genkeypair", "-v", "-keystore", str(ks),
                "-storepass:file", str(pw_file), "-alias", "androiddebugkey",
                "-keypass:file", str(pw_file), "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "10000", "-dname", "CN=Android Debug,O=Android,C=US",
            ], timeout=60)
            if res_k.returncode != 0 or not ks.is_file():
                raise RuntimeError(
                    "keytool keystore generation failed: "
                    f"{C.redact((res_k.stderr or '').strip()[-2000:])}")
            res_s = C.run([
                apksigner, "sign", "--ks", str(ks),
                "--ks-pass", f"file:{pw_file}", "--key-pass", f"file:{key_pw_file}",
                "--out", str(signed_apk), str(sign_input),
            ], timeout=60)
            if res_s.returncode != 0:
                raise RuntimeError(
                    f"apksigner failed: {C.redact((res_s.stderr or '').strip()[-2000:])}")
            signed = True
    else:
        shutil.copy2(sign_input, signed_apk)
        C.warn("apksigner not found; wrote unsigned gadget APK")

    meta = {
        "source_apk": str(apk_path.resolve()),
        "patched_apk": str(signed_apk.resolve()),
        "package": pkg,
        "arch": arch_s,
        "listen_host": host_s,
        "port": port_i,
        "on_load": on_load_s,
        "manifest_patched": manifest_patched,
        "entry_class": entry_cls,
        "injected_smali": injected_smali_rel,
        "signed": signed,
        "aligned": sign_input == aligned_apk,
    }
    C.write_json(gadget_dir / "gadget.json", meta)
    C.ok(f"gadget APK ready: {signed_apk}")
    return meta


def patch_apk_with_gadget(
    apk: Path,
    gadget_so: Path,
    *,
    arch: str = "arm64-v8a",
    listen_host: str = "127.0.0.1",
    port: int = DEFAULT_GADGET_PORT,
    on_load: str = "wait",
    inject_smali: bool = True,
    cfg: C.Config | dict | None = None,
) -> Path:
    """Repackage and re-sign *apk* with *gadget_so* into ``work/<slug>/gadget/``."""
    meta = patch_apk_with_gadget_info(
        apk,
        gadget_so,
        arch=arch,
        listen_host=listen_host,
        port=port,
        on_load=on_load,
        inject_smali=inject_smali,
        cfg=cfg,
    )
    return Path(meta["patched_apk"])
