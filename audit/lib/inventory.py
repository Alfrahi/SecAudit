"""APK inventory: hashes, signer certificate, manifest-level metadata."""
from __future__ import annotations

import re
import struct
import time
from pathlib import Path

from . import common as C

# APK Signature Scheme v2 signature pair id inside the signing block; a
# structurally framed block without this pair is not evidence of a modern
# signing scheme.
_APK_SIG_BLOCK_V2_ID = 0x7109871A
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_APK_SIG_BLOCK_MAX_BYTES = 16 * 1024 * 1024

# Tool output markers distinguishing an unsigned artifact from a rejected
# signature from a tool that could not complete verification.
_UNSIGNED_EVIDENCE_RE = re.compile(
    r"unsigned|not a signed jar|missing meta-inf/manifest\.mf|no signatures", re.I,
)
_REJECT_EVIDENCE_RE = re.compile(r"DOES NOT VERIFY|^\s*ERROR: ", re.M)

# versionCode='7' / versionName='1.0' attributes inside an aapt "package:" line.
_PACKAGE_VERSION_ATTR_RE = re.compile(r"\b(versionCode|versionName)='([^']*)'")


def apksigner_bin(cfg: C.Config | dict | None = None) -> str | None:
    return C.find_sdk_tool("apksigner", cfg=cfg)


def aapt_bin(cfg: C.Config | dict | None = None) -> str | None:
    return C.find_sdk_tool("aapt", cfg=cfg) or C.find_sdk_tool("aapt2", cfg=cfg)


def keytool_bin(cfg: C.Config | dict | None = None) -> str | None:
    jdk_keytool = Path(C.java_bin(cfg=cfg)).parent / "keytool"
    if jdk_keytool.exists():
        return str(jdk_keytool)
    return C.which("keytool")


def _parse_badging(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if not line.startswith(("package:", "uses-permission:", "application-label",
                                "launchable-activity:", "native-code:", "sdkVersion",
                                "targetSdkVersion", "uses-feature", "application:")):
            continue
        key = line.split(":", 1)[0]
        val = line.split(":", 1)[1].strip()
        # aapt quotes scalar values (targetSdkVersion:'34').  Keep package and
        # uses-permission lines verbatim (consumers regex out name='...'), but
        # store the SDK/version scalars unquoted so int() consumers work.
        if key in ("sdkVersion", "targetSdkVersion", "versionName", "versionCode"):
            val = val.strip("'\"")
        out.setdefault(key, []).append(val)
        # Normal aapt output carries the app versions only inside the
        # "package:" line (versionCode='7' versionName='1.0'); standalone
        # versionName:/versionCode: lines never exist.  Derive the normalized
        # scalar entries from that line so the firsts map records the real
        # values instead of staying null.
        if key == "package":
            for attr in _PACKAGE_VERSION_ATTR_RE.finditer(val):
                out.setdefault(attr.group(1), []).append(attr.group(2))
    # first occurrence fields
    firsts: dict = {}
    for key in ("package", "launchable-activity", "application-label", "native-code",
                "sdkVersion", "targetSdkVersion", "versionName", "versionCode"):
        vals = out.get(key)
        firsts[key] = vals[0] if vals else None
    return {"lines": out, "firsts": firsts}


def _parse_keytool_identity(txt: str) -> dict:
    """Extract signer identity fields from ``keytool -printcert -jarfile`` output.

    keytool prints the digest as colon-separated hex groups; the separators
    are stripped, the result must be exactly 64 hex characters, and the case
    is normalised so both tool paths record the same canonical lowercase form.
    """
    owner = re.findall(r"Owner:\s*(.+)", txt)
    validity = re.findall(r"Valid from:\s*(.+)", txt)
    sha256 = [d.replace(":", "").lower() for d in re.findall(r"SHA256:\s*([0-9A-Fa-f:]+)", txt)
              if re.fullmatch(r"[0-9A-Fa-f]{64}", d.replace(":", ""))]
    return {
        "signer_dn": [o.strip() for o in owner],
        "date_lines": [v.strip() for v in validity],
        "sha256_cert": sha256[0] if sha256 else "",
    }


def _has_structural_apk_signing_block(apk: Path) -> bool:
    """True when a structurally valid APK Signing Block carrying a v2
    signature pair sits between the archive entries and the Central Directory.

    The block is framed by matching uint64 size fields plus the
    ``APK Sig Block 42`` magic and is located relative to the Central
    Directory offset from the End Of Central Directory record; any deviation
    (a magic string elsewhere in the file, a broken frame, no v2 pair, a
    ZIP64 archive) reports False so callers keep v1-only evidence instead of
    claiming a modern scheme from arbitrary bytes.
    """
    try:
        size = apk.stat().st_size
        with open(apk, "rb") as fh:
            # Locate the EOCD record: it is at most 22 bytes plus a 64 KiB
            # comment from the end of file, so a bounded tail window suffices.
            tail_len = min(size, 66_000)
            fh.seek(size - tail_len)
            tail = fh.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos == -1 or eocd_pos + 22 > len(tail):
                return False
            comment_len = struct.unpack_from("<H", tail, eocd_pos + 20)[0]
            if comment_len != len(tail) - (eocd_pos + 22):
                return False
            cd_size, cd_offset = struct.unpack_from("<II", tail, eocd_pos + 12)
            if cd_offset == 0xFFFFFFFF or cd_size == 0:
                return False  # ZIP64 or empty archive: unsupported, stay unknown
            if cd_offset < 32 or cd_offset + cd_size > size:
                return False
            # The block, when present, ends exactly 24 bytes before the
            # Central Directory: [u64 size][pairs][u64 size][16-byte magic].
            fh.seek(cd_offset - 24)
            footer = fh.read(24)
            if len(footer) != 24 or footer[8:24] != _APK_SIG_BLOCK_MAGIC:
                return False
            (block_size,) = struct.unpack_from("<Q", footer, 0)
            if block_size < 24 or block_size > _APK_SIG_BLOCK_MAX_BYTES:
                return False
            block_start = cd_offset - 8 - block_size
            if block_start < 0:
                return False
            fh.seek(block_start)
            head = fh.read(8)
            if len(head) != 8 or struct.unpack_from("<Q", head, 0)[0] != block_size:
                return False
            payload_len = block_size - 24
            payload = fh.read(payload_len)
            if len(payload) != payload_len:
                return False
            pos = 0
            saw_v2 = False
            while pos + 12 <= payload_len:
                (pair_len,) = struct.unpack_from("<Q", payload, pos)
                if pair_len < 4 or pos + 8 + pair_len > payload_len:
                    return False
                (pair_id,) = struct.unpack_from("<I", payload, pos + 8)
                if pair_id == _APK_SIG_BLOCK_V2_ID:
                    saw_v2 = True
                pos += 8 + pair_len
            if pos != payload_len:
                return False
            return saw_v2
    except Exception:
        return False


def _cert_info(apk: Path, cfg: C.Config | dict | None = None, *, deadline: float | None = None) -> dict:
    tool = apksigner_bin(cfg=cfg)
    kt = keytool_bin(cfg=cfg)
    if tool:
        cmd = [tool, "verify", "--verbose", "--print-certs", str(apk)]
        # Certificate fields (DN, digest, scheme lines) are regex-parsed from
        # the output into the inventory record, so the capture must stay
        # byte-exact (masking opt-out); anything the report renders from an
        # artefact passes the render-time redaction pass.
        p = C.run(cmd, deadline=deadline, redact_output=False)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            certs = re.findall(r"Signer #\d+ certificate DN:\s*(.+)", txt)
            schemes = re.findall(r"Verified using (v[^\n:]+):\s*true", txt, re.I)
            # A SHA-256 digest is exactly 64 hex characters; a shorter run,
            # or a longer run (e.g. a SHA-512 line), is truncated or
            # malformed tool output and must not be recorded.
            sha256 = re.findall(r"Signer #\d+ certificate SHA-256 digest:\s*([0-9a-fA-F]{64})(?![0-9a-fA-F])", txt)
            dates = re.findall(r"^(-?\w+ \w+ \d+ \d+:\d+:\d+ [A-Z]+ \d+)$", txt, re.M)
            all_schemes = " ".join(schemes).lower()
            return {
                "signer_dn": [c.strip() for c in certs],
                "schemes": schemes,
                "v1_only": bool("v1" in all_schemes and not any(k in all_schemes for k in ("v2", "v3", "v4"))),
                "date_lines": dates[:6],
                # Lower-cased for a canonical form; apksigner prints lowercase
                # hex today, and the keytool fallback normalises likewise.
                "sha256_cert": sha256[0].lower() if sha256 else "",
                "raw_tail": txt[-600:],
                "source": "apksigner",
                "verification": "verified",
            }

        # apksigner ran and did not verify the artifact.  No signing scheme may
        # be inferred from this state: the record carries the failure and,
        # best-effort, the v1 signer identity (never a scheme claim) from
        # keytool so correlation fields survive.
        out = (p.stdout or "") + (p.stderr or "")
        if _UNSIGNED_EVIDENCE_RE.search(out):
            state = "unsigned"
        elif _REJECT_EVIDENCE_RE.search(out):
            state = "invalid_signature"
        else:
            state = "verification_failed"
        info: dict = {
            "signer_dn": [],
            "schemes": [],
            "v1_only": False,
            "date_lines": [],
            "sha256_cert": "",
            "raw_tail": out[-600:],
            "source": "apksigner",
            "verification": state,
            "verification_detail": out[-600:],
        }
        if kt:
            # Parsed for identity fields (masking opt-out; see above).
            kp = C.run([kt, "-printcert", "-jarfile", str(apk)], deadline=deadline,
                       redact_output=False)
            if kp.returncode == 0:
                kt_txt = (kp.stdout or "") + (kp.stderr or "")
                identity = _parse_keytool_identity(kt_txt)
                info["raw_tail"] = (out + "\n" + kt_txt)[-600:]
                if identity["signer_dn"]:
                    # Signing data is present, so an "unsigned" reading of the
                    # same artifact is contradicted: the signatures exist but
                    # do not verify.
                    info.update(identity)
                    if state == "unsigned":
                        info["verification"] = "invalid_signature"
                    elif state == "verification_failed":
                        info["verification"] = "invalid_signature"
        return info

    # Fallback: keytool from JDK (no apksigner available; v1 certificate
    # identity only, with a structural — not magic-byte — signing-block check).
    if kt:
        cmd = [kt, "-printcert", "-jarfile", str(apk)]
        # Parsed for identity fields, so the capture must stay byte-exact
        # (masking opt-out); anything the report renders from an artefact
        # passes the render-time redaction pass.
        p = C.run(cmd, deadline=deadline, redact_output=False)
        if p.returncode == 0:
            txt = p.stdout + p.stderr
            identity = _parse_keytool_identity(txt)
            has_sig_block = _has_structural_apk_signing_block(apk)
            schemes = ["v1 (JAR)"]
            if has_sig_block:
                schemes.append("v2+ (APK Sig Block)")
            out_info = {
                **identity,
                "schemes": schemes,
                "v1_only": not has_sig_block,
                "raw_tail": txt[-600:],
                "source": "keytool",
            }
            if has_sig_block:
                # keytool verifies v1 JAR signing only; an APK Sig Block v2+
                # detected structurally without apksigner is unverified and must
                # never emit a confirmed modern-signing positive control.
                out_info["verification"] = "unverified_structural"
                out_info["verification_detail"] = (
                    "apksigner unavailable; APK Sig Block v2+ was detected "
                    "structurally without cryptographic verification"
                )
            return out_info
        out = (p.stdout or "") + (p.stderr or "")
        if _UNSIGNED_EVIDENCE_RE.search(out):
            state = "unsigned"
        elif _REJECT_EVIDENCE_RE.search(out):
            state = "invalid_signature"
        else:
            state = "verification_failed"
        return {
            "signer_dn": [],
            "schemes": [],
            "v1_only": False,
            "date_lines": [],
            "sha256_cert": "",
            "raw_tail": out[-600:],
            "source": "keytool",
            "verification": state,
            "verification_detail": out[-600:],
        }

    return {
        "error": "neither apksigner nor keytool found",
        "verification": "tool_unavailable",
        "signer_dn": [],
        "schemes": [],
        "v1_only": False,
    }


def _owns_decoded_manifest(dir_path: Path, apk_path: str, apk_sha256: str) -> bool:
    """True when *dir_path*'s decoded manifest belongs to the APK being read.

    A sibling work directory can hold another app's apktool tree (two targets
    under one work/), and borrowing its AndroidManifest.xml would attribute
    this APK's package name - and overwrite that app's inventory.json and
    apk.path marker - to the wrong app.  The stem directory is named after
    this APK's own file, so it is trusted; every other directory must prove
    ownership through its marker or a matching content hash.
    """
    marker = dir_path / "apk.path"
    if marker.is_file():
        try:
            return marker.read_text(errors="replace").strip() == apk_path
        except OSError:
            return False
    inv = C.read_json(dir_path / "inventory.json")
    if isinstance(inv, dict) and inv.get("sha256"):
        return inv.get("sha256") == apk_sha256
    return False


def inventory(apk: Path, cfg: C.Config | dict | None = None) -> dict:
    from . import aab as AAB

    apk = Path(apk)
    c = C.as_config(cfg)
    aab_meta: dict | None = None
    scan_apk = apk
    if AAB.is_aab(apk):
        scan_apk, aab_meta = AAB.resolve_aab_if_needed(apk, cfg=c)
    else:
        aab_meta = AAB.resolve_aab_meta(apk, cfg=c)

    canonical_apk = Path(str(aab_meta["source_aab"])) if aab_meta and aab_meta.get("source_aab") else apk
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=c, default=120) or 120)))
    deadline = time.monotonic() + float(budget_sec)
    data = {
        "file": str(canonical_apk),
        "name": canonical_apk.name,
        "size_bytes": canonical_apk.stat().st_size,
        "sha256": C.sha256_file(canonical_apk),
        "generated_at": C.now_iso(),
    }
    # Archive-level size gate (plain APK inputs only; the .aab path has its own
    # bounded extraction and is not gated here): above ``scan.max_apk_bytes``
    # the warning is recorded in the result so it survives into inventory.json,
    # and with ``scan.max_apk_bytes_strict`` the stage is refused before any
    # tool runs (the pipeline records the target ``not_run``).
    if not AAB.is_aab(canonical_apk):
        from .static_decode import apk_size_gate
        gate_msg = apk_size_gate(canonical_apk, c)
        if gate_msg:
            data["size_warnings"] = [gate_msg]
    if aab_meta:
        data["input_format"] = "aab"
        data["source_aab"] = str(canonical_apk)
        data["aab_mode"] = aab_meta.get("mode")
        data["aab_sha256"] = aab_meta.get("aab_sha256")
        data["scan_apk_sha256"] = C.sha256_file(scan_apk) if scan_apk.is_file() else ""
        data["cert_source"] = "extracted_apk"
        # Signing provenance of the original upload vs the scanned artifact:
        # the certificate evidence below describes the extracted/generated
        # scan APK, which is not the artifact a store would sign.  The .aab
        # itself carries no APK signing scheme, so its signing provenance
        # stays explicitly unestablished instead of being inherited from the
        # derived APK.
        data["signing_provenance"] = {
            "artifact": "derived_apk",
            "derivation": str(aab_meta.get("mode") or ""),
            "original_aab_signing": "not_established",
            "note": (
                "certificate evidence describes the extracted/generated scan APK; "
                "the original bundle's signing provenance is not established by "
                "this pipeline"
            ),
        }
        data["split_dynamic_limited"] = bool(aab_meta.get("split_dynamic_limited"))
        if aab_meta.get("limitation"):
            data["aab_limitation"] = aab_meta["limitation"]
    aapt = aapt_bin(c)
    if aapt:
        # aapt badging lines are parsed into the inventory record, so the
        # capture must stay byte-exact (masking opt-out); anything the report
        # renders from an artefact passes the render-time redaction pass.
        p = C.run([aapt, "dump", "badging", str(scan_apk)], deadline=deadline,
                  redact_output=False)
        if p.returncode == 0:
            data["badging"] = _parse_badging(p.stdout)
        else:
            data["badging_error"] = (p.stderr or p.stdout or "")[-300:]
    if not data.get("badging"):
        stem_slug = C.slugify(canonical_apk.stem)
        wd = C.work_dir(cfg=c)
        resolved_apk = str(canonical_apk.resolve())
        cands = [wd / stem_slug / "apktool" / "AndroidManifest.xml"]
        if wd.is_dir():
            for d in sorted(wd.iterdir()):
                if d.is_dir() and not d.name.startswith("."):
                    cands.append(d / "apktool" / "AndroidManifest.xml")
        for cand in cands:
            # Only this APK's own stem dir may lend a manifest unconditionally;
            # a sibling work directory must prove it belongs to this APK, or its
            # package would be borrowed from another app's decode.
            cand_dir = cand.parents[1]
            if not cand.exists():
                continue
            if cand_dir.name != stem_slug and not _owns_decoded_manifest(
                cand_dir, resolved_apk, data["sha256"]
            ):
                continue
            try:
                # Imported from the owning leaf, never from the ``static``
                # facade: inventory is itself a dependency of ``static``,
                # and reaching back through the facade would re-open the
                # lazy-import cycle (``static`` -> ``inventory`` -> ``static``).
                from .static_manifest import parse_manifest
                mf = parse_manifest(cand)
                pkg_attr = mf.get("package_attr")
                if pkg_attr:
                    sdk = mf.get("sdk", {})
                    lines = {
                        "package": [f"name='{pkg_attr}'"],
                        "sdkVersion": [str(sdk.get("minSdkVersion", ""))] if sdk.get("minSdkVersion") else [],
                        "targetSdkVersion": [str(sdk.get("targetSdkVersion", ""))] if sdk.get("targetSdkVersion") else [],
                    }
                    firsts = {k: v[0] if v else None for k, v in lines.items()}
                    data["badging"] = {"lines": lines, "firsts": firsts}
                    break
            except Exception:
                pass
    data["cert"] = _cert_info(scan_apk, cfg=c, deadline=deadline)
    pkg = _package_of(data) or ((aab_meta.get("package") or None) if aab_meta else None)
    data["package"] = pkg
    # The identity anchor: this block is what every other stage artefact and
    # the report loader compare against when they verify that their evidence
    # was produced for the build this work directory describes.
    try:
        from .assessment_context import TargetIdentity, assessment_block

        ident = TargetIdentity(
            canonical_path=str(canonical_apk),
            sha256=str(data.get("sha256") or ""),
            effective_sha256=str(data.get("scan_apk_sha256") or data.get("sha256") or ""),
            format=str(data.get("input_format") or canonical_apk.suffix.lstrip(".").lower() or "apk"),
            package=str(pkg or ""),
            display_path=canonical_apk.name,
            derivation=(
                "aab_universal"
                if str((aab_meta or {}).get("mode") or "") == "bundletool_universal"
                else ("aab_base_extract" if aab_meta else "original")
            ),
            derived=(
                ({"role": "scan_apk", "sha256": str(data["scan_apk_sha256"])},)
                if data.get("scan_apk_sha256")
                else ()
            ),
        )
        if ident.sha256:
            data["assessment"] = assessment_block(base=None, target=ident, cfg=c)
    except Exception as exc:  # pragma: no cover - identity must never fail inventory
        C.warn(f"could not record target identity: {C.redact(str(exc))[:120]}")
    slug = C.slugify(pkg or canonical_apk.stem)
    outdir = C.work_dir(cfg=c) / slug
    outdir.mkdir(parents=True, exist_ok=True)
    if aab_meta and aab_meta.get("extract_dir"):
        _, aab_meta = AAB.migrate_aab_extract(aab_meta, outdir, cfg=c)
    redacted = C.redact_data(data)
    C.write_json(outdir / "inventory.json", redacted)
    (outdir / "apk.path").write_text(str(canonical_apk.resolve()), encoding="utf-8")
    if pkg:
        C.update_work_index(canonical_apk, outdir, cfg=c)
    return redacted


def _package_of(data: dict) -> str | None:
    b = data.get("badging") or {}
    pkgs = b.get("lines", {}).get("package", [])
    if pkgs:
        m = re.search(r"name='([^']+)'", pkgs[0])
        if m:
            return m.group(1)
    return None


def package_of(apk: Path, cfg: C.Config | dict | None = None) -> str | None:
    """Read the package name straight from the APK via aapt badging.

    Used when no inventory.json exists yet (e.g. a standalone `dynamic` run on
    a fresh work dir) so the stage never falls back to "unknown.<stem>".
    """
    aapt = aapt_bin(cfg)
    if not aapt:
        return None
    budget_sec = max(1, int(round(C.stage_budget("inventory", cfg=cfg, default=120) or 120)))
    # The package name is regex-extracted from badging output, so the capture
    # must stay byte-exact (masking opt-out).
    p = C.run([aapt, "dump", "badging", str(apk)], timeout=budget_sec,
              redact_output=False)
    if p.returncode != 0:
        return None
    m = re.search(r"^package: name='([^']+)'", p.stdout or "", re.M)
    return m.group(1) if m else None
