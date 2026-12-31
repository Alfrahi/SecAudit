"""Conservative dependency reachability evidence for SCA advisories.

A known-vulnerability finding says "this component version matches an
advisory"; it says nothing about whether the application's own bytecode ever
touches the component.  This module adds that evidence without ever turning
presence or version into an exploitability claim.

The model is deliberately conservative:

* Every non-``unknown`` verdict requires call/link evidence: a bounded
  reference path through the decompiled bytecode (jadx Java/Kotlin sources,
  with the apktool smali tree as a complement), anchored on the manifest
  component classes the static stage's component graph already resolved.
* ``unknown`` dominates every ambiguous path: reflection or dynamic
  class-loading markers in app code, a package name that appears only inside
  string constants, a truncated reference index, a component whose classes
  are not visible in the decompiled output (obfuscated builds or
  runtime-loaded archives), a missing/unknown component version, and
  heuristic native identities all degrade to ``unknown`` with the reason.
* Native components (identified from ``.so`` version banners or ELF
  ``DT_SONAME``) never get a DEX-derived verdict: static linkage between JNI
  code and a bundled native library is not resolvable from Java references,
  so they stay ``unknown``.
* The verdict never changes severity, confidence, or CVSS, and vendor
  forks/backports are never resolved by it: a self-reported version banner
  matching an advisory range says nothing about which code actually shipped,
  which is why heuristic identities degrade to ``unknown`` too.

Verdicts are additive annotations on the existing SCA findings
(``reachability``, ``reachability_annotation``, ``reachability_evidence``);
findings that predate the model or cannot be resolved to a component carry no
reachability fields, which reads as ``unknown`` everywhere downstream.

Known limitation: entry anchors are the manifest component classes from the
component graph; the ``<application>`` class is not an anchor, so a reference
chain rooted there caps at ``referenced`` instead of the stronger
``reachable_from_app_entry`` (an under-claim, never an over-claim).
"""
from __future__ import annotations

import io
import re
import zipfile
from pathlib import Path
from typing import Any

from . import common as C
from . import rules_code as RC
from . import sbom as SB

REACH_SCHEMA_VERSION = "1.0"
MAX_CLASSES_JAR_BYTES = 25 * 1024 * 1024

# The fixed verdict vocabulary.  ``reachable_from_app_entry`` implies
# ``referenced`` (an entry path is a reference path); absence of the field on
# a finding reads as ``unknown`` everywhere downstream.
REACHABILITY_VALUES = ("referenced", "reachable_from_app_entry", "not_referenced", "unknown")
PATCH_STATUS_VALUES = ("patched", "backported", "unpatched", "unknown")

# Bounded scan: the index is a safety net over decompiler output, not a whole
# program analysis, so every dimension is capped and a cap hit degrades
# negative verdicts to ``unknown`` (positive verdicts stand on their evidence).
MAX_FILES = 20_000
MAX_TOTAL_BYTES = 256 * 1024 * 1024
MAX_EDGES = 120_000
MAX_INBOUND_PER_CLASS = 200
MAX_HOPS = 4
MAX_VISITED_CLASSES = 5_000
MAX_NAMES_PER_FILE = 4_000
MAX_EVIDENCE_ITEMS = 6
MAX_MENTION_FILES = 5
MAX_MARKER_FILES = 5

# Dotted Java/Kotlin identifiers: a lowercase package-style head followed by
# at least one dotted segment.  Matches imports, qualified types, and the
# class-name strings reflection would use - all of them are references for
# this model's purposes.
_DOTTED_NAME_RE = re.compile(r"\b([a-z][a-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)\b")
# Smali type descriptors and class directives.
_SMALI_TYPE_RE = re.compile(r"\bL([a-zA-Z][a-zA-Z0-9/$_-]*);")
_SMALI_CLASS_RE = re.compile(r"^\.class\b[^\n]*?\s(L[^;\s]+);", re.MULTILINE)
# Smali rel paths carry their root directory (``smali/``, ``smali_classes2/``);
# the app-package prefix check compares the class's path *inside* the root.
_SMALI_ROOT_PREFIX_RE = re.compile(r"^smali(?:_classes\d+)?/")
# Dynamic class-loading / reflective-name markers, in both Java and smali
# spellings.  Their presence in app code makes any "no references" verdict
# unsafe: a name can be assembled at runtime and resolved reflectively.
_DYNAMIC_LOAD_RE = re.compile(
    r"Class\.forName\s*\(|Class;->forName\(|"
    r"\bloadClass\s*\(|->loadClass\(|"
    r"\b(?:DexClassLoader|InMemoryDexClassLoader|PathClassLoader|DelegateLastClassLoader)\b"
)

_IGNORED_VERSIONS = frozenset({
    "", "unspecified", "null", "none", "unknown", "n/a", "na",
})


def enabled(cfg: C.Config | dict | None) -> bool:
    """True unless ``sca.reachability.enabled`` is explicitly disabled."""
    val = C.as_config(cfg).get("sca.reachability.enabled", True)
    if isinstance(val, str):
        return val.strip().lower() in ("1", "true", "yes", "on")
    return bool(val)


class _CodeIndex:
    """Bounded class/reference index over decompiled JVM bytecode.

    ``inbound`` maps a class to the classes whose file references it, so
    reachability can be answered by walking *backwards* from a component's
    classes towards manifest entry points and application code.  Both the
    per-target inbound lists and the global edge budget are capped; hitting a
    cap sets ``truncated`` and disqualifies negative verdicts only.
    """

    def __init__(self, app_package: str, extra_skip: list[str] | None) -> None:
        self._app_package = app_package
        self._extra_skip = list(extra_skip or [])
        # Positive knowledge of application code: the declared package prefix.
        # Unclassified packages fall back to the shared classifier's "app",
        # but only prefix-matching files count as an application-code hit for
        # a reachability claim - an unknown package must never become one.
        self._app_prefix = (
            app_package.strip().replace(".", "/").strip("/") + "/" if app_package.strip() else ""
        )
        self.classes: dict[str, str] = {}  # fqcn -> rel file (first wins)
        self.file_class: dict[str, str] = {}  # rel file -> fqcn
        self.inbound: dict[str, list[tuple[str, str]]] = {}  # fqcn -> [(src, file)]
        self.origins: dict[str, str] = {}  # fqcn -> app|sdk|platform
        self.app_classes: set[str] = set()  # classes positively under the app package
        self.prefix_mentions: dict[str, list[str]] = {}  # dotted prefix -> [files]
        self.dynamic_marker_files: list[str] = []  # app-origin files with markers
        self.files_scanned = 0
        self.bytes_scanned = 0
        self.edges = 0
        self.truncated = False

    def _origin_of_file(self, rel: str) -> str:
        origin, _pkg = RC.classify_path(
            rel, app_package=self._app_package, extra=self._extra_skip)
        return origin

    def add_class(self, fqcn: str, rel_file: str) -> None:
        if not fqcn:
            return
        # Every enumerated file maps to its class, even when the class was
        # already registered from another tree (jadx and apktool both carry
        # the same class): its references attribute to the same class, and a
        # duplicate tree must never read as a coverage hole.
        self.file_class[rel_file] = fqcn
        if fqcn in self.classes:
            return
        self.classes[fqcn] = rel_file
        self.origins[fqcn] = self._origin_of_file(rel_file)
        check_rel = _SMALI_ROOT_PREFIX_RE.sub("", rel_file, count=1)
        if self._app_prefix and check_rel.startswith(self._app_prefix):
            self.app_classes.add(fqcn)
        elif not self._app_prefix and self.origins[fqcn] == "app":
            # No declared package to anchor on: the shared classifier's
            # fallback is the only signal available.
            self.app_classes.add(fqcn)

    def add_edge(self, src: str, dst: str, rel_file: str) -> None:
        if self.edges >= MAX_EDGES:
            self.truncated = True
            return
        if src == dst:
            return
        lst = self.inbound.setdefault(dst, [])
        if len(lst) >= MAX_INBOUND_PER_CLASS:
            self.truncated = True
            return
        for existing_src, _f in lst:
            if existing_src == src:
                return
        lst.append((src, rel_file))
        self.edges += 1

    def add_mention(self, prefix: str, rel_file: str) -> None:
        files = self.prefix_mentions.setdefault(prefix, [])
        if rel_file not in files and len(files) < MAX_MENTION_FILES:
            files.append(rel_file)

    def add_dynamic_marker(self, rel_file: str) -> None:
        if rel_file not in self.dynamic_marker_files and len(self.dynamic_marker_files) < MAX_MARKER_FILES:
            self.dynamic_marker_files.append(rel_file)

    def prefix_has_edges(self, prefix: str) -> bool:
        """True when any inbound edge lands inside *prefix*'s package tree."""
        needle = prefix + "."
        for dst in self.inbound:
            if dst == prefix or dst.startswith(needle):
                return True
        return False

    def resolve(self, dotted: str) -> str | None:
        """Resolve a dotted name to a known class, longest prefix first.

        ``com.example.Foo.Helper`` resolves to ``com.example.Foo`` when the
        nested form is not itself a known class; names that resolve to
        nothing are not references this model can vouch for.
        """
        cand = dotted
        while cand:
            if cand in self.classes:
                return cand
            idx = cand.rfind(".")
            if idx <= 0:
                return None
            cand = cand[:idx]
        return None


def _jadx_fqcn(rel: str) -> str:
    """Class FQCN from a jadx source path (``com/example/Foo.java``)."""
    for ext in (".java", ".kt"):
        if rel.endswith(ext):
            return rel[: -len(ext)].replace("/", ".")
    return rel.replace("/", ".")


def _build_code_index(
    jadx_sources: Path | None,
    smali_roots: list[Path],
    *,
    app_package: str,
    extra_skip: list[str] | None,
) -> tuple[_CodeIndex, list[tuple[Path, str]], list[tuple[Path, str, str]]]:
    """Build the bounded reference index from jadx sources and smali roots.

    Returns the index plus the enumerated jadx/smali files so the caller can
    run the targeted mention pass without re-walking the trees.
    """
    index = _CodeIndex(app_package, extra_skip)
    jadx_files: list[tuple[Path, str]] = []
    smali_files: list[tuple[Path, str, str]] = []

    if jadx_sources is not None and jadx_sources.is_dir():
        for p in sorted(jadx_sources.rglob("*")):
            if len(jadx_files) >= MAX_FILES:
                index.truncated = True
                break
            if p.is_symlink() or not p.is_file() or p.suffix not in (".java", ".kt"):
                continue
            rel = p.relative_to(jadx_sources).as_posix()
            jadx_files.append((p, rel))
            index.add_class(_jadx_fqcn(rel), rel)

    for root in smali_roots:
        if not root.is_dir():
            continue
        for p in sorted(root.rglob("*.smali")):
            if len(smali_files) >= MAX_FILES:
                index.truncated = True
                break
            if p.is_symlink() or not p.is_file():
                continue
            rel = f"{root.name}/{p.relative_to(root).as_posix()}"
            smali_files.append((p, rel, root.name))
        if len(smali_files) >= MAX_FILES:
            index.truncated = True
            break

    # Smali class declarations need the file body: read the head once for the
    # ``.class`` directive (the reference pass below reads the full text).
    for p, rel, _root_name in smali_files:
        try:
            head = p.read_text(encoding="utf-8", errors="replace")[:4096]
        except OSError:
            # The file's references cannot be attributed to a class, so the
            # index is honestly partial and negative verdicts must degrade.
            index.truncated = True
            continue
        m = _SMALI_CLASS_RE.search(head)
        raw = m.group(1) if m else ""
        if not raw:
            index.truncated = True
            continue
        # ``raw`` keeps its leading ``L`` descriptor marker but no ``;``.
        index.add_class(raw[1:].replace("/", "."), rel)

    return index, jadx_files, smali_files


def _scan_references(
    index: _CodeIndex,
    jadx_files: list[tuple[Path, str]],
    smali_files: list[tuple[Path, str, str]],
) -> None:
    """Extract reference edges and dynamic-loading markers from every file."""
    def _scan(rel: str, text: str, is_smali: bool) -> None:
        index.files_scanned += 1
        index.bytes_scanned += len(text)
        if index.bytes_scanned > MAX_TOTAL_BYTES:
            index.truncated = True
            return
        src_fq = index.file_class.get(rel)
        if src_fq is None:
            # An enumerated file whose class was never registered: whatever
            # it references is invisible to the index, so absence of a
            # reference is not proven.
            index.truncated = True
            return
        names: set[str] = set()
        if is_smali:
            for m in _SMALI_TYPE_RE.finditer(text):
                names.add(m.group(1).replace("/", "."))
        else:
            for i, m in enumerate(_DOTTED_NAME_RE.finditer(text)):
                if i >= MAX_NAMES_PER_FILE:
                    index.truncated = True
                    break
                names.add(m.group(1))
        if _DYNAMIC_LOAD_RE.search(text) and index.origins.get(src_fq) == "app":
            index.add_dynamic_marker(rel)
        for name in names:
            resolved = index.resolve(name)
            if resolved is not None:
                index.add_edge(src_fq, resolved, rel)

    for p, rel in jadx_files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _scan(rel, text, is_smali=False)
    for p, rel, _root_name in smali_files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _scan(rel, text, is_smali=True)


def _mention_pattern(prefix: str) -> re.Pattern[str]:
    """Boundary-guarded matcher for a package name in bytecode text.

    Dotted occurrences (Java sources, reflection strings) and smali type
    descriptors both count.  A following ``.`` is allowed (wildcard imports
    and partially-built reflective names), a following identifier character
    is not (a longer unrelated package must not match).
    """
    dotted = re.escape(prefix)
    smali = re.escape(prefix.replace(".", "/"))
    return re.compile(
        rf"(?<![A-Za-z0-9_$]){dotted}(?![A-Za-z0-9_])"
        rf"|(?<![A-Za-z0-9_/$])L{smali}(?:/[$A-Za-z0-9_-]+)*[;$]"
    )


def _scan_prefix_mentions(
    index: _CodeIndex,
    jadx_files: list[tuple[Path, str]],
    smali_files: list[tuple[Path, str, str]],
    prefixes: list[str],
) -> None:
    """Record files whose text mentions a component package name.

    A package name that appears in the bytecode but never resolved to a
    reference edge (a string constant, typically) means reflective access
    cannot be excluded, so the component's negative verdict must degrade to
    ``unknown``.  Only run for prefixes that accumulated no reference edges,
    which keeps the extra pass bounded and rare, and not at all once the
    index is truncated (negatives are unknown regardless, so the extra pass
    would only burn reads).  The component's own files never count: their
    package declarations and internal cross-references are not external
    references.
    """
    if index.truncated:
        return
    pending = [p for p in prefixes if not index.prefix_has_edges(p)]
    if not pending:
        return
    matchers = [(p, _mention_pattern(p)) for p in pending]

    def _own_file(rel: str, prefix: str) -> bool:
        cls = index.file_class.get(rel)
        return bool(cls) and (cls == prefix or cls.startswith(prefix + "."))

    def _check(rel: str, text: str) -> None:
        for prefix, pat in matchers:
            if _own_file(rel, prefix):
                continue
            if pat.search(text):
                index.add_mention(prefix, rel)

    for p, rel in jadx_files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _check(rel, text)
    for p, rel, _root_name in smali_files:
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        _check(rel, text)


def _dep_component_key(dep: dict) -> tuple[str, str]:
    """The canonical ``(group, artifact)`` a dependency record stands for."""
    group = str(dep.get("group") or "").strip()
    artifact = str(dep.get("artifact") or "").strip()
    if not (group and artifact):
        extracted = SB._extract_maven_from_identifiers(dep)
        if extracted is not None:
            group, artifact = extracted
    if not (group and artifact):
        return "", ""
    canon = SB.OSV.MAVEN_COORDINATE_ALIASES.get((group, artifact), (group, artifact))
    return canon


def _package_prefix_candidates(group: str, artifact: str) -> list[str]:
    """Candidate Java package prefixes for a Maven coordinate.

    The authoritative source is the inverted DEX-signature marker table (a
    marker like ``Lokhttp3/`` is exactly the package prefix the library
    occupies); the group-as-package spelling is a common fallback.  Every
    candidate is verified against the scanned class inventory before it can
    back a verdict, so a wrong guess degrades to ``unknown`` instead of
    claiming an unreachability the code cannot support.
    """
    out: list[str] = []
    seen: set[str] = set()

    def _add(prefix: str) -> None:
        prefix = str(prefix or "").strip().strip(".")
        if prefix and prefix not in seen:
            seen.add(prefix)
            out.append(prefix)

    for pkg_prefix, p_group, p_artifact in SB._PACKAGE_MAVEN_PREFIXES:
        canon = SB.OSV.MAVEN_COORDINATE_ALIASES.get((p_group, p_artifact), (p_group, p_artifact))
        if canon == (group, artifact):
            _add(pkg_prefix)
    _add(group)
    return out


def _confirmed_prefixes(candidates: list[str], index: _CodeIndex) -> list[str]:
    """Keep only prefixes that own at least one class in the scanned inventory."""
    out: list[str] = []
    for prefix in candidates:
        needle = prefix + "."
        for cls in index.classes:
            if cls == prefix or cls.startswith(needle):
                out.append(prefix)
                break
    return out


MAX_ARCHIVE_ENTRIES = 8_000
MAX_ARCHIVE_PACKAGES = 200


def _archive_package_candidates(
    base: Path,
    rec: dict,
    index: _CodeIndex,
) -> tuple[list[str], bool]:
    """Package prefixes read from the component's own bundled archive.

    A Maven group is only a *candidate* Java package; the authoritative
    package layout is the class-entry path list inside the archive the
    component was identified from (the SCA stage's own bounded extraction
    under ``<work>/jars``).  A group like ``commons-collections`` whose
    classes live under ``org.apache.commons.collections`` resolves here
    without any hardcoded mapping.  Returns ``(confirmed_prefixes,
    entries_truncated)``; every candidate is still verified against the
    scanned inventory, and a truncated entry list degrades negative
    verdicts like any other partial index.
    """
    name = Path(str(rec.get("fileName") or "").replace("\\", "/")).name.strip()
    if not name.lower().endswith((".jar", ".aar")):
        return [], False
    jars_dir = base / "jars"
    if not jars_dir.is_dir():
        return [], False
    archive: Path | None = None
    for candidate in sorted(jars_dir.iterdir()):
        if candidate.is_symlink():
            # The extraction step writes regular files only; a symlink at the
            # expected name is not the component's archive and must never be
            # followed out of the work directory.
            continue
        if candidate.name.lower() == name.lower():
            archive = candidate
            break
    if archive is None or not archive.is_file():
        return [], False

    truncated = False
    packages: set[str] = set()

    def _collect(zf: zipfile.ZipFile) -> None:
        nonlocal truncated
        for i, entry_name in enumerate(zf.namelist()):
            if i >= MAX_ARCHIVE_ENTRIES:
                truncated = True
                break
            if not entry_name.endswith(".class"):
                continue
            parent = entry_name.replace("\\", "/").rsplit("/", 1)[0] if "/" in entry_name else ""
            if parent:
                packages.add(parent.replace("/", "."))

    try:
        with zipfile.ZipFile(archive) as zf:
            _collect(zf)
            if not packages and name.lower().endswith(".aar"):
                # An AAR's classes live in a nested classes.jar.
                classes_info = zf.getinfo("classes.jar") if "classes.jar" in zf.namelist() else None
                if classes_info is not None and classes_info.file_size > MAX_CLASSES_JAR_BYTES:
                    # The nested archive was not inspected at all, so the
                    # absence of package evidence must read as truncated
                    # rather than as a complete scan that found nothing.
                    truncated = True
                elif classes_info is not None:
                    with zf.open(classes_info) as fp:
                        nested = io.BytesIO(fp.read(MAX_CLASSES_JAR_BYTES))
                    with zipfile.ZipFile(nested) as nz:
                        _collect(nz)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError):
        return [], True

    # Longest packages first, so confirming a deep package does not hide a
    # shallower sibling that also carries classes.
    ordered = sorted(packages, key=lambda p: (-p.count("."), p))[:MAX_ARCHIVE_PACKAGES]
    if len(packages) > MAX_ARCHIVE_PACKAGES:
        truncated = True
    return _confirmed_prefixes(ordered, index), truncated


def _component_classes(prefixes: list[str], index: _CodeIndex) -> list[str]:
    """Every scanned class inside any of *prefixes*' package trees."""
    needle_pairs = [(p, p + ".") for p in prefixes]
    out: list[str] = []
    for cls in sorted(index.classes):
        for prefix, needle in needle_pairs:
            if cls == prefix or cls.startswith(needle):
                out.append(cls)
                break
    return out


def _file_stem(name: str) -> str:
    """Archive-name stem of a dependency/location string (lowercased)."""
    stem = Path(str(name or "").replace("\\", "/")).name.lower().strip()
    for ext in (".jar", ".aar", ".dex", ".so"):
        if stem.endswith(ext):
            return stem[: -len(ext)]
    return stem


def _version_stripped_stem(stem: str, version: str) -> str:
    """Drop a trailing version qualifier from an archive stem."""
    version = str(version or "").strip().lower()
    if version and stem.endswith("-" + version):
        return stem[: -(len(version) + 1)]
    return SB._stem_without_version(stem)


def _finding_dep_names(finding: dict) -> list[str]:
    """Candidate component names a finding reports, prefix-normalized.

    dependency-check names archive-inside-archive dependencies
    ``<project>: <entry>``, so the tail after the last ``": "`` is the real
    file name; purl/coordinate forms carry no such prefix and pass through.
    """
    out: list[str] = []
    for key in ("dependency", "location"):
        val = str(finding.get(key) or "").strip()
        if not val:
            continue
        if ": " in val:
            tail = val.rsplit(": ", 1)[-1].strip()
            if tail and "." in tail:
                out.append(tail)
        if val not in out:
            out.append(val)
    return out


def _dep_record_for_finding(finding: dict, records: list[dict]) -> dict | None:
    """Match one advisory finding to its component record in the inventory.

    Matching uses the same coordinate/bare-token normalization the CVE
    dedupe uses, so an advisory whose ``dependency`` names the archive file
    still resolves to the merged record that carries the Maven coordinates.
    Unresolvable findings match nothing and stay unannotated (unknown).
    """
    coord, bare = SB.cve_component_tokens(finding)
    if coord:
        for rec in records:
            rg, ra = _dep_component_key(rec)
            if rg and ra and f"{rg}:{ra}".lower() == coord:
                return rec

    version = str(finding.get("version") or "").strip()
    names = _finding_dep_names(finding)
    tokens: list[str] = []
    if bare and bare.strip():
        tokens.append(bare.strip())
    for name in names:
        name_coord, name_bare = SB.cve_component_tokens({"dependency": name, "version": version})
        if name_bare and name_bare.strip() and name_bare.strip() not in tokens:
            tokens.append(name_bare.strip())
        stem = _version_stripped_stem(_file_stem(name), version)
        if stem and stem not in tokens:
            tokens.append(stem)

    if tokens:
        for rec in records:
            _rg, ra = _dep_component_key(rec)
            rec_stem = _file_stem(str(rec.get("fileName") or ""))
            rec_stem_no_ver = _version_stripped_stem(rec_stem, str(rec.get("version") or ""))
            for token in tokens:
                if (ra and ra.lower() == token) or token in (rec_stem, rec_stem_no_ver):
                    return rec
    return None


def _component_graph_entry_classes(graph: dict[str, Any] | None) -> tuple[set[str], bool]:
    """Manifest component classes usable as entry anchors, plus availability.

    Every enabled manifest component is an anchor, exported or not: the
    framework instantiates non-exported components too, so code they call
    runs without any further user interaction.  Disabled components cannot
    be entered and anchor nothing.
    """
    if not isinstance(graph, dict):
        return set(), False
    nodes = graph.get("components")
    if graph.get("enabled") is False or not isinstance(nodes, list):
        return set(), False
    out: set[str] = set()
    for node in nodes:
        if not isinstance(node, dict):
            continue
        if node.get("enabled") is False or node.get("enabled_attr") == "false":
            continue
        cid = str(node.get("id") or "").strip()
        if cid:
            out.add(cid)
    return out, True


def _reverse_paths(
    start: list[str],
    index: _CodeIndex,
    entry_classes: set[str],
    *,
    max_hops: int = MAX_HOPS,
) -> tuple[str | None, list[dict[str, Any]], bool]:
    """Walk inbound references from a component's classes towards app code.

    Returns ``(kind, path, walk_truncated)`` where ``kind`` is ``entry`` when
    the walk reached a manifest entry-point class, ``app`` when it reached
    application-origin code, and ``None`` when the bounded walk exhausted
    without either.  ``path`` carries the reference links from the reached
    class back to the component class; evidence always accompanies a
    non-None kind.  ``walk_truncated`` marks a walk cut by its visited-class
    budget, which makes the absence of a hit ambiguous.
    """
    parents: dict[str, tuple[str, str]] = {}  # cls -> (next hop towards component, file)
    visited = set(start)
    frontier = list(start)
    found_app: str | None = None
    found_entry: str | None = None
    walk_truncated = False

    for cls in start:
        if cls in entry_classes:
            return "entry", [{"kind": "entry_point", "class": cls}], False

    for _hop in range(max(1, max_hops)):
        nxt: list[str] = []
        for cls in frontier:
            for src, rel_file in index.inbound.get(cls, ()):
                if src in visited:
                    continue
                visited.add(src)
                parents[src] = (cls, rel_file)
                if found_entry is None and src in entry_classes:
                    found_entry = src
                if found_app is None and src in index.app_classes:
                    found_app = src
                nxt.append(src)
            if len(visited) >= MAX_VISITED_CLASSES:
                walk_truncated = True
                break
        if found_entry is not None or walk_truncated or not nxt:
            break
        frontier = nxt

    hit = found_entry or found_app
    if hit is None:
        return None, [], walk_truncated
    kind = "entry" if hit in entry_classes else "app"
    path: list[dict[str, Any]] = []
    cursor = hit
    while cursor in parents and len(path) < MAX_EVIDENCE_ITEMS:
        nxt_cls, rel_file = parents[cursor]
        path.append({"kind": "reference", "from": cursor, "to": nxt_cls, "file": rel_file})
        cursor = nxt_cls
    return kind, path, walk_truncated


def _has_inbound_from_outside(component_classes: list[str], index: _CodeIndex) -> bool:
    """True when any component class is referenced from outside its own tree."""
    inside = set(component_classes)
    for cls in component_classes:
        for src, _f in index.inbound.get(cls, ()):
            if src not in inside:
                return True
    return False


def _is_ignored_version(version: str) -> bool:
    """True when the recorded version cannot pin a concrete build."""
    return str(version or "").strip().lower() in _IGNORED_VERSIONS


def _code(name: Any) -> str:
    """Make a dex/archive-derived identifier safe inside annotation prose.

    Class and file names come from the target under audit; a backtick in one
    would open an unbalanced code span in the rendered annotation, so it is
    swapped exactly like the report renderer's own prose-code helper.
    """
    return str(name or "").replace("`", "'")


def _component_is_native(dep: dict) -> bool:
    """True when the component identity comes from a native binary heuristic."""
    src = str(dep.get("source") or "").strip().lower()
    file_name = str(dep.get("fileName") or "").strip().lower()
    return src == "native-binary" or file_name.endswith(".so")


def _verdict_for_component(
    dep: dict,
    index: _CodeIndex,
    entry_classes: set[str],
    *,
    graph_available: bool,
    sources_available: bool,
    prefixes: list[str] | None = None,
) -> dict[str, Any]:
    """Compute the conservative reachability verdict for one component.

    Returns a dict with ``verdict``, ``annotation`` and (for non-unknown
    verdicts) ``evidence``.  Every ambiguous condition degrades to
    ``unknown`` and names the reason, so a reader can always tell why no
    claim was made.
    """
    component_name = (
        f"{dep.get('group')}.{dep.get('artifact')}"
        if dep.get("group") and dep.get("artifact")
        else str(dep.get("artifact") or dep.get("fileName") or "unknown component")
    )

    def _unknown(annotation: str) -> dict[str, Any]:
        return {"verdict": "unknown", "annotation": f"({annotation})"}

    # Native identity: the advisory rides a version banner or ELF SONAME, and
    # JNI/static linkage between app code and a bundled .so is not resolvable
    # from Java references.  Vendor forks/backports are invisible to the
    # self-reported version too, so no DEX-derived claim is safe here.
    if _component_is_native(dep):
        return _unknown(
            f"native component ({_code(component_name)}) identified from a binary "
            "banner/SONAME; native static linkage is not resolvable from DEX "
            "references"
        )

    version = str(dep.get("version") or "").strip()
    if _is_ignored_version(version):
        return _unknown(
            f"component version unknown; the advisory cannot be tied to a "
            f"concrete build of {_code(component_name)}"
        )

    if not sources_available:
        return _unknown(
            "decompiled sources unavailable; reference scan not possible"
        )

    if prefixes is None:
        group, artifact = _dep_component_key(dep)
        prefixes = _confirmed_prefixes(_package_prefix_candidates(group, artifact), index)
    component_classes = _component_classes(prefixes, index)
    if not prefixes or not component_classes:
        return _unknown(
            f"no classes of {_code(component_name)} found in the decompiled bytecode; "
            "the bundled archive may be loaded at runtime or the build may be "
            "obfuscated"
        )

    kind, path, walk_truncated = _reverse_paths(component_classes, index, entry_classes)
    if kind == "entry":
        if path and path[0].get("kind") == "entry_point":
            # A component class is itself a manifest entry point (an SDK
            # provider, for example): the framework instantiates it directly.
            return {
                "verdict": "reachable_from_app_entry",
                "annotation": (
                    f"component class is itself a manifest entry point of {_code(component_name)}"
                ),
                "evidence": path[:MAX_EVIDENCE_ITEMS],
            }
        entry_cls = str(path[0].get("from") or "") if path else ""
        evidence: list[dict[str, Any]] = []
        if entry_cls:
            evidence.append({"kind": "entry_point", "class": entry_cls})
        evidence.extend(path)
        return {
            "verdict": "reachable_from_app_entry",
            "annotation": (
                f"referenced from manifest entry point `{_code(entry_cls)}` via "
                f"{len(path)} reference hop(s) into {_code(component_name)}"
            ),
            "evidence": evidence[:MAX_EVIDENCE_ITEMS],
        }
    if kind == "app":
        head = str(path[0].get("from") or "") if path else ""
        entry_note = (
            "no path from a manifest entry point within "
            f"{MAX_HOPS} reference hops"
            if graph_available
            else "component graph unavailable; entry-path not evaluated"
        )
        return {
            "verdict": "referenced",
            "annotation": (
                f"referenced from application code (`{_code(head)}` references "
                f"{_code(component_name)}); {entry_note}"
            ),
            "evidence": path[:MAX_EVIDENCE_ITEMS],
        }

    # No entry or app-code hit.  A bounded walk that was cut (visited-class
    # budget) leaves the question open; so does any inbound reference whose
    # chain never reached app code within the hop bound.
    if walk_truncated:
        return _unknown(
            f"reference walk exceeded its class budget around {_code(component_name)}; "
            "absence of an app-code path is not proven"
        )
    if _has_inbound_from_outside(component_classes, index):
        return _unknown(
            f"{_code(component_name)} is referenced only from bundled libraries; no "
            f"application code or manifest entry point within {MAX_HOPS} "
            "reference hops"
        )

    # Candidate negative verdict: every unreachability precondition must hold.
    blockers: list[str] = []
    if index.truncated:
        blockers.append("reference index truncated by scan caps")
    if index.dynamic_marker_files:
        markers = ", ".join(_code(f) for f in index.dynamic_marker_files[:MAX_MARKER_FILES])
        blockers.append(f"app code contains dynamic class-loading markers ({markers})")
    mentioned = [p for p in prefixes if index.prefix_mentions.get(p)]
    if mentioned:
        files = sorted({_code(f) for p in mentioned for f in index.prefix_mentions[p]})
        blockers.append(f"package name appears in string constant(s) in {', '.join(files[:MAX_MENTION_FILES])}")
    if blockers:
        return _unknown(
            f"no static references to {_code(component_name)} found, but "
            + "; ".join(blockers)
        )

    return {
        "verdict": "not_referenced",
        "annotation": (
            f"no references to {', '.join(_code(p) for p in prefixes[:3])}"
            + (f" (+{len(prefixes) - 3} more package(s))" if len(prefixes) > 3 else "")
            + f" found across {index.files_scanned} scanned file(s) "
            f"({len(component_classes)} component class(es) present); no "
            "dynamic class-loading markers in app code"
        ),
        "evidence": [{
            "kind": "negative_scan",
            "files_scanned": index.files_scanned,
            "component_classes": len(component_classes),
            "dynamic_loading_markers": False,
            "truncated": False,
        }],
    }


def _resolve_smali_roots(base: Path) -> list[Path]:
    """Existing apktool smali roots under the work directory, dex order first."""
    ap = base / "apktool"
    if not ap.is_dir():
        return []
    roots: list[tuple[int, int, Path]] = []
    for p in ap.glob("smali*"):
        if not p.is_dir():
            continue
        m = re.fullmatch(r"smali(?:_classes(\d+))?", p.name)
        if not m:
            continue
        roots.append((0, 0, p) if not m.group(1) else (1, int(m.group(1)), p))
    return [p for _a, _b, p in sorted(roots, key=lambda t: (t[0], t[1]))]


def _record_key(rec: dict) -> tuple[str, str, str]:
    """Identity key for one dependency record (coordinates + file name)."""
    return (
        str(rec.get("group") or ""),
        str(rec.get("artifact") or ""),
        Path(str(rec.get("fileName") or "").replace("\\", "/")).name.lower(),
    )


def _verdict_counts(findings: list[dict]) -> dict[str, int]:
    """Verdict tally over the advisory findings the annotator considers."""
    counts = {v: 0 for v in REACHABILITY_VALUES}
    for f in findings:
        if not isinstance(f, dict):
            continue
        if not str(f.get("rule_id") or "").upper().startswith("SCA-"):
            continue
        verdict = str(f.get("reachability") or "").strip()
        if verdict in counts:
            counts[verdict] += 1
        else:
            counts["unknown"] += 1
    return counts


def classify_patch_evidence(
    dep: dict[str, Any],
    finding: dict[str, Any] | None = None,
    *,
    curated: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Separate vendor distribution/patch evidence from an upstream advisory version.

    Trust boundary: ``patched`` and ``backported`` claims may come **only**
    from the explicit ``curated`` parameter supplied by an operator- or
    vendor-curated source (never from parsed APK, JAR, POM, or engine-emitted
    fields on ``dep``).  If ``dep`` itself carries ``patch_evidence`` or
    ``distribution`` keys without a matching ``curated`` record, they are
    ignored and reported as ``unknown`` so an untrusted artifact can never
    suppress its own advisories by forging patch claims.  Native
    banner/SONAME identities are never assumed unpatched or patched from their
    self-reported upstream version alone.
    """
    del finding
    raw = curated if isinstance(curated, dict) else None
    if isinstance(raw, dict):
        status = str(raw.get("status") or "").strip().lower()
        vendor = C.redact(str(raw.get("vendor") or "").strip())[:80]
        evidence = C.redact(str(raw.get("evidence") or "").strip())[:240]
        distro_pkg = C.redact(str(raw.get("distro_package") or "").strip())[:120]
        fixed_in = C.redact(str(raw.get("fixed_in") or "").strip())[:80]
        if status in ("patched", "backported"):
            if not evidence:
                return {
                    "status": "unknown",
                    "basis": "distribution_metadata",
                    "vendor": vendor,
                    "reason": (
                        f"curated distribution metadata claimed {status!r} without "
                        "supporting evidence; treating patch state as unknown"
                    ),
                }
            out: dict[str, Any] = {
                "status": status,
                "basis": "distribution_metadata",
                "evidence": evidence,
            }
            if vendor:
                out["vendor"] = vendor
            if distro_pkg:
                out["distro_package"] = distro_pkg
            if fixed_in:
                out["fixed_in"] = fixed_in
            return out
        if status == "unpatched":
            out = {
                "status": "unpatched",
                "basis": "distribution_metadata",
            }
            if vendor:
                out["vendor"] = vendor
            if evidence:
                out["evidence"] = evidence
            if distro_pkg:
                out["distro_package"] = distro_pkg
            if fixed_in:
                out["fixed_in"] = fixed_in
            return out
    untrusted_present = isinstance(dep.get("patch_evidence"), dict) or isinstance(
        dep.get("distribution"), dict
    )
    if untrusted_present:
        return {
            "status": "unknown",
            "basis": "untrusted_metadata_ignored",
            "reason": (
                "patch_evidence/distribution fields on the dependency record "
                "were ignored; only curated vendor/operator metadata can "
                "establish patch status"
            ),
        }
    identity = dep.get("identity") if isinstance(dep.get("identity"), dict) else {}
    if _component_is_native(dep) or bool(identity.get("heuristic")):
        return {
            "status": "unknown",
            "basis": "native_banner_or_soname",
            "reason": (
                "upstream version banner/SONAME does not distinguish vendor "
                "forks or backported patches"
            ),
        }
    return {
        "status": "unknown",
        "basis": "upstream_version_only",
        "reason": (
            "matched upstream version only; no vendor distribution patch "
            "evidence recorded"
        ),
    }


def _lookup_curated_patch_evidence(
    dep: dict[str, Any],
    curated_map: dict[str, dict[str, Any]] | None,
) -> dict[str, Any] | None:
    """Resolve curated patch evidence for ``dep`` by coordinate/version key."""
    if not isinstance(curated_map, dict) or not curated_map:
        return None
    group, artifact = _dep_component_key(dep)
    version = str(dep.get("version") or "").strip()
    candidates: list[str] = []
    if group and artifact:
        coord = f"{group}:{artifact}".lower()
        if version:
            candidates.append(f"{coord}:{version.lower()}")
        candidates.append(coord)
    if artifact:
        art_l = artifact.lower()
        if version:
            candidates.append(f"{art_l}:{version.lower()}")
        candidates.append(art_l)
    normalized = {str(k).strip().lower(): v for k, v in curated_map.items() if isinstance(v, dict)}
    for key in candidates:
        rec = normalized.get(key)
        if rec is not None:
            return rec
    return None


def annotate_findings(
    findings: list[dict],
    dependencies: list[dict],
    *,
    base: Path,
    cfg: C.Config | dict | None = None,
    app_package: str = "",
    deadline: C.StageDeadline | None = None,
    patch_evidence_by_component: dict[str, dict[str, Any]] | None = None,
) -> tuple[list[dict], dict]:
    """Annotate SCA advisory findings with conservative reachability verdicts.

    Returns ``(findings, coverage)``.  Findings are annotated in place with
    ``reachability`` / ``reachability_annotation`` / ``reachability_evidence``
    when a verdict could be computed; any reachability fields a finding
    carried on input are stripped first, so after the pass an advisory either
    carries a fresh evidence-backed verdict or no reachability fields at all
    (downstream reads absence as ``unknown``).  Findings that cannot be
    resolved to a component keep no reachability fields either.  Findings of
    other engines are never touched: their reachability vocabularies (the
    static component graph's, for example) are outside this model's contract.
    ``coverage`` summarizes the scan for the ``sca.json`` reachability block
    and the report's coverage notes; a scan that could not run records why
    instead of pretending it did.
    """
    c = C.as_config(cfg)
    coverage: dict[str, Any] = {
        "schema_version": REACH_SCHEMA_VERSION,
        "enabled": True,
        "verdicts": {v: 0 for v in REACHABILITY_VALUES},
        "notes": [],
    }
    if deadline is not None and deadline.expired():
        coverage["notes"].append("stage budget exhausted before the reachability scan")
        return findings, coverage

    jadx_sources = base / "jadx" / "sources"
    smali_roots = _resolve_smali_roots(base)
    sources_available = jadx_sources.is_dir() or bool(smali_roots)
    static_doc = C.read_json(base / "static.json", default=None)
    graph, graph_available = _component_graph_entry_classes(
        static_doc.get("component_graph") if isinstance(static_doc, dict) else None
    )
    if not graph_available:
        coverage["notes"].append(
            "component graph unavailable; verdicts cap at 'referenced'"
        )
    extra_skip = c.get("scan.skip_thirdparty_paths")
    if not isinstance(extra_skip, list):
        extra_skip = None

    index, jadx_files, smali_files = _build_code_index(
        jadx_sources if jadx_sources.is_dir() else None,
        smali_roots,
        app_package=app_package,
        extra_skip=extra_skip,
    )
    if jadx_files or smali_files:
        _scan_references(index, jadx_files, smali_files)

    coverage["sources"] = {
        "jadx_sources": jadx_sources.is_dir(),
        "smali_roots": len(smali_roots),
        "component_graph": graph_available,
    }

    records = [d for d in (dependencies or []) if isinstance(d, dict)]

    # Resolve each advisory finding to its component record first: prefix
    # confirmation, the mention pass and the verdicts only ever run for
    # components at least one advisory actually references.  The output
    # contract is uniform: after this pass an advisory either carries a
    # fresh evidence-backed verdict or no verdict at all - a stale or
    # hostile verdict from an earlier pass never survives a re-annotation.
    resolved: list[tuple[dict, dict]] = []
    for finding in findings:
        if not isinstance(finding, dict):
            continue
        if not str(finding.get("rule_id") or "").upper().startswith("SCA-"):
            continue
        finding.pop("reachability", None)
        finding.pop("reachability_evidence", None)
        finding.pop("reachability_annotation", None)
        finding.pop("patch_evidence", None)
        rec = _dep_record_for_finding(finding, records)
        if rec is not None:
            resolved.append((finding, rec))

    # One verdict per distinct component; the mention pass is a single tree
    # walk over every pending prefix, not one walk per component.
    verdict_cache: dict[tuple[str, str, str], dict[str, Any]] = {}
    prefixes_by_key: dict[tuple[str, str, str], list[str]] = {}
    pending_prefixes: list[str] = []
    seen_prefixes: set[str] = set()
    for _finding, rec in resolved:
        key = _record_key(rec)
        if key in prefixes_by_key:
            continue
        group, artifact = _dep_component_key(rec)
        prefixes = _confirmed_prefixes(_package_prefix_candidates(group, artifact), index)
        if not prefixes and not _component_is_native(rec):
            # The group-as-package spelling matched nothing: ask the
            # component's own bundled archive where its classes actually
            # live before concluding they are not in the app at all.
            prefixes, archive_truncated = _archive_package_candidates(base, rec, index)
            if archive_truncated:
                index.truncated = True
        prefixes_by_key[key] = prefixes
        for prefix in prefixes:
            if prefix not in seen_prefixes:
                seen_prefixes.add(prefix)
                pending_prefixes.append(prefix)
    _scan_prefix_mentions(index, jadx_files, smali_files, pending_prefixes)
    for _finding, rec in resolved:
        key = _record_key(rec)
        if key in verdict_cache:
            continue
        verdict_cache[key] = _verdict_for_component(
            rec,
            index,
            graph,
            graph_available=graph_available,
            sources_available=sources_available,
            prefixes=prefixes_by_key.get(key),
        )

    patch_counts: dict[str, int] = {}
    for finding, rec in resolved:
        curated_patch = _lookup_curated_patch_evidence(rec, patch_evidence_by_component)
        patch_ev = classify_patch_evidence(rec, finding, curated=curated_patch)
        if patch_ev.get("basis") in (
            "distribution_metadata",
            "native_banner_or_soname",
            "untrusted_metadata_ignored",
        ):
            finding["patch_evidence"] = patch_ev
            st = str(patch_ev.get("status") or "unknown")
            patch_counts[st] = patch_counts.get(st, 0) + 1
            if st in ("patched", "backported"):
                # Keep the advisory visible for analyst review, but do not
                # leave a matched upstream version auto-confirmed vulnerable
                # when vendor patch/backport evidence is recorded.
                finding["confidence"] = "potential"
                note_msg = (
                    f"vendor distribution reports {st} ({patch_ev.get('evidence', '')}); "
                    "upstream advisory version matched, review patch evidence instead "
                    "of assuming vulnerable"
                )
                existing_note = str(finding.get("note") or "").strip()
                if note_msg not in existing_note:
                    finding["note"] = f"{existing_note}; {note_msg}" if existing_note else note_msg
        verdict_doc = verdict_cache.get(_record_key(rec))
        if verdict_doc is None:
            continue
        if verdict_doc["verdict"] == "unknown":
            # Absence of the field reads as unknown downstream; only the
            # annotation (with the reason) is worth persisting.
            if verdict_doc.get("annotation"):
                finding["reachability_annotation"] = verdict_doc["annotation"]
            continue
        finding["reachability"] = verdict_doc["verdict"]
        if verdict_doc.get("annotation"):
            finding["reachability_annotation"] = verdict_doc["annotation"]
        if verdict_doc.get("evidence"):
            finding["reachability_evidence"] = verdict_doc["evidence"]

    # Snapshot the index state after every phase that can mark it partial
    # (scan caps, unattributable files, truncated archive reads), so the
    # coverage block reports the state the verdicts were actually computed
    # against.
    coverage["code_index"] = {
        "files_scanned": index.files_scanned,
        "classes": len(index.classes),
        "edges": index.edges,
        "truncated": index.truncated,
    }
    if patch_counts:
        coverage["patch_evidence"] = patch_counts
    if index.truncated:
        coverage["notes"].append(
            "reference index hit a scan cap; negative verdicts degraded to 'unknown'"
        )
    if index.dynamic_marker_files:
        coverage["notes"].append(
            "app code contains dynamic class-loading markers; negative verdicts degraded to 'unknown'"
        )
    coverage["verdicts"] = _verdict_counts(findings)
    return findings, coverage


def _safe_count(val: Any) -> int:
    """Coerce a verdict count to a non-negative int; junk degrades to 0."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return 0
    return max(0, int(val))


def reachability_note(coverage: dict[str, Any] | None) -> str:
    """The §1.1 coverage-note text for a sca.json ``reachability`` block.

    Returns ``""`` when there is nothing to qualify: a block that never ran
    (absent key) stays silent, while a run that was truncated, skipped for
    budget, or failed is stated plainly so annotated verdicts are never
    mistaken for a complete analysis.  Malformed count values degrade to 0
    rather than failing the report render.
    """
    if not isinstance(coverage, dict) or not coverage:
        return ""
    parts: list[str] = []
    verdicts = coverage.get("verdicts")
    annotated = 0
    if isinstance(verdicts, dict):
        annotated = sum(
            _safe_count(verdicts.get(v))
            for v in ("referenced", "reachable_from_app_entry", "not_referenced")
        )
        unknown = _safe_count(verdicts.get("unknown"))
        parts.append(
            f"dependency reachability evidence for {annotated} advisory(ies) "
            f"({unknown} unknown)"
        )
    if coverage.get("error"):
        parts.append(f"scan failed: {coverage['error']}")
        return "; ".join(parts)
    idx = coverage.get("code_index")
    if isinstance(idx, dict):
        if idx.get("truncated"):
            parts.append("reference index truncated by scan caps")
        files = idx.get("files_scanned")
        if isinstance(files, int) and files == 0 and annotated:
            parts.append("no decompiled sources were scanned")
    if isinstance(coverage.get("notes"), list):
        for note in coverage["notes"]:
            text = str(note or "").strip()
            if text and text not in parts:
                parts.append(text)
    return "; ".join(parts)
