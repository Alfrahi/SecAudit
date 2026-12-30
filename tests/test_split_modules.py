"""Direct unit tests for split report_* and static_* modules and facade invariants."""
from __future__ import annotations

import ast
import importlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
AUDIT_DIR = ROOT / "audit"
for p in (str(ROOT), str(AUDIT_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from lib import common as C  # noqa: E402
from lib import dynamic as DYN  # noqa: E402
from lib import report as R  # noqa: E402
from lib import report_arbitrate  # noqa: E402
from lib import report_baseline  # noqa: E402
from lib import report_common  # noqa: E402
from lib import report_load  # noqa: E402
from lib import report_render  # noqa: E402
from lib import report_score  # noqa: E402
from lib import static as S  # noqa: E402
from lib import static_analyse  # noqa: E402
from lib import static_common  # noqa: E402
from lib import static_decode  # noqa: E402
from lib import static_manifest  # noqa: E402
from lib import static_scan_code  # noqa: E402
from lib import static_scan_native  # noqa: E402
from lib import static_scan_resources  # noqa: E402
from lib import static_scan_smali  # noqa: E402
from lib.dynamic import common as dynamic_common  # noqa: E402
from lib.dynamic import events as dynamic_events  # noqa: E402
from lib.dynamic import exercise as dynamic_exercise  # noqa: E402
from lib.dynamic import hooks as dynamic_hooks  # noqa: E402
from lib.dynamic import session as dynamic_session  # noqa: E402
from lib.ios import dynamic_ios  # noqa: E402
from lib.ios import events as ios_events  # noqa: E402


def _public_top_level_names(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if not node.name.startswith("_"):
                names.add(node.name)
        elif isinstance(node, ast.Assign):
            for t in node.targets:
                if isinstance(t, ast.Name) and not t.id.startswith("_"):
                    names.add(t.id)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            if not node.target.id.startswith("_"):
                names.add(node.target.id)
    return names


def _lib_modules() -> dict[str, Path]:
    """Fully-qualified ``lib.*`` module name -> source path."""
    out: dict[str, Path] = {}
    for p in sorted((AUDIT_DIR / "lib").rglob("*.py")):
        if "__pycache__" in p.parts:
            continue
        parts = list(p.relative_to(AUDIT_DIR).with_suffix("").parts)
        if parts[-1] == "__init__":
            parts = parts[:-1]
        out[".".join(parts)] = p
    return out


_LIB_MODULES = _lib_modules()


def _module_import_targets(path: Path) -> set[str]:
    """Every ``lib.*`` module a file imports, module level *or* lazily.

    Relative imports are resolved to the module they really execute, which is
    what makes a deferred (function-level) import visible to the cycle check:
    a lazy cycle is still a cycle, just one that only bites at call time.
    ``lib`` itself is skipped because ``lib/__init__.py`` imports nothing.
    """
    parts = list(path.relative_to(AUDIT_DIR).with_suffix("").parts)
    if parts[-1] == "__init__":
        parts = parts[:-1]
    name = ".".join(parts)
    # The package a module resolves its relative imports against.
    package = name.split(".") if path.name == "__init__.py" else name.split(".")[:-1]
    known = set(_LIB_MODULES)
    targets: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        candidates: list[str] = []
        if isinstance(node, ast.Import):
            candidates = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and (node.level or 0):
            base = package[: max(0, len(package) - (node.level - 1))]
            prefix = ".".join(base + (node.module.split(".") if node.module else []))
            if node.module:
                candidates = [prefix] + [f"{prefix}.{a.name}" for a in node.names]
            elif prefix:
                candidates = [f"{prefix}.{a.name}" for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            candidates = [node.module] + [f"{node.module}.{a.name}" for a in node.names]
        for cand in candidates:
            if cand in known and cand != "lib":
                targets.add(cand)
    return targets


def _import_cycle(modules: list[str]) -> list[str] | None:
    """Return one import cycle among ``modules``, with subpackages collapsed.

    A package and its submodules execute as a single unit, so ``lib.dynamic``
    and ``lib.dynamic.*`` collapse into one node. That removes two false
    positives — the facade's re-export edges and the submodules' documented
    ``from .. import <facade>`` monkeypatch routing — while keeping a cycle
    *through* a facade visible, because importing the facade still loads every
    submodule and therefore lands on the same collapsed node.
    """
    module_set = set(modules)

    def collapse(name: str) -> str:
        parts = name.split(".")
        return ".".join(parts[:2]) if len(parts) > 2 else name

    graph: dict[str, set[str]] = {}
    for name in modules:
        edges: set[str] = set()
        for target in _module_import_targets(_LIB_MODULES[name]):
            if target not in module_set:
                continue
            edge = collapse(target)
            if edge != collapse(name):
                edges.add(edge)
        graph.setdefault(collapse(name), set()).update(edges)

    state: dict[str, int] = {n: 0 for n in graph}  # 0 unvisited, 1 open, 2 done
    stack: list[str] = []

    def visit(node: str) -> list[str] | None:
        state[node] = 1
        stack.append(node)
        for nxt in sorted(graph[node]):
            if state[nxt] == 1:
                return stack[stack.index(nxt):] + [nxt]
            if state[nxt] == 0:
                found = visit(nxt)
                if found:
                    return found
        stack.pop()
        state[node] = 2
        return None

    for name in sorted(graph):
        if state[name] == 0:
            cycle = visit(name)
            if cycle:
                return cycle
    return None


class TestCoverageModuleSplit(unittest.TestCase):
    """The coverage module split: dynamic metrics leaf, stage-status owner.

    ``coverage.py`` owns the stage table, its rendering helpers, and the
    assessment profiles; everything that reads or presents the dynamic
    driver's metrics lives in ``coverage_dynamic.py`` as a one-way leaf.
    """

    def test_coverage_dynamic_is_a_one_way_leaf(self):
        # The leaf must never import ``coverage`` (module level or lazily):
        # a reverse edge would recreate the mixed module the split dissolved.
        targets = _module_import_targets(AUDIT_DIR / "lib" / "coverage_dynamic.py")
        self.assertNotIn("lib.coverage", targets)
        self.assertIn("lib.common", targets)

    def test_coverage_reexports_the_dynamic_cluster_through_the_leaf(self):
        from lib import coverage as COV
        from lib import coverage_dynamic as CD

        for name in ("dynamic_coverage_details", "dynamic_coverage_summary",
                     "render_dynamic_coverage_section", "_clean_reason"):
            self.assertIs(getattr(COV, name), getattr(CD, name),
                          f"COV.{name} must resolve to the leaf's definition")

    def test_stage_status_and_profiles_stay_in_coverage(self):
        from lib import coverage as COV

        for name in ("stage_status", "required_stage_outcomes", "resolve_profile",
                     "coverage_table", "plugin_status_notes"):
            self.assertEqual(getattr(COV, name).__module__, "lib.coverage",
                             f"{name} belongs to the stage-table owner")


class TestDynamicFacadeImportSafety(unittest.TestCase):
    """Guard the facade/submodule import graph against an import-time cycle."""

    def test_dynamic_submodules_have_no_module_level_facade_access(self):
        # The facade imports every submodule, so any ``DYN.<name>`` evaluated
        # while a submodule is being imported would hit a partially
        # initialised facade and crash. Call-time access is the supported
        # pattern; assert no submodule does it at module level.
        offenders: list[str] = []
        for path in sorted((AUDIT_DIR / "lib" / "dynamic").glob("*.py")):
            if path.name == "__init__.py":
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"))

            def walk(nodes) -> None:
                for node in nodes:
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                        # A body runs at call time, but signature defaults and
                        # annotations evaluate when the def statement runs, so
                        # those are still import-time accesses.
                        args = node.args
                        for expr in list(args.defaults) + [x for x in args.kw_defaults
                                                           if x is not None]:
                            walk([expr])
                        continue
                    if (isinstance(node, ast.Attribute)
                            and isinstance(node.value, ast.Name)
                            and node.value.id == "DYN"):
                        offenders.append(f"{path.name}:{node.lineno} DYN.{node.attr}")
                    # Every child field, not just statement lists: a module-level
                    # `X = DYN.FOO`, `X: list = DYN.FOO`, `foo(DYN.BRIDGE)` or
                    # `if DYN.BRIDGE:` stores the access in expr fields this
                    # narrower walk would never reach.
                    walk(list(ast.iter_child_nodes(node)))

            walk(tree.body)
        self.assertEqual(offenders, [], "module-level DYN access found in: " + ", ".join(offenders))

    def test_dynamic_facade_does_not_import_ios_driver_at_module_level(self):
        # ``lib.ios.dynamic_ios`` imports ``dynamic.common``, which executes the
        # facade. A module-level facade import of the iOS driver would close a
        # real import cycle; the Android↔iOS coupling is gone entirely now —
        # ``dynamic.events`` resolves the iOS classifier through the
        # ``platform_provider`` registry in ``dynamic/common.py`` instead of
        # importing it at all (see ``TestF3PlatformSeamImportSafety``).
        init_src = (AUDIT_DIR / "lib" / "dynamic" / "__init__.py").read_text(encoding="utf-8")
        for bad in ("from ..ios", "from .. import dynamic_ios", "import dynamic_ios"):
            self.assertNotIn(bad, init_src, f"facade must not import the iOS driver at module level: {bad}")

    def test_ios_persist_does_not_fabricate_unmeasured_coverage(self):
        # The iOS driver neither gates child processes nor exercises the app, so
        # it must not invent ``process_coverage``/``exercise_coverage``: an empty
        # dict would read as "measured, nothing found" instead of "not measured".
        with tempfile.TemporaryDirectory() as td:
            outdir = Path(td)
            summary = dynamic_common._persist(outdir, [{"hook": "storage", "data": {"event": "put"}}])
            self.assertNotIn("process_coverage", summary)
            self.assertNotIn("exercise_coverage", summary)
            persisted = C.read_json(outdir / "findings.json")
            self.assertNotIn("process_coverage", persisted)
            self.assertNotIn("exercise_coverage", persisted)


class TestF3PlatformSeamImportSafety(unittest.TestCase):
    """Guard the dissolved Android<->iOS dynamic and static<->inventory cycles (F3)."""

    def test_dynamic_submodules_never_import_the_ios_package(self):
        # The whole point of the provider registry: nothing under lib/dynamic/
        # may import lib.ios, module level *or* lazily. Before the split this
        # was the ``dynamic.events -> lib.ios.dynamic_ios`` lazy import that,
        # together with the iOS driver's import of the dynamic leaf, made the
        # two platform drivers mutually dependent.
        ios_modules = {m for m in _LIB_MODULES if m.startswith("lib.ios")}
        offenders: list[str] = []
        for path in sorted((AUDIT_DIR / "lib" / "dynamic").glob("*.py")):
            hit = sorted(_module_import_targets(path) & ios_modules)
            if hit:
                offenders.append(f"{path.name} -> {hit}")
        self.assertEqual(offenders, [],
                         "lib/dynamic must not import lib.ios: " + "; ".join(offenders))

    def test_ios_package_depends_only_on_the_shared_dynamic_leaf(self):
        # Mirror image of the test above: the iOS side may only touch the shared
        # leaf (and, unavoidably, the package facade that importing it executes),
        # never an Android dynamic driver submodule.
        allowed = {"lib.dynamic", "lib.dynamic.common"}
        offenders: list[str] = []
        for path in sorted((AUDIT_DIR / "lib" / "ios").glob("*.py")):
            hit = sorted(t for t in _module_import_targets(path) if t.startswith("lib.dynamic"))
            if set(hit) - allowed:
                offenders.append(f"{path.name} -> {hit}")
        self.assertEqual(offenders, [],
                         "lib/ios must only use the shared dynamic leaf: " + "; ".join(offenders))

    def test_dynamic_and_ios_packages_form_an_acyclic_import_graph(self):
        cycle = _import_cycle(
            [m for m in _LIB_MODULES if m.startswith("lib.dynamic") or m.startswith("lib.ios")]
        )
        self.assertIsNone(cycle,
                          "Android dynamic <-> iOS import cycle: " + " -> ".join(cycle or []))

    def test_static_and_inventory_packages_form_an_acyclic_import_graph(self):
        cycle = _import_cycle(
            [m for m in _LIB_MODULES if m in ("lib.static", "lib.inventory", "lib.static_manifest")]
        )
        self.assertIsNone(cycle,
                          "static <-> inventory import cycle: " + " -> ".join(cycle or []))

    def test_inventory_reaches_the_manifest_parser_through_the_leaf(self):
        # ``static`` imports ``inventory`` for certs/badging, so ``inventory``
        # reaching back through the ``static`` facade for ``parse_manifest`` was
        # a second lazy-import cycle. It now imports the owning leaf directly,
        # so the edge only ever runs static -> inventory -> static_manifest.
        inventory_src = _LIB_MODULES["lib.inventory"].read_text(encoding="utf-8")
        self.assertNotIn("from .static import", inventory_src)
        self.assertIn("from .static_manifest import parse_manifest", inventory_src)
        targets = _module_import_targets(_LIB_MODULES["lib.inventory"])
        self.assertNotIn("lib.static", targets)
        self.assertIn("lib.static_manifest", targets)
        # The facade still re-exports the very same leaf function, so callers
        # and ``mock.patch("lib.static.parse_manifest")``-style seams are intact.
        self.assertIs(S.parse_manifest, static_manifest.parse_manifest)

    def test_platform_provider_resolves_the_registered_ios_classifier(self):
        provider = DYN.platform_provider("ios_keychain")
        self.assertIs(provider, ios_events)
        self.assertTrue(callable(provider.classify_ios_events))
        self.assertTrue(callable(provider.ios_event_observations))
        # Unregistered hook families resolve to nothing rather than guessing.
        self.assertIsNone(DYN.platform_provider("storage"))
        self.assertIsNone(DYN.platform_provider(None))

    def test_platform_provider_resolves_in_a_fresh_interpreter(self):
        # With only the Android driver imported, an ``ios_*`` hook still has to
        # classify: the registry miss imports the configured provider module,
        # which registers itself on import.
        code = (
            "import sys;"
            f"sys.path[:0] = {str(ROOT)!r}, {str(AUDIT_DIR)!r};"
            "from lib import dynamic as D;"
            "p = D.platform_provider('ios_ssl');"
            "assert p is not None and p.__name__ == 'lib.ios.events', p;"
            "assert callable(p.classify_ios_events) and callable(p.ios_event_observations);"
            "print('ok')"
        )
        # A cold interpreter importing the Android driver and resolving the provider
        # takes well under a second; 30s is ample headroom on a loaded runner
        # while still failing fast rather than hanging CI for three minutes.
        proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=30)
        self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
        self.assertIn("ok", proc.stdout)
        # ... and the documented failure path warns instead of raising.
        with mock.patch.dict(dynamic_common.PLATFORM_PROVIDERS, {"zz": "lib.nonexistent.module"}):
            self.assertIsNone(DYN.platform_provider("zz_hook"))

    def test_ios_events_still_classify_through_the_provider(self):
        # Behavior guard: the Android dispatcher reaches the iOS classifier
        # through the registry and produces unchanged findings and observations.
        events = [{"hook": "ios_keychain", "ts": 1, "data": {
            "event": "SecItemAdd", "sec_class": "genp", "accessible": "dk",
            "access_control": True, "access_control_flags": 0x8,
            "access_control_flag_names": ["biometryCurrentSet"],
        }}]
        collected = DYN._collect_keys(events)
        self.assertEqual(
            {f["rule_id"] for f in collected["findings"]},
            {"DYN-IOS-KEYCHAIN", "DYN-IOS-AUTH-BIOMETRIC-BOUND"},
        )
        obs_pairs = {(o["rule_id"], o["observation"]) for o in DYN.collect_observations(events)}
        self.assertIn(("DYN-IOS-KEYCHAIN", "corroborated"), obs_pairs)
        self.assertIn(("DYN-IOS-AUTH-BIOMETRIC-BOUND", "corroborated"), obs_pairs)
        self.assertIn(("DYN-IOS-AUTH-BIOMETRIC", "refuted_by_observation"), obs_pairs)

    def test_every_ios_hook_family_dispatches_through_the_provider(self):
        # The findings path must resolve *every* registered iOS hook family
        # through the registry, not just the keychain one.
        ios_events = [
            {"hook": "ios_network", "ts": 10, "data": {
                "event": "NSURLSession.task.resume", "phase": "attempt",
                "url": "http://api.invalid/x", "cleartext": True}},
            {"hook": "ios_network", "ts": 11, "data": {
                "event": "NSURLSession.dataTask", "phase": "constructed",
                "url": "https://ok.invalid/x"}},
            {"hook": "ios_ssl", "ts": 20, "data": {
                "event": "BoringSSL.set_verify", "mode": 0, "module": "libx.so"}},
            {"hook": "ios_ssl", "ts": 21, "data": {
                "event": "URLSession.challenge", "disposition": "cancel", "host": "pin.invalid"}},
            {"hook": "ios_auth", "ts": 30, "data": {"event": "LAContext.evaluatePolicy", "policy": "1"}},
            {"hook": "ios_webview", "ts": 40, "data": {
                "event": "loadRequest", "cls": "UIWebView", "url": "https://legacy.invalid"}},
            {"hook": "ios_privacy", "ts": 50, "data": {
                "event": "UIPasteboard.setString", "len": 12, "sensitive": True}},
            {"hook": "ios_privacy", "ts": 51, "data": {
                "event": "NSLog", "len": 40, "contains_sensitive": True}},
        ]
        collected = DYN._collect_keys(ios_events)
        self.assertEqual(
            {(f["rule_id"], f["severity"]) for f in collected["findings"]},
            {
                ("DYN-IOS-NET-CLEARTEXT", "high"),
                ("DYN-IOS-NET-OBS", "info"),
                ("DYN-IOS-SSL-TRUST-DISABLED", "high"),
                ("DYN-IOS-SSL-PINNING-ACTIVE", "info"),
                ("DYN-IOS-AUTH-BIOMETRIC", "medium"),
                ("DYN-IOS-WEBVIEW", "medium"),
                ("DYN-IOS-PRIV-CLIPBOARD", "medium"),
                ("DYN-IOS-LOG-SENSITIVE", "medium"),
            },
        )
        self.assertEqual(collected["skipped"], {})

    def test_platform_provider_failure_is_remembered_not_retried(self):
        # One broken provider must cost one import attempt and one warning, not
        # one per event: ``_collect_keys``/``collect_observations`` ask for the
        # provider once per event, so a session with N events would otherwise
        # warn 2N times.
        with mock.patch.object(DYN, "_provider_failures", set()), \
             mock.patch.dict(DYN.PLATFORM_PROVIDERS, {"zz": "lib.nonexistent.module"}), \
             mock.patch.object(C, "warn") as warn:
            for _ in range(5):
                self.assertIsNone(DYN.platform_provider("zz_hook"))
        self.assertEqual(warn.call_count, 1, warn.call_args_list)

    def test_no_lib_module_hides_a_dynamic_import_of_a_lib_module(self):
        # ``_module_import_targets`` reads literal ``import`` statements, so a
        # ``importlib.import_module("lib...")`` would be an invisible import edge
        # to the cycle check. Exactly one such call site is allowed: the shared
        # leaf's fallback for the providers it declares in the registry.
        declared = set(dynamic_common.PLATFORM_PROVIDERS.values())
        hidden: list[str] = []
        for path in sorted((AUDIT_DIR / "lib").rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr == "import_module" and node.args
                        and isinstance(node.args[0], ast.Constant)
                        and isinstance(node.args[0].value, str)):
                    target = node.args[0].value
                    if target.startswith("lib") and target not in declared:
                        hidden.append(f"{path.relative_to(AUDIT_DIR)} -> {target}")
        self.assertEqual(hidden, [], "dynamic import of a lib module outside the "
                                    "platform-provider registry: " + "; ".join(hidden))


class TestFacadeSurfaceInvariants(unittest.TestCase):
    """Ensure split module exports and monkeypatch seams remain intact on both facades."""

    def test_dynamic_facade_surface_invariant(self):
        for name in DYN.__all__:
            self.assertTrue(hasattr(DYN, name), f"dynamic.__all__ entry missing from facade: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib" / "dynamic").glob("*.py")):
            if sub.name == "__init__.py":
                continue
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(DYN, name), f"public dynamic symbol missing from facade: {name}")
            self.assertIn(name, DYN.__all__, f"public dynamic symbol missing from __all__: {name}")

    def test_dynamic_facade_reexports_identities_and_shared_leaf(self):
        modules = (
            dynamic_common, dynamic_events, dynamic_exercise,
            dynamic_hooks, importlib.import_module("lib.dynamic.run"),
            dynamic_session,
        )
        for sub in modules:
            for name in _public_top_level_names(
                AUDIT_DIR / "lib" / "dynamic" / f"{sub.__name__.split('.')[-1]}.py"
            ):
                facade_value = getattr(DYN, name)
                owner_value = getattr(sub, name)
                if callable(facade_value) or isinstance(facade_value, type):
                    self.assertIs(
                        facade_value,
                        owner_value,
                        f"{name} was re-bound rather than re-exported from {sub.__name__}",
                    )
        # Both platform drivers persist through the same shared leaf, not
        # through another platform's driver module.
        for name in ("_events_to", "_persist"):
            self.assertIs(getattr(DYN, name), getattr(dynamic_common, name), name)
        self.assertIs(dynamic_ios.DYN_COMMON, dynamic_common)

    def test_dynamic_facade_exposes_package_constants_for_patching(self):
        # Every module-level constant the submodules read through the facade
        # must be reachable on it, otherwise ``mock.patch("lib.dynamic.<CONST>")``
        # silently patches a name the implementation never reads.
        packages = (dynamic_common, dynamic_events, dynamic_exercise,
                    dynamic_hooks, dynamic_session)
        for sub in packages:
            owner = f"{sub.__name__.split('.')[-1]}.py"
            for node in ast.parse((AUDIT_DIR / "lib" / "dynamic" / owner).read_text()).body:
                names = (node.targets if isinstance(node, ast.Assign) else [node.target]
                         if isinstance(node, ast.AnnAssign) else [])
                for target in names:
                    if not isinstance(target, ast.Name) or target.id.startswith("__"):
                        continue
                    self.assertIn(target.id, DYN.__all__,
                                  f"{owner} constant {target.id} is not patchable via the facade")
                    self.assertIs(getattr(DYN, target.id), getattr(sub, target.id))

    def test_report_facade_surface_invariant(self):
        for name in R.__all__:
            self.assertTrue(hasattr(R, name), f"report.__all__ entry missing from module: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib").glob("report_*.py")):
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(R, name), f"public report symbol missing from facade: {name}")
            self.assertIn(name, R.__all__, f"public report symbol missing from __all__: {name}")

    def test_static_facade_surface_invariant(self):
        for name in S.__all__:
            self.assertTrue(hasattr(S, name), f"static.__all__ entry missing from module: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib").glob("static_*.py")):
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(S, name), f"public static symbol missing from facade: {name}")
            self.assertIn(name, S.__all__, f"public static symbol missing from __all__: {name}")


class TestSplitReportModules(unittest.TestCase):
    """Direct unit tests for report_{common,baseline,arbitrate,load,score,render}."""

    def test_report_common_helpers(self):
        self.assertEqual(report_common._clean_cell("a|b`c\nd"), "a\\|b'c d")
        self.assertEqual(report_common._format_weight(1.0), "1.0")
        self.assertEqual(report_common._format_weight(0.75), "0.75")
        self.assertEqual(report_common._occurrence_count({"occurrences": 3}), 3)

    def test_report_baseline_and_arbitrate(self):
        findings = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "confirmed", "source": "static"},
        ]
        entries = [{"rule_id": "CRYPTO-ECB", "reason": "accepted"}]
        with mock.patch.object(report_baseline, "load_baseline", return_value=entries):
            report_baseline.apply_baseline(findings, package="com.example.app", cfg={})
        self.assertTrue(findings[0].get("suppressed"))

        arb_findings = [{
            "rule_id": "NET-CLEARTEXT",
            "severity": "high",
            "confidence": "likely",
            "source": "static",
            "location": "Net.java:10",
        }]
        obs = [{
            "category": "network",
            "status": "not_observed",
            "detail": "TLS only",
            "rule_id": "NET-CLEARTEXT",
        }]
        report_arbitrate.apply_arbitration(arb_findings, obs, cfg={"report": {"dynamic_arbitration": True}})
        self.assertIsInstance(report_arbitrate._arbitration_section(arb_findings), str)

    def test_report_load_backfill_and_all_rejected_warning(self):
        with tempfile.TemporaryDirectory() as td:
            work = Path(td)
            slug_dir = work / "com.example.bad"
            slug_dir.mkdir(parents=True)
            C.write_json(slug_dir / "inventory.json", {"package": "com.example.bad"})
            C.write_json(slug_dir / "static.json", {"findings": ["not-a-dict"]})
            with mock.patch.object(C, "warn") as m_warn:
                loaded = report_load.load_findings("com.example.bad", cfg={"paths": {"work": str(work)}})
            self.assertEqual(loaded, [])
            self.assertTrue(any("all 1 finding(s)" in str(call.args[0]) for call in m_warn.call_args_list))

        item = report_load._backfill_metadata({"rule_id": "DYN-PRIV-SMS"})
        self.assertTrue(item.get("remediation"))
        self.assertTrue(item.get("verify"))

    def test_report_score_and_render(self):
        items = [
            {"rule_id": "CRYPTO-ECB", "severity": "high", "confidence": "confirmed", "source": "static"},
            {"rule_id": "PRIV-DEVICE-ID", "severity": "medium", "confidence": "potential", "source": "static"},
        ]
        primary, leads, refuted = report_score.partition_app_findings(items, include_potential=False)
        self.assertEqual(len(primary), 1)
        self.assertEqual(len(leads), 1)
        self.assertEqual(refuted, [])
        score, rating = report_score._score(items, include_potential=False, cfg={})
        self.assertLess(score, 100)
        self.assertTrue(rating)

        md = report_render.render_markdown(items)
        js = json.loads(report_render.render_json(items))
        sarif = json.loads(report_render.render_sarif(items))
        html_doc = report_render.render_html(items)
        self.assertIn("CRYPTO-ECB", md)
        self.assertIn("findings", js)
        self.assertIn("runs", sarif)
        self.assertIn("<html", html_doc.lower())


class TestSplitStaticModules(unittest.TestCase):
    """Direct unit tests for static_{common,decode,manifest,scan_*,analyse}."""

    def test_static_common_and_decode_helpers(self):
        cls_name, method, smali = static_common._extract_java_kotlin_context(
            "package com.demo;\nclass Foo { void bar() { x(); } }", 42, "Foo.java"
        )
        self.assertEqual(cls_name, "com.demo.Foo")
        self.assertEqual(method, "bar")
        self.assertEqual(smali, "Lcom/demo/Foo;")

        with tempfile.TemporaryDirectory() as td:
            jdir = Path(td) / "jadx" / "sources"
            jdir.mkdir(parents=True)
            (jdir / "Err.java").write_text("/* JADX ERROR: failed */", encoding="utf-8")
            self.assertEqual(static_decode._has_jadx_errors([jdir / "Err.java"], ""), 1)

    def test_static_manifest_and_code_and_smali_and_native(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "assets" / "flutter_assets").mkdir(parents=True)
            (root / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.demo">'
                '<application android:debuggable="true"/></manifest>',
                encoding="utf-8",
            )
            md = static_manifest.parse_manifest(root / "AndroidManifest.xml")
            self.assertEqual(md["package_attr"], "com.demo")
            self.assertEqual(static_manifest.detect_framework(root)["name"], "flutter")
            m_findings = static_manifest.manifest_findings(md, [], None)
            self.assertTrue(any(f.rule_id == "MANIFEST-DEBUGGABLE" for f in m_findings))

            src = root / "src"
            src.mkdir()
            (src / "Crypto.java").write_text(
                'package com.demo;\nclass Crypto { void f() { Cipher.getInstance("AES/ECB/PKCS5Padding"); } }\n',
                encoding="utf-8",
            )
            self.assertTrue(any(f.rule_id == "CRYPTO-ECB" for f in static_scan_code.scan_code(src, app_package="com.demo")))

            sm = root / "smali" / "com" / "demo"
            sm.mkdir(parents=True)
            (sm / "S.smali").write_text(
                '.class public Lcom/demo/S;\n.method public f()V\nconst-string v0, "MD5"\nreturn-void\n.end method\n',
                encoding="utf-8",
            )
            self.assertTrue(any(f.rule_id == "CRYPTO-LEGACY" for f in static_scan_smali.scan_smali(root / "smali", app_package="com.demo")))

            cov = {}
            self.assertEqual(static_scan_native.scan_native(root / "no-libs", coverage=cov), [])
            self.assertTrue(cov["native_scan"]["no_library_dir"])

    def test_static_scan_resources_secret_shapes(self):
        with tempfile.TemporaryDirectory() as td:
            ap = Path(td)
            raw_dir = ap / "res" / "raw"
            raw_dir.mkdir(parents=True)
            fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
            (raw_dir / "secrets.txt").write_text(
                "aws_key=AKIAIOSFODNN7EXAMPLE\n"
                "slack=https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXXXXXXXXXXXXXXXXXX\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                f"jwt={fake_jwt}\n",
                encoding="utf-8",
            )
            res_findings = static_scan_resources.scan_resources(ap)
            rids = {f.rule_id for f in res_findings}
            self.assertIn("SECRET-AWS-KEY", rids)
            self.assertIn("SECRET-SLACK-WEBHOOK", rids)
            self.assertIn("SECRET-PRIVATEKEY", rids)
            self.assertIn("SECRET-JWT-TOKEN", rids)

    def test_static_analyse_cache_integrity_rejections(self):
        with tempfile.TemporaryDirectory() as td:
            cache_root = Path(td) / "cache"
            cache_key = "a" * 64
            entry = cache_root / cache_key
            entry.mkdir(parents=True)
            base_kw = dict(
                cache_root=cache_root,
                cache_key=cache_key,
                apk_sha256="b" * 64,
                tool_versions={"apktool": "1.0", "jadx": "1.0"},
                analyzer_ver="v1",
            )

            # 1. Corrupt meta.json -> invalidated and removed
            (entry / "meta.json").write_text("{bad json", encoding="utf-8")
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 2. Missing required artefact_hashes keys -> invalidated
            entry.mkdir(parents=True)
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {},
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 3. Symlinked cached artefact -> invalidated
            entry.mkdir(parents=True)
            outside = Path(td) / "outside.json"
            outside.write_text('{"findings": []}', encoding="utf-8")
            (entry / "static.json").symlink_to(outside)
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {
                    "static.json": C.sha256_file(outside),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 4. Missing cached apktool tree when has_apktool=True -> invalidated
            entry.mkdir(parents=True)
            (entry / "static.json").write_text('{"findings": []}', encoding="utf-8")
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "has_apktool": True,
                "artefact_hashes": {
                    "static.json": C.sha256_file(entry / "static.json"),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())

            # 5. Corrupt static.json structure -> invalidated
            entry.mkdir(parents=True)
            (entry / "static.json").write_text('{"findings": "not-a-list"}', encoding="utf-8")
            (entry / "tree.sha256").write_text("{}", encoding="utf-8")
            C._atomic_write_json(entry / "meta.json", {
                "apk_sha256": "b" * 64,
                "tool_versions": {"apktool": "1.0", "jadx": "1.0"},
                "analyzer_version": "v1",
                "artefact_hashes": {
                    "static.json": C.sha256_file(entry / "static.json"),
                    "tree.sha256": C.sha256_file(entry / "tree.sha256"),
                },
            })
            self.assertIsNone(static_analyse._lookup_and_restore_cache(**base_kw))
            self.assertFalse(entry.exists())


class TestCommonFacadeSurfaceInvariants(unittest.TestCase):
    """Ensure the split common/ implementation still loads through one facade."""

    def test_common_facade_surface_invariant(self):
        for name in C.__all__:
            self.assertTrue(hasattr(C, name), f"common.__all__ entry missing from facade: {name}")
        pub_names: set[str] = set()
        for sub in sorted((AUDIT_DIR / "lib" / "common").glob("*.py")):
            if sub.name == "__init__.py":
                continue
            pub_names |= _public_top_level_names(sub)
        for name in sorted(pub_names):
            self.assertTrue(hasattr(C, name), f"public common symbol missing from facade: {name}")
            self.assertIn(name, C.__all__, f"public common symbol missing from __all__: {name}")

    def test_common_facade_reexports_identities(self):
        modules = tuple(
            importlib.import_module(f"lib.common.{name}")
            for name in (
                "baseline", "cache", "config", "exec", "log", "misc",
                "paths", "redact", "stage", "tools",
            )
        )
        for sub in modules:
            for name in _public_top_level_names(
                AUDIT_DIR / "lib" / "common" / f"{sub.__name__.split('.')[-1]}.py"
            ):
                facade_value = getattr(C, name)
                owner_value = getattr(sub, name)
                if callable(facade_value) or isinstance(facade_value, type):
                    self.assertIs(
                        facade_value,
                        owner_value,
                        f"{name} was re-bound rather than re-exported from {sub.__name__}",
                    )


class TestFacadePrivateReExportTax(unittest.TestCase):
    """Facades re-export submodule private names for monkeypatch stability.

    That is a documented tax, not a defect: the split (F1/F2/F3) moved code out
    of god modules behind facades, and every ``mock.patch("lib.common.X")``
    site had to keep working.  The cost is that a facade's real public surface
    becomes the union of its submodules' internals, so the tax has to stop
    growing - which is what this test enforces.

    A private facade name is justified only when one of these is true:

    1. the facade's own code uses it (the import is load-bearing, not a seam), or
    2. something reaches it *through the facade* - a string patch target, an
       attribute access on a module alias, or a direct private import, or
    3. its bare name is mentioned somewhere else in the tree, so a dynamic
       ``getattr(module, "name")`` consumer cannot be ruled out.
       ``audit.py`` uses exactly that pattern for
       ``static._EXTERNAL_STAGE_RECORDER``, which is why this bucket exists and
       why it is not simply "everything else".

    A name in none of the three buckets is a dead seam: it widens the surface
    while patching it would change nothing.  Adding one fails this test until
    either a real consumer appears or the name is deleted.
    """

    # dotted module name -> facade source, relative to AUDIT_DIR
    FACADES = {
        "lib.common": "lib/common/__init__.py",
        "lib.report": "lib/report.py",
        "lib.static": "lib/static.py",
        "lib.dynamic": "lib/dynamic/__init__.py",
    }
    # The surface after the F8 trim; the tax may shrink, it may not grow.
    # lib.dynamic 58 -> 59: ``_APPEND_LOCK`` is the shared primitive that makes
    # every bounded event append atomic (check-then-append must not be
    # interleaved across Frida's callback threads); it is a module-level
    # constant in ``dynamic/common.py`` and therefore must be patchable via the
    # facade like every other such constant.  (The companion event-cap ceiling
    # is public ``EVENT_CAP_LIMIT``, so it costs no private surface.)
    PINNED_PRIVATE_COUNTS = {
        "lib.common": 18,
        # 47: render_app and unit tests share report_render_md's private
        # _build_finding_anchors helper through the facade.
        "lib.report": 47,
        # 31: static's fold/merge adjusters share static_common's private
        # occurrence-prose rewriter, its file-count extractor, and the
        # suffix helper (one home for the evidence format).
        "lib.static": 31,
        # 61: run.py's child-added handler resolves a forked child's
        # identity and classifies sandboxed renderers through the facade
        # (DYN._resolve_process_identity / DYN._is_sandboxed_renderer) so
        # the seam stays patchable like every other session helper.
        "lib.dynamic": 61,
    }

    @classmethod
    def setUpClass(cls):
        cls.trees: dict[Path, ast.AST] = {}
        cls.texts: dict[Path, str] = {}
        # Only the three source trees: ROOT.rglob would walk .venv (~1000s of
        # third-party files) and emit SyntaxWarnings from vendor code.
        for base in (AUDIT_DIR, ROOT / "tests", ROOT / "scripts"):
            for path in sorted(base.rglob("*.py")):
                if "__pycache__" in path.parts:
                    continue
                cls.texts[path] = path.read_text(encoding="utf-8")
                cls.trees[path] = ast.parse(cls.texts[path])
        # which modules *define* a private top-level name (its owner)
        cls.owner: dict[str, set[Path]] = {}
        for path, tree in cls.trees.items():
            for node in tree.body:
                name = None
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    name = node.name
                elif isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name):
                    name = node.targets[0].id
                elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                    name = node.target.id
                if name and name.startswith("_"):
                    cls.owner.setdefault(name, set()).add(path)
        # consumer index, built once: (dotted, name) reached through the facade
        cls.through: set[tuple[str, str]] = set()
        for _path, tree in cls.trees.items():
            for dotted in cls.FACADES:
                aliases = cls._facade_aliases(tree, dotted)
                for node in ast.walk(tree):
                    if (isinstance(node, ast.Constant) and isinstance(node.value, str)
                            and node.value.rsplit(".", 1)[0] in (dotted, "audit." + dotted)
                            and node.value.rsplit(".", 1)[1].startswith("_")):
                        cls.through.add((dotted, node.value.rsplit(".", 1)[1]))
                    if (isinstance(node, ast.Attribute) and node.attr.startswith("_")
                            and isinstance(node.value, ast.Name) and node.value.id in aliases):
                        cls.through.add((dotted, node.attr))
                    if (isinstance(node, ast.ImportFrom) and node.module == dotted):
                        for alias in node.names:
                            if (alias.asname or alias.name).startswith("_"):
                                cls.through.add((dotted, alias.asname or alias.name))

    # -- the facade surface -------------------------------------------------
    def _facade_private_names(self, dotted: str) -> tuple[set[str], set[str]]:
        """(private names re-exported, names the facade's own code uses)."""
        path = AUDIT_DIR / self.FACADES[dotted]
        tree = ast.parse(path.read_text(encoding="utf-8"))
        names: set[str] = set()
        own_use: set[str] = set()
        import_lines: set[int] = set()
        all_lines: set[int] = set()
        for node in tree.body:
            if isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    bound = alias.asname or alias.name
                    if bound.startswith("_") and bound != "__all__":
                        names.add(bound)
                        import_lines.update(range(node.lineno, node.end_lineno + 1))
            if isinstance(node, ast.Assign) and any(
                    isinstance(t, ast.Name) and t.id == "__all__" for t in node.targets):
                all_lines.update(range(node.lineno, node.end_lineno + 1))
                for elt in ast.walk(node.value):
                    if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                        if elt.value.startswith("_"):
                            names.add(elt.value)
        for node in ast.walk(tree):
            if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                if node.lineno not in import_lines and node.lineno not in all_lines:
                    own_use.add(node.id)
        return names & {n for n in names if n.startswith("_")}, own_use

    # -- consumer detection -------------------------------------------------
    @classmethod
    def _facade_aliases(cls, tree: ast.AST, dotted: str) -> set[str]:
        """Every local name that holds the facade module in this file.

        Covers ``from lib import common as C``, ``from . import common as C``,
        ``from .. import dynamic as DYN`` (module=None, level=2, the form the
        dynamic package itself uses), ``import lib.common as LC`` and the plain
        ``from lib import common``.
        """
        top, leaf = dotted.split(".")
        aliases: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                binds_leaf = (
                    mod == dotted
                    or mod == leaf
                    or (node.level and mod == leaf)
                    # `from .. import dynamic as DYN`: module is None
                    or (node.level and not node.module
                        and any(a.name == leaf for a in node.names))
                    or (mod == top and any(a.name == leaf for a in node.names))
                )
                if binds_leaf:
                    for alias in node.names:
                        if alias.name == leaf:
                            aliases.add(alias.asname or leaf)
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == dotted:
                        aliases.add(alias.asname or dotted)
        return aliases

    def _reached_through_facade(self, dotted: str, name: str) -> bool:
        """True when some scope names ``<dotted>.<name>``: a string patch
        target, an attribute access on a module alias bound in that file, or a
        direct private import from the facade."""
        return (dotted, name) in self.through

    def _named_elsewhere(self, dotted: str, name: str) -> bool:
        facade_path = AUDIT_DIR / self.FACADES[dotted]
        for path, text in self.texts.items():
            if path == facade_path or path in self.owner.get(name, set()):
                continue
            if name in text:
                return True
        return False

    # -- the tests ----------------------------------------------------------
    def test_every_private_reexport_is_justified(self):
        unjustified: list[str] = []
        for dotted in self.FACADES:
            names, own_use = self._facade_private_names(dotted)
            for name in sorted(names - own_use):
                if (dotted, name) in self.through:
                    continue
                if self._named_elsewhere(dotted, name):
                    continue
                unjustified.append(f"{dotted}.{name}")
        self.assertEqual(unjustified, [],
                         "dead facade re-exports: nothing reaches them through "
                         "the facade and nothing else names them; delete them "
                         "from the import block and __all__")

    def test_the_private_surface_does_not_grow(self):
        for dotted, pinned in self.PINNED_PRIVATE_COUNTS.items():
            names, _own = self._facade_private_names(dotted)
            self.assertLessEqual(
                len(names), pinned,
                f"{dotted} re-exports {len(names)} private names (was {pinned}); "
                "widening the facade surface is a deliberate, documented act - "
                "extend the tax in AGENTS.md first")

    def test_the_tax_is_documented_for_the_next_reader(self):
        for marker in ("facade", "monkeypatch"):
            self.assertIn(marker, (ROOT / "AGENTS.md").read_text(encoding="utf-8").lower())


if __name__ == "__main__":
    unittest.main()
