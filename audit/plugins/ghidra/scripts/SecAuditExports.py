# Ghidra headless post-script: dump a bounded import/export summary as JSON.
#
# Runs inside Ghidra's Jython scripting engine (Apache-2.0 Ghidra, invoked by
# SecAudit strictly as an external subprocess).  The script is read-only: it
# never modifies the program.  Output shape:
#   {"library": <name>, "imports": [{"name": ...}], "exports": [<name>, ...]}
# @runtime Jython
# @category SecAudit

import json
import os
import sys


def _symbol_names(program, limit=2000):
    names = []
    seen = set()
    st = program.getSymbolTable()
    for sym in st.getAllSymbols(True):
        try:
            if sym.isExternal():
                name = sym.getName()
                if name and name not in seen:
                    seen.add(name)
                    names.append(name)
        except Exception:
            continue
        if len(names) >= limit:
            break
    return names


def _export_names(program, limit=2000):
    names = []
    st = program.getSymbolTable()
    for sym in st.getAllSymbols(True):
        try:
            if not sym.isExternal() and sym.isGlobal():
                name = sym.getName()
                if name:
                    names.append(name)
        except Exception:
            continue
        if len(names) >= limit:
            break
    return names


def run():
    args = getScriptArgs()
    out_path = args[0] if args else None
    if not out_path or not str(out_path).endswith(".json"):
        # Defense in depth: the host always passes a .json path under its own
        # temporary directory; anything else is refused rather than written.
        print("SecAuditExports: refusing to write to %r" % (out_path,))
        return
    program = currentProgram
    lib_name = program.getExecutablePath() or program.getName() or "unknown_library"
    doc = {
        "library": os.path.basename(str(lib_name)) or "unknown_library",
        "imports": [{"name": n} for n in _symbol_names(program)],
        "exports": _export_names(program),
    }
    try:
        with open(out_path, "w") as fh:
            json.dump(doc, fh)
        print("SecAuditExports: wrote %s" % out_path)
    except Exception as exc:
        print("SecAuditExports: failed to write %s (%s)" % (out_path, exc))
        sys.exit(1)
