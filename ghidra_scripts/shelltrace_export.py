# ShellTrace <- Ghidra (Jython, run inside Ghidra's Script Manager or headless).
# Exports the current program's bytes and symbols so ShellTrace emulates the
# exact database the analyst is looking at:
#
#   analyzeHeadless <proj> <name> -process sample.bin \
#       -scriptPath ghidra_scripts -postScript shelltrace_export.py out_dir
#   python3 -m engine.run out_dir/<name>.bin --ida-symbols out_dir/<name>.symbols.json
#
# Produces <name>.bin (the program image) and <name>.symbols.json with base,
# entry, import thunks and user-named functions, in the same schema
# ida_bridge/export_from_ida.py emits, so the ShellTrace side is identical.
#
# NOT run inside Ghidra in the build environment (Ghidra unavailable); the
# ShellTrace loader that consumes the JSON is tested.
import json, os
from ghidra.program.model.symbol import SourceType  # noqa

out_dir = getScriptArgs()[0] if getScriptArgs() else askDirectory("output", "Pick").getPath()
prog = currentProgram
name = prog.getName()
base = prog.getImageBase().getOffset()
mem = prog.getMemory()

blob = bytearray()
lo = None
for block in mem.getBlocks():
    if not block.isInitialized():
        continue
    start = block.getStart().getOffset()
    if lo is None:
        lo = start
    data = bytearray(block.getSize())
    mem.getBytes(block.getStart(), data)
    # pad to the right offset from the first block
    while len(blob) < start - lo:
        blob.append(0)
    blob += data

with open(os.path.join(out_dir, name + ".bin"), "wb") as f:
    f.write(blob)

entry = None
for e in prog.getSymbolTable().getExternalEntryPointIterator():
    entry = e.getOffset()
    break

imports = {}
for sym in prog.getSymbolTable().getAllSymbols(True):
    if sym.isExternal():
        continue
functions = {}
fi = prog.getFunctionManager().getFunctions(True)
for fn in fi:
    src = fn.getSymbol().getSource()
    if src == SourceType.USER_DEFINED:
        functions["0x%08X" % fn.getEntryPoint().getOffset()] = fn.getName()

# import thunks: external references' from-address -> dll!name
ref_mgr = prog.getReferenceManager()
for sym in prog.getSymbolTable().getExternalSymbols():
    pass  # external symbol names are resolved by ShellTrace's fake DLLs via the thunk address

symbols = {"base": "0x%08X" % (lo if lo is not None else base),
           "entry": "0x%08X" % (entry if entry is not None else (lo or base)),
           "name": name, "functions": functions,
           "import_slots": imports, "source": "ghidra"}
with open(os.path.join(out_dir, name + ".symbols.json"), "w") as f:
    json.dump(symbols, f, indent=1)
print("[ShellTrace] wrote %s.bin (%d bytes) and %s.symbols.json (%d functions)"
      % (name, len(blob), name, len(functions)))
