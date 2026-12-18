"""
ShellTrace / IDA Pro export bridge.

Run this FROM INSIDE IDA (File -> Script file..., or paste into the
Shift+F9 script console) with a selection made in the disassembly view
(or just your cursor inside a function if you didn't select anything --
it'll fall back to the whole function).

It writes two files next to each other:
    <name>.bin            - the raw bytes of the selection
    <name>.symbols.json   - base address, entry point, and whatever IDA
                             knows about names/comments/call targets in
                             that range, so the trace viewer can show
                             "call WinExec" instead of "call 0x77E10010"

Then, OUTSIDE IDA, in the shelltrace project folder (no installs needed):
    python3 -m engine.run <name>.bin --ida-symbols <name>.symbols.json -o web/trace.json
    cd web && python3 -m http.server 8000

The emulator maps the bytes at the same addresses IDA shows, fills the
import slots your code calls through with its fake DLLs' entry points, and
labels the trace with IDA's names and comments.

IMPORTANT - this script was written without access to IDA (it couldn't be
tested in the sandbox this project was built in; the engine side that
consumes its output is tested). It targets modern
IDA 7.x's idc/idaapi/idautils API. If something here throws on your IDA
version, the most likely culprits are noted inline -- please report back
what broke so it can get fixed in one pass instead of trial and error.

Scope: x86-32 only, matching the rest of this project. 64-bit selections
are rejected up front rather than silently producing garbage.
"""

import json
import os

import idc
import idaapi
import idautils


def _is_64bit():
    try:
        return bool(idaapi.inf_is_64bit())
    except AttributeError:
        # Older IDA: fall back to the LFLG_64BIT flag.
        try:
            return bool(idc.get_inf_attr(idc.INF_LFLAGS) & idc.LFLG_64BIT)
        except Exception:
            return False


def _get_range():
    start = idc.read_selection_start()
    end = idc.read_selection_end()
    if start != idc.BADADDR and end != idc.BADADDR and end > start:
        return start, end

    ea = idc.get_screen_ea()
    func = idaapi.get_func(ea)
    if func is None:
        raise RuntimeError(
            "No selection in the disassembly view, and no function at the "
            "cursor. Select the shellcode bytes you want to export, or "
            "place the cursor inside a defined function, then re-run."
        )
    return func.start_ea, func.end_ea


def _collect_names(start, end):
    names = {}
    for ea, name in idautils.Names():
        if start <= ea < end:
            names[ea] = name
    # Heads inside the range that only have a function/local name (not
    # always surfaced by idautils.Names()) still get a label if one exists.
    for ea in idautils.Heads(start, end):
        fn = idc.get_func_name(ea)
        if fn and ea not in names:
            names[ea] = fn
    return names


def _collect_comments(start, end):
    comments = {}
    for ea in idautils.Heads(start, end):
        c = idc.get_cmt(ea, 0) or idc.get_cmt(ea, 1)
        if c:
            comments[ea] = c
    return comments


def _collect_call_targets(start, end):
    """
    For every call/jmp in range whose operand points OUTSIDE the range,
    record IDA's name for what it points at:
      - import_slots: `call ds:WinExec` / `call dword ptr [X]` -- X is the
        IAT slot; the emulator fills it with its own WinExec address.
      - external_calls: `call j_WinExec` / `call sub_X` -- X is code (an
        import thunk or a helper); the emulator treats a named API there
        as the API itself.
    """
    slots = {}
    calls = {}
    for ea in idautils.Heads(start, end):
        mnem = idc.print_insn_mnem(ea).lower()
        if mnem not in ("call", "jmp"):
            continue
        for n in (0,):
            optype = idc.get_operand_type(ea, n)
            # o_near (7) / o_far (6): direct address operand.
            if optype in (idc.o_near, idc.o_far):
                target = idc.get_operand_value(ea, n)
                if target != idc.BADADDR and not (start <= target < end):
                    name = idc.get_name(target)
                    if name:
                        calls[target] = name
            # o_mem (2): e.g. `call ds:WinExec` / `call dword ptr [X]` --
            # the operand value is the pointer slot's address, which
            # itself usually carries the import's name in IDA.
            elif optype == idc.o_mem:
                slot = idc.get_operand_value(ea, n)
                name = idc.get_name(slot)
                if name:
                    slots[slot] = name
    return slots, calls


def export(out_path=None):
    if _is_64bit():
        raise RuntimeError(
            "This binary looks 64-bit. ShellTrace's emulator backends are "
            "x86-32 only (see README.md) -- exporting 64-bit code would "
            "just produce a trace that's wrong from instruction one."
        )

    start, end = _get_range()

    entry = idc.get_screen_ea()
    if not (start <= entry < end):
        entry = start
    # If you want emulation to start somewhere other than the first byte
    # of the selection (e.g. you selected a whole function but want to
    # start mid-way through), put your cursor there before running this.

    blob = idc.get_bytes(start, end - start)
    if blob is None:
        raise RuntimeError("idc.get_bytes() returned nothing for 0x%X..0x%X -- is this range fully loaded/defined?" % (start, end))

    names = _collect_names(start, end)
    comments = _collect_comments(start, end)
    import_slots, external_calls = _collect_call_targets(start, end)

    if out_path is None:
        default_name = (idc.get_root_filename() or "shelltrace_export") + "_%X" % start
        out_path = idaapi.ask_file(1, "%s.symbols.json" % default_name, "Save ShellTrace export as...")
        if not out_path:
            print("[shelltrace] export cancelled")
            return

    if out_path.endswith(".symbols.json"):
        stem = out_path[: -len(".symbols.json")]
    elif out_path.endswith(".json"):
        stem = out_path[: -len(".json")]
    else:
        stem = out_path
    symbols_path = stem + ".symbols.json"
    blob_path = stem + ".bin"

    payload = {
        "base": "0x%08X" % start,
        "entry": "0x%08X" % entry,
        "title": "ShellTrace (IDA import)",
        "source": "%s  [0x%X-0x%X]" % (idc.get_root_filename() or "unnamed", start, end),
        "names": {"0x%X" % ea: name for ea, name in names.items()},
        "comments": {"0x%X" % ea: c for ea, c in comments.items()},
        "import_slots": {"0x%X" % ea: name for ea, name in import_slots.items()},
        "external_calls": {"0x%X" % ea: name for ea, name in external_calls.items()},
    }

    with open(blob_path, "wb") as f:
        f.write(blob)
    with open(symbols_path, "w") as f:
        json.dump(payload, f, indent=2)

    print("[shelltrace] exported %d bytes from 0x%X-0x%X" % (len(blob), start, end))
    print("[shelltrace] entry point: 0x%X  (move your cursor before running to change this)" % entry)
    print("[shelltrace] wrote %s" % blob_path)
    print("[shelltrace] wrote %s" % symbols_path)
    print("[shelltrace] now run, outside IDA, from the shelltrace project folder:")
    print("    python3 -m engine.run %s --ida-symbols %s -o web/trace.json" % (blob_path, symbols_path))


if __name__ == "__main__":
    try:
        export()
    except Exception as e:
        print("[shelltrace] export failed: %s" % e)
