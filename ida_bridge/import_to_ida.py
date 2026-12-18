"""
Push ShellTrace results back into IDA: comments, colours, function names.

In IDA: File > Script file... > import_to_ida.py, then pick either
  - an annotations file (python3 -m engine.ida_export trace.json -o notes.json), or
  - a trace.json produced with analysis (annotations are built on the fly
    if the ShellTrace folder is next to this script).

Addresses are rebased automatically when the IDB's image base differs from
the base the trace was emulated at.

NOTE: written against the IDA 7.x/8.x/9.x idc/idaapi API. It was NOT run
inside IDA while building ShellTrace (no IDA in the build environment);
the annotation JSON it reads is tested.
"""

import json
import os
import sys

try:
    import idc
    import idaapi
    import ida_kernwin
    import ida_nalt
    IN_IDA = True
except ImportError:
    IN_IDA = False


def load(path):
    with open(path) as f:
        data = json.load(f)
    if data.get("format") == "shelltrace-ida-annotations":
        return data
    if "steps" in data:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        if here not in sys.path:
            sys.path.insert(0, here)
        from engine.analysis.ida import annotations
        return annotations(data)
    raise ValueError("not a ShellTrace trace or annotations file")


def _rgb_to_bgr(rgb):
    # ShellTrace emits RGB; IDA's set_color takes BGR.
    return ((rgb & 0xFF) << 16) | (rgb & 0x00FF00) | ((rgb >> 16) & 0xFF)


def _exists(ea):
    # don't touch addresses the database doesn't actually contain
    return ea != idc.BADADDR and idc.is_loaded(ea)


def apply(notes, delta=0, prefix_existing=True):
    n_c = n_col = n_n = 0
    to_bgr = notes.get("color_format", "rgb") == "rgb"
    for addr, text in notes["comments"].items():
        ea = int(addr, 16) + delta
        if not _exists(ea):
            continue
        try:
            old = idc.get_cmt(ea, 0) or ""
            if text in old:
                continue
            idc.set_cmt(ea, (old + "\n" + text).strip() if prefix_existing else text, 0)
            n_c += 1
        except Exception as e:
            print("[ShellTrace] comment at %#x skipped: %s" % (ea, e))
    for addr, col in notes["colors"].items():
        ea = int(addr, 16) + delta
        if not _exists(ea):
            continue
        try:
            idc.set_color(ea, idc.CIC_ITEM, _rgb_to_bgr(col) if to_bgr else col)
            n_col += 1
        except Exception as e:
            print("[ShellTrace] colour at %#x skipped: %s" % (ea, e))
    for addr, name in notes["names"].items():
        ea = int(addr, 16) + delta
        if not _exists(ea):
            continue
        try:
            if idaapi.get_func(ea) is None:
                idaapi.add_func(ea)
            cur = idc.get_func_name(ea) or ""
            if cur.startswith("sub_") or not cur:
                idc.set_name(ea, name, idc.SN_NOWARN | idc.SN_NOCHECK)
                n_n += 1
        except Exception as e:
            print("[ShellTrace] rename at %#x skipped: %s" % (ea, e))
    return n_c, n_col, n_n


def main():
    path = ida_kernwin.ask_file(0, "*.json", "ShellTrace trace or annotations")
    if not path:
        return
    notes = load(path)
    delta = 0
    if notes.get("base"):
        delta = ida_nalt.get_imagebase() - int(notes["base"], 16)
    c, col, n = apply(notes, delta)
    if notes.get("summary"):
        idc.set_cmt(ida_nalt.get_imagebase(), "ShellTrace: " + notes["summary"][:900], 1)
    print("[ShellTrace] %d comments, %d coloured items, %d functions renamed (rebase delta %+#x)" % (c, col, n, delta))


if IN_IDA and __name__ == "__main__":
    main()
