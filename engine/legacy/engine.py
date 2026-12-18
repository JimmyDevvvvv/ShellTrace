"""
Drives one full emulation run with the pure-Python backend (pyemu.py) and
produces the JSON trace the web UI consumes.

Pipeline, per step:
  1. if PC is a fake API stub address -> read stdcall args off the stack,
     call its Python handler, log an apiCall event, apply the return
     value / stdcall cleanup, continue from the return address.
  2. otherwise -> decode+execute exactly one real instruction.
  3. if that instruction was the one conditional branch we care about
     (the anti-debug `jnz`), clone the pre-branch CPU+memory state and
     walk the untaken path for a few instructions to record a "ghost"
     preview, without disturbing the real run.
  4. snapshot registers, note any memory write, append one trace step.

See unicorn_backend.py for the real-emulator version of the same idea.
"""

import json
import struct

from . import pyemu
from . import sample as sample_mod
from .stubs import STUB_SPECS, HALT

GHOST_DEPTH = 3
MAX_STEPS = 200

STACK_BASE = 0x00140000
STACK_SIZE = 0x00010000


def _setup():
    img = sample_mod.memory_image()
    mem = pyemu.Memory()

    code_base, code = img["code"]
    mem.map(code_base, 0x1000, code)

    data_base, data = img["data"]
    mem.map(data_base, 0x1000, data)

    bd_addr, bd_val = img["being_debugged"]
    mem.map(bd_addr, 0x10, bytes([bd_val]))

    stub_addrs = sorted(img["stubs"].keys())
    stub_region_base = min(stub_addrs)
    stub_region_size = (max(stub_addrs) - stub_region_base) + 0x10
    stub_buf = bytearray(stub_region_size)
    for addr in stub_addrs:
        name = img["stubs"][addr]
        _argc, cleanup, _handler = STUB_SPECS[name]
        off = addr - stub_region_base
        if cleanup:
            stub_buf[off: off + 3] = bytes([0xC2]) + struct.pack("<H", cleanup)
        else:
            stub_buf[off] = 0xC3
    mem.map(stub_region_base, stub_region_size, bytes(stub_buf))

    mem.map(STACK_BASE, STACK_SIZE)

    cpu = pyemu.CPU()
    cpu.set32(4, STACK_BASE + STACK_SIZE - 0x100)  # ESP

    return cpu, mem, img


def _build_note(result, api_event=None):
    if api_event:
        return api_event["detail"]
    if result.get("is_jnz"):
        if result["branch_taken"]:
            return "al ≠ 0 (debugger/emulator suspected) — jumping to the evasion path"
        return "al = 0 (not being debugged) — falls through to the decode loop"
    mw = result.get("mem_write")
    if mw:
        esi, old, new = mw
        ch = chr(new) if 32 <= new < 127 else "?"
        return "byte 0x%02X ^ key = 0x%02X ('%s')" % (old, new, ch)
    mnem = result["mnemonic"]
    if mnem.startswith("mov cl") or mnem.startswith("mov ecx"):
        return "sets the decode loop counter"
    if mnem.startswith("mov esi"):
        return "esi now points at the encoded blob"
    if mnem.startswith("mov al, ["):
        return "reads PEB!BeingDebugged — classic anti-emulation gate"
    if mnem.startswith("loop"):
        return "esi++, dec ecx, loop while nonzero"
    if mnem.startswith("jmp"):
        return "control transferred into the decoded buffer"
    if mnem == "hlt":
        return "program halted"
    return ""


def _ghost_trace(scratch_cpu, scratch_mem, start_pc, stub_names, depth=GHOST_DEPTH):
    out = []
    pc = start_pc
    for _ in range(depth):
        if pc in stub_names:
            out.append({"addr": "0x%08X" % pc, "bytes": "--", "mnemonic": "call kernel32!%s" % stub_names[pc]})
            break
        try:
            r = pyemu.step(scratch_cpu, scratch_mem, pc)
        except pyemu.EmuError:
            break
        out.append({"addr": "0x%08X" % pc, "bytes": r["hexbytes"], "mnemonic": r["mnemonic"]})
        if r.get("is_halt"):
            break
        pc = r["new_pc"]
    return out


def _stack_rows(cpu, mem, count=4):
    esp = cpu.get32(4)
    rows = []
    for i in range(count):
        addr = esp + 4 * i
        try:
            val = struct.unpack("<I", mem.read(addr, 4))[0]
            rows.append({"addr": "0x%08X" % addr, "value": "0x%08X" % val})
        except Exception:
            break
    return rows


def _decoded_preview(mem, data_base, length):
    out = []
    for b in mem.read(data_base, length):
        if b == 0:
            break
        out.append(chr(b) if 32 <= b < 127 else "·")
    return "".join(out)


def run():
    cpu, mem, img = _setup()
    stub_names = img["stubs"]
    data_base = img["data"][0]
    plaintext_len = len(sample_mod.PLAINTEXT)

    steps = []
    pc = img["entry"]

    while len(steps) < MAX_STEPS:
        if pc in stub_names:
            name = stub_names[pc]
            argc, cleanup, handler = STUB_SPECS[name]
            esp = cpu.get32(4)
            args = [struct.unpack("<I", mem.read(esp + 4 + 4 * i, 4))[0] for i in range(argc)]
            retval, event = handler(args, mem.read, sample_mod.WINEXEC_STUB)

            hexbytes = "C3" if cleanup == 0 else ("C2 %02X %02X" % (cleanup & 0xFF, (cleanup >> 8) & 0xFF))
            step = {
                "addr": "0x%08X" % pc,
                "bytes": hexbytes,
                "mnemonic": "%s(...)  ; %s" % (name, event["phase"]),
                "note": event["detail"],
                "regs": pyemu.regs_snapshot(cpu, pc),
                "apiCall": event,
                "preview": _decoded_preview(mem, data_base, plaintext_len),
                "stack": _stack_rows(cpu, mem),
            }

            if retval is HALT:
                step["final"] = True
                steps.append(step)
                break

            cpu.set32(0, retval)
            ret_addr = struct.unpack("<I", mem.read(esp, 4))[0]
            cpu.set32(4, esp + 4 + cleanup)
            steps.append(step)
            pc = ret_addr
            continue

        pre_cpu, pre_mem = cpu.clone(), mem.clone()
        try:
            result = pyemu.step(cpu, mem, pc)
        except pyemu.EmuError as exc:
            steps.append({
                "addr": "0x%08X" % pc, "bytes": "??", "mnemonic": "ERROR: %s" % exc,
                "note": "emulation stopped", "regs": pyemu.regs_snapshot(cpu, pc), "final": True,
                "preview": _decoded_preview(mem, data_base, plaintext_len),
                "stack": _stack_rows(cpu, mem),
            })
            break

        is_jnz = bool(result.get("is_jnz"))
        ghost = None
        if is_jnz:
            alt_pc = result["branch_fallthrough"] if result["branch_taken"] else result["branch_target"]
            ghost = _ghost_trace(pre_cpu, pre_mem, alt_pc, stub_names)

        step = {
            "addr": "0x%08X" % pc,
            "bytes": result["hexbytes"],
            "mnemonic": result["mnemonic"],
            "note": _build_note(result),
            "regs": pyemu.regs_snapshot(cpu, pc),
            "preview": _decoded_preview(mem, data_base, plaintext_len),
            "stack": _stack_rows(cpu, mem),
        }
        if result.get("mem_write"):
            esi, old, new = result["mem_write"]
            step["mem"] = {
                "addr": "0x%08X" % esi, "from": "%02X" % old, "to": "%02X" % new,
                "char": chr(new) if 32 <= new < 127 else "\\0",
            }
        if is_jnz:
            step["isBranch"] = True
            step["branchGhost"] = ghost
            step["branchGhostNote"] = (
                "If al ≠ 0 (a debugger or emulator is detected), the real sample jumps here "
                "instead — it exits quietly without ever reaching the decode loop or revealing the payload."
            )

        if result.get("is_halt"):
            step["final"] = True
            steps.append(step)
            break

        steps.append(step)
        pc = result["new_pc"]

    return {
        "meta": {
            "title": "ShellTrace Demo",
            "sample": "stager_x86.bin · xor-decode + anti-debug gate",
            "backend": "pyemu (pure-Python fallback)",
        },
        "steps": steps,
    }


def main():
    import argparse
    p = argparse.ArgumentParser(description="Run the ShellTrace demo sample and emit trace.json")
    p.add_argument("-o", "--out", default="trace.json")
    args = p.parse_args()
    trace = run()
    with open(args.out, "w") as f:
        json.dump(trace, f, indent=2)
    print("wrote %d steps to %s" % (len(trace["steps"]), args.out))


if __name__ == "__main__":
    main()
