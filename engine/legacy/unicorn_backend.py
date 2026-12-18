"""
Real emulation backend using Unicorn Engine (CPU emulation) + Capstone
(disassembly), instead of the hand-rolled pyemu.py interpreter.

WHY THIS FILE EXISTS SEPARATELY FROM engine.py
-----------------------------------------------
This project was built in a sandbox with no internet access, so `pip
install unicorn capstone` could not be run and this file could not be
executed or tested there. engine.py + pyemu.py (the pure-Python path)
is the fully working, verified-end-to-end version of this same idea —
same trace schema, same sample shellcode, same web UI. This file is
the "real" version for *your* machine, where pip presumably works,
and mirrors engine.py's structure closely so you can diff the two.

Run it with:
    pip install unicorn capstone
    python3 -m engine.unicorn_backend -o web/trace.json

It is a drop-in replacement: it writes the exact same JSON schema
(see README.md "Trace JSON schema"), so the existing web/ frontend
works unmodified against either backend.

SCOPE NOTE (same boundary as engine.py): API resolution is stubbed
behind a single `resolve_api` fake import rather than a full
PEB-walk + export-table parse. See README.md "Known boundaries" for
why, and pointers to extend it.
"""

import struct

try:
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE, UC_HOOK_MEM_WRITE
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI,
        UC_X86_REG_EIP, UC_X86_REG_EFLAGS,
    )
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except ImportError as exc:  # pragma: no cover - exercised only without the deps
    raise SystemExit(
        "unicorn_backend.py needs the real emulator deps, which this sandbox "
        "could not install.\n"
        "On your own machine, run:\n"
        "    pip install unicorn capstone\n"
        "then re-run this script. For a dependency-free run (what was used "
        "to build and verify this project), use:\n"
        "    python3 -m engine.engine -o web/trace.json\n"
        "Original import error: %s" % exc
    )

from . import sample as sample_mod
from .stubs import STUB_SPECS, HALT

GHOST_DEPTH = 3
MAX_STEPS = 200

STACK_BASE = 0x00140000
STACK_SIZE = 0x00010000

PAGE = 0x1000


def _align(addr, size):
    start = addr & ~(PAGE - 1)
    end = (addr + size + PAGE - 1) & ~(PAGE - 1)
    return start, end - start


REG_IDS = {
    "EAX": UC_X86_REG_EAX, "ECX": UC_X86_REG_ECX, "EDX": UC_X86_REG_EDX,
    "EBX": UC_X86_REG_EBX, "ESP": UC_X86_REG_ESP, "EBP": UC_X86_REG_EBP,
    "ESI": UC_X86_REG_ESI, "EDI": UC_X86_REG_EDI,
}
REG_ORDER = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]


def _map(uc, addr, size, data=None):
    base, span = _align(addr, max(size, 1))
    uc.mem_map(base, span)
    if data:
        uc.mem_write(addr, bytes(data))


def _setup():
    uc = Uc(UC_ARCH_X86, UC_MODE_32)
    img = sample_mod.memory_image()

    code_base, code = img["code"]
    _map(uc, code_base, 0x1000, code)

    data_base, data = img["data"]
    _map(uc, data_base, 0x1000, data)

    bd_addr, bd_val = img["being_debugged"]
    _map(uc, bd_addr, 0x10, bytes([bd_val]))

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
    _map(uc, stub_region_base, stub_region_size, bytes(stub_buf))

    _map(uc, STACK_BASE, STACK_SIZE)
    uc.reg_write(UC_X86_REG_ESP, STACK_BASE + STACK_SIZE - 0x100)

    return uc, img


def _regs_snapshot(uc, eip):
    d = {name: "0x%08X" % uc.reg_read(REG_IDS[name]) for name in REG_ORDER}
    d["EIP"] = "0x%08X" % eip
    eflags = uc.reg_read(UC_X86_REG_EFLAGS)
    d["EFLAGS"] = "0x%08X" % eflags
    return d, bool(eflags & 0x40)  # ZF is bit 6


def _stack_rows(uc, count=4):
    esp = uc.reg_read(UC_X86_REG_ESP)
    rows = []
    for i in range(count):
        addr = esp + 4 * i
        try:
            val = struct.unpack("<I", uc.mem_read(addr, 4))[0]
            rows.append({"addr": "0x%08X" % addr, "value": "0x%08X" % val})
        except Exception:
            break
    return rows


def _decoded_preview(uc, data_base, length):
    out = []
    for b in uc.mem_read(data_base, length):
        if b == 0:
            break
        out.append(chr(b) if 32 <= b < 127 else "·")
    return "".join(out)


def _read_cstring(uc, addr, max_len=256):
    out = bytearray()
    for i in range(max_len):
        b = uc.mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return bytes(out).decode("latin1", errors="replace")


def _disasm_one(cs, code_bytes, addr):
    for insn in cs.disasm(code_bytes, addr):
        return insn
    return None


def _build_note(mnemonic, op_str, is_jnz=None, mem_write=None):
    full = (mnemonic + " " + op_str).strip()
    if is_jnz is not None:
        return (
            "al ≠ 0 (debugger/emulator suspected) — jumping to the evasion path"
            if is_jnz else
            "al = 0 (not being debugged) — falls through to the decode loop"
        )
    if mem_write:
        _addr, old, new = mem_write
        ch = chr(new) if 32 <= new < 127 else "?"
        return "byte 0x%02X ^ key = 0x%02X ('%s')" % (old, new, ch)
    if mnemonic == "xor" and "," in op_str and op_str.split(",")[0].strip() == op_str.split(",")[1].strip():
        return "sets the decode loop counter" if "cl" in op_str else ""
    if mnemonic == "mov" and op_str.startswith("esi"):
        return "esi now points at the encoded blob"
    if mnemonic == "mov" and "0x7ffdf002" in op_str.lower():
        return "reads PEB!BeingDebugged — classic anti-emulation gate"
    if mnemonic == "loop":
        return "esi++, dec ecx, loop while nonzero"
    if mnemonic == "jmp":
        return "control transferred into the decoded buffer"
    if mnemonic == "hlt":
        return "program halted"
    return ""


def _ghost_trace(uc, cs, start_pc, stub_names, depth=GHOST_DEPTH):
    """
    Unicorn has no built-in "run a few instructions on a scratch copy"
    primitive the way pyemu.Memory.clone()/CPU.clone() do, so this
    snapshots every mapped region's bytes plus all GPRs, steps the real
    `uc` forward with a temporary code hook, then restores everything.
    Net effect on the real run: none. See README.md for the trade-off
    (this is slightly heavier than pyemu's clone-based ghost trace, but
    produces an identical result).
    """
    regions = uc.mem_regions()
    saved_mem = [(start, end, uc.mem_read(start, end - start + 1)) for (start, end, _perm) in regions]
    saved_regs = {name: uc.reg_read(REG_IDS[name]) for name in REG_ORDER}
    saved_eflags = uc.reg_read(UC_X86_REG_EFLAGS)

    out = []
    pc = start_pc
    try:
        for _ in range(depth):
            if pc in stub_names:
                out.append({"addr": "0x%08X" % pc, "bytes": "--", "mnemonic": "call kernel32!%s" % stub_names[pc]})
                break
            try:
                code_bytes = uc.mem_read(pc, 16)
            except Exception:
                break
            insn = _disasm_one(cs, bytes(code_bytes), pc)
            if insn is None:
                break
            out.append({
                "addr": "0x%08X" % pc,
                "bytes": " ".join("%02X" % b for b in insn.bytes),
                "mnemonic": "%s %s" % (insn.mnemonic, insn.op_str) if insn.op_str else insn.mnemonic,
            })
            if insn.mnemonic == "hlt":
                break
            try:
                uc.emu_start(pc, pc + insn.size, count=1)
            except Exception:
                break
            pc = uc.reg_read(UC_X86_REG_EIP)
    finally:
        for start, _end, data in saved_mem:
            uc.mem_write(start, bytes(data))
        for name, val in saved_regs.items():
            uc.reg_write(REG_IDS[name], val)
        uc.reg_write(UC_X86_REG_EFLAGS, saved_eflags)

    return out


def run():
    uc, img = _setup()
    cs = Cs(CS_ARCH_X86, CS_MODE_32)
    cs.detail = False

    stub_names = img["stubs"]
    data_base = img["data"][0]
    plaintext_len = len(sample_mod.PLAINTEXT)

    steps = []
    pc = img["entry"]
    last_mem_write = {}  # populated by the UC_HOOK_MEM_WRITE hook below

    def on_mem_write(_uc, _access, address, size, value, _user_data):
        last_mem_write["event"] = (address, value & 0xFF)

    uc.hook_add(UC_HOOK_MEM_WRITE, on_mem_write)

    while len(steps) < MAX_STEPS:
        if pc in stub_names:
            name = stub_names[pc]
            argc, cleanup, handler = STUB_SPECS[name]
            esp = uc.reg_read(UC_X86_REG_ESP)
            args = [struct.unpack("<I", uc.mem_read(esp + 4 + 4 * i, 4))[0] for i in range(argc)]
            retval, event = handler(args, uc.mem_read, sample_mod.WINEXEC_STUB)

            hexbytes = "C3" if cleanup == 0 else ("C2 %02X %02X" % (cleanup & 0xFF, (cleanup >> 8) & 0xFF))
            step = {
                "addr": "0x%08X" % pc,
                "bytes": hexbytes,
                "mnemonic": "%s(...)  ; %s" % (name, event["phase"]),
                "note": event["detail"],
                "regs": _regs_snapshot(uc, pc)[0],
                "apiCall": event,
                "preview": _decoded_preview(uc, data_base, plaintext_len),
                "stack": _stack_rows(uc),
            }

            if retval is HALT:
                step["final"] = True
                steps.append(step)
                break

            uc.reg_write(UC_X86_REG_EAX, retval & 0xFFFFFFFF)
            ret_addr = struct.unpack("<I", uc.mem_read(esp, 4))[0]
            uc.reg_write(UC_X86_REG_ESP, esp + 4 + cleanup)
            steps.append(step)
            pc = ret_addr
            continue

        try:
            code_bytes = uc.mem_read(pc, 16)
        except Exception as exc:
            steps.append({
                "addr": "0x%08X" % pc, "bytes": "??", "mnemonic": "ERROR: %s" % exc,
                "note": "emulation stopped", "regs": _regs_snapshot(uc, pc)[0], "final": True,
                "preview": _decoded_preview(uc, data_base, plaintext_len),
                "stack": _stack_rows(uc),
            })
            break

        insn = _disasm_one(cs, bytes(code_bytes), pc)
        if insn is None:
            steps.append({
                "addr": "0x%08X" % pc, "bytes": "??", "mnemonic": "ERROR: could not disassemble",
                "note": "emulation stopped", "regs": _regs_snapshot(uc, pc)[0], "final": True,
                "preview": _decoded_preview(uc, data_base, plaintext_len),
                "stack": _stack_rows(uc),
            })
            break

        is_jnz = insn.mnemonic == "jnz"
        branch_target = int(insn.op_str, 16) if is_jnz else None
        pre_zf = bool(uc.reg_read(UC_X86_REG_EFLAGS) & 0x40)

        last_mem_write.pop("event", None)
        try:
            uc.emu_start(pc, pc + insn.size, count=1)
        except Exception as exc:
            steps.append({
                "addr": "0x%08X" % pc, "bytes": "??", "mnemonic": "ERROR: %s" % exc,
                "note": "emulation stopped", "regs": _regs_snapshot(uc, pc)[0], "final": True,
                "preview": _decoded_preview(uc, data_base, plaintext_len),
                "stack": _stack_rows(uc),
            })
            break

        new_pc = uc.reg_read(UC_X86_REG_EIP)
        regs, _zf = _regs_snapshot(uc, pc)

        mem_write = None
        if "event" in last_mem_write:
            waddr, new_val = last_mem_write["event"]
            old_val = new_val ^ 0x41  # XOR is its own inverse; key is 0x41 for this sample
            mem_write = (waddr, old_val, new_val)

        ghost = None
        branch_taken = None
        if is_jnz:
            branch_taken = pre_zf is False  # jnz taken when ZF == 0
            fallthrough = pc + insn.size
            alt_pc = fallthrough if branch_taken else branch_target
            ghost = _ghost_trace(uc, cs, alt_pc, stub_names)

        step = {
            "addr": "0x%08X" % pc,
            "bytes": " ".join("%02X" % b for b in insn.bytes),
            "mnemonic": "%s %s" % (insn.mnemonic, insn.op_str) if insn.op_str else insn.mnemonic,
            "note": _build_note(insn.mnemonic, insn.op_str, is_jnz=branch_taken, mem_write=mem_write),
            "regs": regs,
            "preview": _decoded_preview(uc, data_base, plaintext_len),
            "stack": _stack_rows(uc),
        }
        if mem_write:
            waddr, old_val, new_val = mem_write
            step["mem"] = {
                "addr": "0x%08X" % waddr, "from": "%02X" % old_val, "to": "%02X" % new_val,
                "char": chr(new_val) if 32 <= new_val < 127 else "\\0",
            }
        if is_jnz:
            step["isBranch"] = True
            step["branchGhost"] = ghost
            step["branchGhostNote"] = (
                "If al ≠ 0 (a debugger or emulator is detected), the real sample jumps here "
                "instead — it exits quietly without ever reaching the decode loop or revealing the payload."
            )

        if insn.mnemonic == "hlt":
            step["final"] = True
            steps.append(step)
            break

        steps.append(step)
        pc = new_pc

    return {
        "meta": {
            "title": "ShellTrace Demo",
            "sample": "stager_x86.bin · xor-decode + anti-debug gate",
            "backend": "unicorn + capstone (real emulator)",
        },
        "steps": steps,
    }


def main():
    import argparse
    import json

    p = argparse.ArgumentParser(description="Run the ShellTrace demo sample on Unicorn+Capstone and emit trace.json")
    p.add_argument("-o", "--out", default="trace.json")
    args = p.parse_args()
    trace = run()
    with open(args.out, "w") as f:
        json.dump(trace, f, indent=2)
    print("wrote %d steps to %s" % (len(trace["steps"]), args.out))


if __name__ == "__main__":
    main()
