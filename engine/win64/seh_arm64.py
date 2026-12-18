"""
Exception dispatch for 64-bit Windows on ARM64.

Covers the path that in-memory ARM64 payloads actually use: vectored
exception handlers (AddVectoredExceptionHandler), software exceptions
(RaiseException / RtlRaiseException), NtContinue / RtlRestoreContext, and the
unhandled-exception filter (SetUnhandledExceptionFilter). The dispatch order
mirrors ntdll's RtlDispatchException as seen from user mode:

    VEH list (in order) -> unhandled filter

Each handler runs as emulated code: it is entered with X0 pointing at an
EXCEPTION_POINTERS, LR set to an internal return stub, and its return value in
W0 decides what happens (EXCEPTION_CONTINUE_EXECUTION = -1 resumes from the,
possibly edited, CONTEXT_ARM64; EXCEPTION_CONTINUE_SEARCH = 0 moves on).

Not modelled on ARM64: frame-based (.pdata / .xdata) __try/__except
unwinding. ARM64 uses a different unwind-code encoding from x64; its scope
tables are not walked, so a payload that relies on compiled __except frames
(rather than VEH) will fall through to the unhandled filter. x86 and x64 do
have full frame SEH (see seh64.py).
"""

import struct

from ..winenv.env import EmulationStop, EXC_CODES, EXC_NAMES
from ..x86.memory import MemFault

M64 = (1 << 64) - 1
CTX_SIZE = 0x390
REC_SIZE = 0x98
# CONTEXT_ARM64: X0..X28 at 0x08.., Fp 0xF0, Lr 0xF8, Sp 0x100, Pc 0x108, Cpsr 0x04
CTX_X0 = 0x08
CTX_FP = 0xF0
CTX_LR = 0xF8
CTX_SP = 0x100
CTX_PC = 0x108
CTX_CPSR = 0x04
SP = 31
LR = 30
FP = 29


def write_context(mem, addr, regs, pc, cpsr):
    c = bytearray(CTX_SIZE)
    struct.pack_into("<I", c, 0x00, 0x40000F)          # CONTEXT_ARM64 | CONTROL|INTEGER|FLOATING|FLAGS
    struct.pack_into("<I", c, CTX_CPSR, cpsr & 0xFFFFFFFF)
    for i in range(29):                                 # X0..X28
        struct.pack_into("<Q", c, CTX_X0 + 8 * i, regs[i] & M64)
    struct.pack_into("<Q", c, CTX_FP, regs[FP] & M64)
    struct.pack_into("<Q", c, CTX_LR, regs[LR] & M64)
    struct.pack_into("<Q", c, CTX_SP, regs[SP] & M64)
    struct.pack_into("<Q", c, CTX_PC, pc & M64)
    mem.write(addr, bytes(c))


def read_context(mem, addr):
    regs = [0] * 32
    for i in range(29):
        regs[i] = struct.unpack_from("<Q", mem.read(addr + CTX_X0 + 8 * i, 8))[0]
    regs[FP] = struct.unpack("<Q", mem.read(addr + CTX_FP, 8))[0]
    regs[LR] = struct.unpack("<Q", mem.read(addr + CTX_LR, 8))[0]
    regs[SP] = struct.unpack("<Q", mem.read(addr + CTX_SP, 8))[0]
    pc = struct.unpack("<Q", mem.read(addr + CTX_PC, 8))[0]
    cpsr = struct.unpack("<I", mem.read(addr + CTX_CPSR, 4))[0]
    return regs, pc, cpsr


def write_record(mem, addr, code, flags, exc_addr, params):
    r = bytearray(REC_SIZE)
    struct.pack_into("<IIQQI", r, 0, code & 0xFFFFFFFF, flags, 0, exc_addr & M64, len(params))
    for i, v in enumerate(params[:15]):
        struct.pack_into("<Q", r, 0x20 + 8 * i, v & M64)
    mem.write(addr, bytes(r))


def dispatch(env, fault=None, insn_addr=0, code=None, params=None, flags=0, ctx_regs=None, ctx_pc=None):
    cpu, mem = env.cpu, env.mem
    if code is None:
        code = EXC_CODES.get(fault.kind)
        if code is None:
            return False
        if fault.kind == "int3" and env.p["debugger"]:
            env.record("exception", code=code, name="EXCEPTION_BREAKPOINT", address=insn_addr, fault="brk",
                       fault_addr=insn_addr, consumed_by_debugger=True,
                       detail="debugger consumed the breakpoint; no handler ran")
            cpu.pc = insn_addr + 4
            return True
        exc_addr = fault.addr if fault.kind == "unmapped-exec" else insn_addr
        if fault.kind == "unmapped-exec":
            params = [8, fault.addr]
        elif fault.kind == "unmapped-read":
            params = [0, fault.addr]
        elif fault.kind == "unmapped-write":
            params = [1, fault.addr]
        else:
            params = []
    else:
        exc_addr = insn_addr
        params = list(params or [])
    regs = list(ctx_regs if ctx_regs is not None else cpu.regs)
    pc = ctx_pc if ctx_pc is not None else insn_addr
    if fault is not None and fault.kind == "unmapped-exec":
        pc = fault.addr
    sp = regs[SP]
    base = (sp - 0x1000) & ~0xF
    ctx = base + 0x100
    rec = ctx + CTX_SIZE
    ptrs = rec + 0xA0
    try:
        if not mem.is_mapped(base) or not mem.is_mapped(ptrs + 0x10):
            return False
        write_context(mem, ctx, regs, pc, cpu.flags)
        write_record(mem, rec, code, flags, exc_addr, params)
        mem.write(ptrs, struct.pack("<QQ", rec, ctx))
    except MemFault:
        return False
    frame = {"code": code, "ctx": ctx, "rec": rec, "ptrs": ptrs, "base": base, "stage": "veh",
             "veh_i": 0, "addr": exc_addr}
    env.exc_stack.append(frame)
    env.record("exception", code=code, name=EXC_NAMES.get(code, "0x%08X" % code), address=exc_addr,
               fault=fault.kind if fault else "software", fault_addr=fault.addr if fault else exc_addr,
               detail=str(fault) if fault else "RaiseException(0x%08X)" % code)
    if next_handler(env, frame):
        return True
    env.exc_stack.pop()
    return False


def _call(env, frame, target, x0, ret_name):
    cpu = env.cpu
    regs = list(cpu.regs)
    regs[0] = x0 & M64
    regs[LR] = env.internal[ret_name]        # ret jumps back into our stub
    cpu.regs = regs
    cpu.pc = target
    cpu._pending_reset = True


def next_handler(env, frame):
    if frame["stage"] == "veh":
        if frame["veh_i"] < len(env.veh):
            h = env.veh[frame["veh_i"]]
            frame["veh_i"] += 1
            _call(env, frame, h, frame["ptrs"], "veh_return")
            env.record("exception_handler", handler=h, type="VEH (ARM64)")
            return True
        frame["stage"] = "filter"
    if frame["stage"] == "filter":
        frame["stage"] = "done"
        if env.unhandled_filter and not env.p["debugger"]:
            _call(env, frame, env.unhandled_filter, frame["ptrs"], "filter_return")
            env.record("exception_handler", handler=env.unhandled_filter, type="UnhandledExceptionFilter (ARM64)")
            return True
    return False


def resume_from_context(env, frame):
    regs, pc, cpsr = read_context(env.mem, frame["ctx"])
    cpu = env.cpu
    cpu.regs = regs
    cpu.pc = pc
    cpu.flags = cpsr
    cpu._pending_reset = True


def handler_returned(env, kind):
    cpu = env.cpu
    if not env.exc_stack:
        raise EmulationStop("exception handler returned with no exception in flight")
    frame = env.exc_stack[-1]
    rv = cpu.regs[0] & 0xFFFFFFFF
    resume = rv == 0xFFFFFFFF                 # EXCEPTION_CONTINUE_EXECUTION
    if kind == "filter_return" and not resume:
        env.exc_stack.pop()
        raise EmulationStop("unhandled exception", "filter returned 0x%X; process terminates" % rv)
    if resume:
        resume_from_context(env, frame)
        env.exc_stack.pop()
        return env.record("exception_resume", eip=cpu.pc, via=kind.replace("_return", "").upper(),
                          detail="handler resumed execution at 0x%X" % cpu.pc)
    if next_handler(env, frame):
        return env.record("exception_continue_search", via=kind)
    env.exc_stack.pop()
    raise EmulationStop("unhandled exception", EXC_NAMES.get(frame["code"], "0x%08X" % frame["code"]))
