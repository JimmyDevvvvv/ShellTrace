"""
Exception dispatch for 64-bit Windows (x64), the way ntdll's
KiUserExceptionDispatcher / RtlDispatchException does it:

  1. vectored handlers (AddVectoredExceptionHandler), in order, called with
     EXCEPTION_POINTERS*; EXCEPTION_CONTINUE_EXECUTION (-1) resumes from
     the (possibly edited) CONTEXT
  2. frame-based handlers found through the function tables: the image's
     .pdata (exception directory) and tables registered at run time with
     RtlAddFunctionTable. The stack is walked with a real virtual unwinder
     (UNWIND_INFO codes, frame registers, chained infos, leaf functions),
     and every frame whose UNWIND_INFO has an exception handler is called
     as handler(ExceptionRecord, EstablisherFrame, ContextRecord,
     DispatcherContext). ExceptionContinueExecution resumes.
  3. __C_specific_handler (MSVC __try/__except): its scope table is read
     from the handler data; filters run as emulated code and
     EXCEPTION_EXECUTE_HANDLER transfers control to the __except block
     with the frame's non-volatile registers restored
  4. the unhandled-exception filter (SetUnhandledExceptionFilter)

Not modelled: the second (unwind) pass calling termination handlers
(__finally), nested exceptions raised inside a handler beyond simple
re-dispatch, and RtlInstallFunctionTableCallback.
"""

import struct

from ..winenv.env import EmulationStop, EXC_CODES, EXC_NAMES
from ..x86.memory import MemFault

M64 = (1 << 64) - 1
CTX_SIZE = 0x4D0
REC_SIZE = 0x98
DISP_SIZE = 0x50
# CONTEXT offsets of RAX..R15 in our register order (RAX RCX RDX RBX RSP RBP RSI RDI R8..R15)
CTX_REG_OFF = [0x78, 0x80, 0x88, 0x90, 0x98, 0xA0, 0xA8, 0xB0, 0xB8, 0xC0, 0xC8, 0xD0, 0xD8, 0xE0, 0xE8, 0xF0]
CTX_RIP = 0xF8
CTX_EFLAGS = 0x44
UNW_FLAG_EHANDLER = 1
UNW_FLAG_UHANDLER = 2
UNW_FLAG_CHAININFO = 4
RSP = 4


# ---------------------------------------------------------------------------
# CONTEXT / EXCEPTION_RECORD
# ---------------------------------------------------------------------------

def write_context(mem, addr, regs, rip, eflags):
    c = bytearray(CTX_SIZE)
    struct.pack_into("<I", c, 0x30, 0x10001F)                 # CONTEXT_AMD64 | CONTROL|INTEGER|SEGMENTS|FLOATING
    struct.pack_into("<I", c, 0x34, 0x1F80)                   # MxCsr
    struct.pack_into("<HHHHHH", c, 0x38, 0x33, 0x2B, 0x2B, 0x53, 0x2B, 0x2B)
    struct.pack_into("<I", c, CTX_EFLAGS, eflags & 0xFFFFFFFF)
    for off, v in zip(CTX_REG_OFF, regs):
        struct.pack_into("<Q", c, off, v & M64)
    struct.pack_into("<Q", c, CTX_RIP, rip & M64)
    mem.write(addr, bytes(c))


def read_context(mem, addr):
    regs = [struct.unpack_from("<Q", mem.read(addr + off, 8))[0] for off in CTX_REG_OFF]
    rip = struct.unpack("<Q", mem.read(addr + CTX_RIP, 8))[0]
    eflags = struct.unpack("<I", mem.read(addr + CTX_EFLAGS, 4))[0]
    return regs, rip, eflags


def write_record(mem, addr, code, flags, exc_addr, params):
    r = bytearray(REC_SIZE)
    struct.pack_into("<IIQQI", r, 0, code & 0xFFFFFFFF, flags, 0, exc_addr & M64, len(params))
    for i, v in enumerate(params[:15]):
        struct.pack_into("<Q", r, 0x20 + 8 * i, v & M64)
    mem.write(addr, bytes(r))


# ---------------------------------------------------------------------------
# function tables and the virtual unwinder
# ---------------------------------------------------------------------------

def _image_pdata(env, base):
    """(table_addr, count) of a mapped PE32+ image's exception directory."""
    mem = env.mem
    try:
        if mem.read(base, 2) != b"MZ":
            return None
        pe = base + struct.unpack("<I", mem.read(base + 0x3C, 4))[0]
        if mem.read(pe, 4) != b"PE\x00\x00" or struct.unpack("<H", mem.read(pe + 0x18, 2))[0] != 0x20B:
            return None
        nrva = struct.unpack("<I", mem.read(pe + 0x18 + 0x6C, 4))[0]
        if nrva <= 3:
            return None
        rva, size = struct.unpack("<II", mem.read(pe + 0x18 + 0x70 + 3 * 8, 8))
        if not rva or not size:
            return None
        return base + rva, size // 12
    except MemFault:
        return None


def function_tables(env):
    """[(image_base, table_addr, count, origin)] -- run-time tables first, like ntdll."""
    out = [(t["base"], t["table"], t["count"], "RtlAddFunctionTable") for t in getattr(env, "func_tables", [])]
    seen = set()
    for m in [env.host] + list(env.modules.values()):
        if m is None or m.base in seen:
            continue
        seen.add(m.base)
        pd = _image_pdata(env, m.base)
        if pd:
            out.append((m.base, pd[0], pd[1], "%s .pdata" % m.display))
    return out


def lookup_function(env, pc):
    mem = env.mem
    for base, table, count, origin in function_tables(env):
        rel = pc - base
        if rel < 0 or rel > 0xFFFFFFFF:
            continue
        lo, hi = 0, count - 1
        try:
            while lo <= hi:                    # tables are sorted by BeginAddress
                mid = (lo + hi) // 2
                b, e, u = struct.unpack("<III", mem.read(table + 12 * mid, 12))
                if rel < b:
                    hi = mid - 1
                elif rel >= e:
                    lo = mid + 1
                else:
                    return {"base": base, "entry": table + 12 * mid, "begin": b, "end": e, "unwind": u,
                            "origin": origin}
        except MemFault:
            continue
    return None


def _unwind_info(env, base, rva):
    mem = env.mem
    hdr = mem.read(base + rva, 4)
    ver_flags, prolog, ncodes, frame = hdr[0], hdr[1], hdr[2], hdr[3]
    info = {"flags": ver_flags >> 3, "prolog": prolog, "ncodes": ncodes, "freg": frame & 0xF,
            "foff": frame >> 4, "codes": [], "handler": None, "hdata": None, "chain": None}
    raw = mem.read(base + rva + 4, 2 * ncodes) if ncodes else b""
    info["codes"] = [(raw[2 * i], raw[2 * i + 1] & 0xF, raw[2 * i + 1] >> 4,
                      struct.unpack_from("<H", raw, 2 * i)[0]) for i in range(ncodes)]
    tail = base + rva + 4 + 2 * ((ncodes + 1) & ~1)
    if info["flags"] & UNW_FLAG_CHAININFO:
        info["chain"] = struct.unpack("<III", mem.read(tail, 12))
    elif info["flags"] & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER):
        info["handler"] = base + struct.unpack("<I", mem.read(tail, 4))[0]
        info["hdata"] = tail + 4
    return info


def virtual_unwind(env, fn, regs, rip):
    """Undo the prologue of the function containing rip. Returns
    (caller_rip, new_regs, establisher_frame, handler_info)."""
    mem = env.mem
    regs = list(regs)
    base = fn["base"]
    info = _unwind_info(env, base, fn["unwind"])
    first = info
    offset_in_fn = rip - (base + fn["begin"])
    establisher = regs[RSP]
    if first["freg"]:
        establisher = regs[first["freg"]] - 16 * first["foff"]
    machframe = False
    while True:
        codes = info["codes"]
        i = 0
        in_prolog = info is first and offset_in_fn < info["prolog"]
        while i < len(codes):
            off, op, opinfo, slot = codes[i]
            nslots = {0: 1, 1: 2 if opinfo == 0 else 3, 2: 1, 3: 1, 4: 2, 5: 3, 8: 2, 9: 3, 10: 1}.get(op, 1)
            if in_prolog and off > offset_in_fn:
                i += nslots                    # that part of the prologue hasn't run yet
                continue
            if op == 0:                        # UWOP_PUSH_NONVOL
                regs[opinfo] = struct.unpack("<Q", mem.read(regs[RSP], 8))[0]
                regs[RSP] += 8
            elif op == 1:                      # UWOP_ALLOC_LARGE
                if opinfo == 0:
                    regs[RSP] += codes[i + 1][3] * 8
                else:
                    regs[RSP] += codes[i + 1][3] | (codes[i + 2][3] << 16)
            elif op == 2:                      # UWOP_ALLOC_SMALL
                regs[RSP] += opinfo * 8 + 8
            elif op == 3:                      # UWOP_SET_FPREG
                regs[RSP] = regs[info["freg"]] - 16 * info["foff"]
            elif op == 4:                      # UWOP_SAVE_NONVOL
                regs[opinfo] = struct.unpack("<Q", mem.read(establisher + codes[i + 1][3] * 8, 8))[0]
            elif op == 5:                      # UWOP_SAVE_NONVOL_FAR
                regs[opinfo] = struct.unpack("<Q", mem.read(
                    establisher + (codes[i + 1][3] | (codes[i + 2][3] << 16)), 8))[0]
            elif op == 10:                     # UWOP_PUSH_MACHFRAME
                sp = regs[RSP] + (8 if opinfo else 0)
                rip = struct.unpack("<Q", mem.read(sp, 8))[0]
                regs[RSP] = struct.unpack("<Q", mem.read(sp + 24, 8))[0]
                machframe = True
            i += nslots
        if not info["chain"]:
            break
        info = _unwind_info(env, base, info["chain"][2])
    if machframe:
        caller = rip
    else:
        caller = struct.unpack("<Q", mem.read(regs[RSP], 8))[0]
        regs[RSP] += 8
    return caller, regs, establisher, first


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------

def dispatch(env, fault=None, insn_addr=0, code=None, params=None, flags=0, ctx_regs=None, ctx_rip=None):
    """Start dispatching. Returns True if a handler now runs (cpu redirected)."""
    cpu, mem = env.cpu, env.mem
    if code is None:
        code = EXC_CODES.get(fault.kind)
        if code is None:
            return False
        if fault.kind == "int3" and env.p["debugger"]:
            env.record("exception", code=code, name="EXCEPTION_BREAKPOINT", address=insn_addr, fault="int3",
                       fault_addr=insn_addr, consumed_by_debugger=True,
                       detail="debugger consumed the int3; no handler ran")
            cpu.pc = insn_addr + 1
            return True
        exc_addr = insn_addr
        if fault.kind == "unmapped-exec":
            exc_addr, params = fault.addr, [8, fault.addr]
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
    rip = ctx_rip if ctx_rip is not None else insn_addr
    if fault is not None and fault.kind == "unmapped-exec":
        rip = fault.addr
    sp = regs[RSP]
    base = (sp - 0x1000) & ~0xF
    ctx = base + 0x100
    rec = ctx + CTX_SIZE
    ptrs = rec + 0xA0
    disp = ptrs + 0x10
    try:
        if not mem.is_mapped(base) or not mem.is_mapped(disp + DISP_SIZE):
            return False
        write_context(mem, ctx, regs, rip, cpu.flags)
        write_record(mem, rec, code, flags, exc_addr, params)
        mem.write(ptrs, struct.pack("<QQ", rec, ctx))
    except MemFault:
        return False
    frame = {"code": code, "ctx": ctx, "rec": rec, "ptrs": ptrs, "disp": disp, "base": base, "stage": "veh",
             "veh_i": 0, "addr": exc_addr, "walk": (regs, rip), "frames": 0, "scope": None}
    env.exc_stack.append(frame)
    env.record("exception", code=code, name=EXC_NAMES.get(code, "0x%08X" % code), address=exc_addr,
               fault=fault.kind if fault else "software", fault_addr=fault.addr if fault else exc_addr,
               detail=str(fault) if fault else "RaiseException(0x%08X)" % code)
    if next_handler(env, frame):
        return True
    env.exc_stack.pop()
    return False


def _call(env, frame, target, args, ret_name):
    cpu, mem = env.cpu, env.mem
    sp = (frame["base"] - 0x100) & ~0xF
    sp -= 8
    mem.write(sp, struct.pack("<Q", env.internal[ret_name]))
    regs = list(cpu.regs)
    regs[RSP] = sp
    for reg, v in zip((1, 2, 8, 9), args):
        regs[reg] = v & M64
    cpu.regs = regs
    cpu.pc = target


def next_handler(env, frame):
    if frame["stage"] == "veh":
        if frame["veh_i"] < len(env.veh):
            h = env.veh[frame["veh_i"]]
            frame["veh_i"] += 1
            _call(env, frame, h, [frame["ptrs"]], "veh_return")
            env.record("exception_handler", handler=h, type="VEH")
            return True
        frame["stage"] = "seh"
    if frame["stage"] == "seh":
        if _next_frame_handler(env, frame):
            return True
        frame["stage"] = "filter"
    if frame["stage"] == "filter":
        frame["stage"] = "done"
        if env.unhandled_filter and not env.p["debugger"]:
            _call(env, frame, env.unhandled_filter, [frame["ptrs"]], "filter_return")
            env.record("exception_handler", handler=env.unhandled_filter, type="UnhandledExceptionFilter")
            return True
    return False


def _next_frame_handler(env, frame):
    regs, rip = frame["walk"]
    mem = env.mem
    stop_at = {env.internal.get("thread_return")}
    while frame["frames"] < 64 and rip and rip not in stop_at:
        frame["frames"] += 1
        fn = lookup_function(env, rip)
        try:
            if fn is None:                       # leaf function: return address on top of the stack
                if not mem.is_mapped(regs[RSP]):
                    return False
                caller = struct.unpack("<Q", mem.read(regs[RSP], 8))[0]
                regs = list(regs)
                regs[RSP] += 8
                rip = caller
                continue
            caller, new_regs, est, info = virtual_unwind(env, fn, regs, rip)
        except MemFault:
            return False
        frame["walk"] = (new_regs, caller)
        if info["handler"] and info["flags"] & UNW_FLAG_EHANDLER:
            d = struct.pack("<QQQQQQQQQII", rip, fn["base"], fn["entry"], est, 0, frame["ctx"], info["handler"],
                            info["hdata"], 0, 0, 0)
            mem.write(frame["disp"], d)
            frame["cur"] = {"regs": regs, "rip": rip, "est": est, "fn": fn, "hdata": info["hdata"]}
            _call(env, frame, info["handler"], [frame["rec"], est, frame["ctx"], frame["disp"]], "seh_return")
            env.record("exception_handler", handler=info["handler"], type="SEH (x64 %s)" % fn["origin"],
                       frame=est, function="0x%X" % (fn["base"] + fn["begin"]))
            return True
        regs, rip = new_regs, caller
    return False


def resume_from_context(env, frame):
    regs, rip, eflags = read_context(env.mem, frame["ctx"])
    cpu = env.cpu
    cpu.regs = regs
    cpu.pc = rip
    cpu.flags = (eflags | 2) & ~0x100
    cpu._pending_reset = True


def handler_returned(env, kind):
    cpu = env.cpu
    if not env.exc_stack:
        raise EmulationStop("exception handler returned with no exception in flight")
    frame = env.exc_stack[-1]
    rv = cpu.regs[0] & 0xFFFFFFFF
    if kind == "seh_return":
        resume = rv == 0                       # ExceptionContinueExecution
    else:
        resume = rv == 0xFFFFFFFF              # EXCEPTION_CONTINUE_EXECUTION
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


# ---------------------------------------------------------------------------
# __C_specific_handler (MSVC __try/__except)
# ---------------------------------------------------------------------------

def c_specific_handler(env, call):
    """Called (as an API) by our dispatcher through the image's import thunk.
    Walks the scope table; sets up filter calls or the jump to __except."""
    frame = env.exc_stack[-1] if env.exc_stack else None
    if frame is None or "cur" not in frame:
        call.detail = "called outside exception dispatch"
        return 1
    mem = env.mem
    disp = call[3]
    control_pc, image_base = struct.unpack("<QQ", mem.read(disp, 16))
    hdata = struct.unpack("<Q", mem.read(disp + 0x38, 8))[0]
    count = struct.unpack("<I", mem.read(hdata, 4))[0]
    scopes = [struct.unpack("<IIII", mem.read(hdata + 4 + 16 * i, 16)) for i in range(min(count, 256))]
    frame["scope"] = {"scopes": scopes, "i": 0, "image": image_base, "rel": control_pc - image_base,
                      "est": call[1]}
    call.category = "evasion"
    call.detail = "MSVC __try/__except scope table with %d scope(s)" % len(scopes)
    call.redirect = True
    _scan_scopes(env, frame)
    return env.cpu.regs[0]          # call_stub writes this back to RAX


def _scan_scopes(env, frame):
    sc = frame["scope"]
    while sc["i"] < len(sc["scopes"]):
        begin, end, handler, target = sc["scopes"][sc["i"]]
        if begin <= sc["rel"] < end and target:
            if handler == 1:                    # EXCEPTION_EXECUTE_HANDLER constant
                _execute_handler(env, frame, target)
                return 0
            sc["pending"] = target
            _call(env, frame, sc["image"] + handler, [frame["ptrs"], sc["est"]], "cfilter_return")
            env.record("exception_handler", handler=sc["image"] + handler, type="__except filter")
            return 0
        sc["i"] += 1
    # no scope claimed it: ExceptionContinueSearch -> next frame
    if next_handler(env, frame):
        env.record("exception_continue_search", via="__C_specific_handler")
        return 1
    env.exc_stack.pop()
    raise EmulationStop("unhandled exception", EXC_NAMES.get(frame["code"], "0x%08X" % frame["code"]))


def _execute_handler(env, frame, target):
    cpu = env.cpu
    cur = frame["cur"]
    sc = frame["scope"]
    # RtlUnwindEx to the establisher frame: that frame's non-volatile registers,
    # RSP = establisher frame, RAX = exception code, RIP = the __except block
    regs = list(cur["regs"])
    regs[RSP] = sc["est"]
    regs[0] = frame["code"]
    cpu.regs = regs
    cpu.pc = sc["image"] + target
    cpu._pending_reset = True
    env.exc_stack.pop()
    env.record("exception_resume", eip=cpu.pc, via="__except",
               detail="__except block at 0x%X runs (frame 0x%X)" % (cpu.pc, sc["est"]))


def filter_returned(env):
    frame = env.exc_stack[-1] if env.exc_stack else None
    if frame is None or not frame.get("scope"):
        raise EmulationStop("__except filter returned with no exception in flight")
    rv = env.cpu.regs[0] & 0xFFFFFFFF
    sc = frame["scope"]
    if rv == 1:
        _execute_handler(env, frame, sc["pending"])
        return env.events[-1]
    if rv == 0xFFFFFFFF:
        resume_from_context(env, frame)
        env.exc_stack.pop()
        return env.record("exception_resume", eip=env.cpu.pc, via="__except filter",
                          detail="filter returned EXCEPTION_CONTINUE_EXECUTION")
    sc["i"] += 1
    _scan_scopes(env, frame)
    return env.record("exception_continue_search", via="__except filter")
