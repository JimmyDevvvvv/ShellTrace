"""
Fake 64-bit Windows for x64 and ARM64 shellcode.

Reuses everything of the 32-bit WinEnv that is not layout-specific (the
API handlers, files, registry, network, processes, events) and replaces the
parts that are: TEB64/PEB64/PEB_LDR_DATA64/LDR_DATA_TABLE_ENTRY64,
UNICODE_STRING64, PE32+ export images, and the calling conventions:

  x64:   args RCX RDX R8 R9 then [RSP+0x28...], return address at [RSP], result in RAX
  ARM64: args X0-X7 then [SP...],              return address in LR (X30), result in X0

All memory the environment hands out lies below 4 GB, so the existing
handlers' 32-bit pointer writes stay valid.

Exceptions (x64): VEH, .pdata / RtlAddFunctionTable frame handlers with a
virtual unwinder, __C_specific_handler scope tables and the unhandled
filter -- see seh64.py. ARM64 exception dispatch is not modelled.
"""

import struct

from ..winenv.env import WinEnv, Module, EmulationStop, TEB_ADDR, PEB_ADDR, KUSER_ADDR, LOADER_ADDR, \
    LOADER_SIZE, AUTOSTUB_ADDR, AUTOSTUB_SIZE, HOST_BASE, STACK_TOP, STACK_SIZE, INTERNAL
from ..winenv.pe import build_image
from ..winenv import apis
from ..x86.memory import MemFault

M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1


class Env64(WinEnv):
    LDR_SIZE = 0x58
    ENTRY_SIZE = 0x120
    EXPORT_DD = 0x88
    PEB_FIELDS = {0x02: "PEB.BeingDebugged", 0x10: "PEB.ImageBaseAddress", 0x18: "PEB.Ldr",
                  0x20: "PEB.ProcessParameters", 0x30: "PEB.ProcessHeap", 0xB8: "PEB.NumberOfProcessors",
                  0xBC: "PEB.NtGlobalFlag", 0x118: "PEB.OSMajorVersion", 0x11C: "PEB.OSMinorVersion",
                  0x120: "PEB.OSBuildNumber", 0x124: "PEB.OSPlatformId"}
    TEB_FIELDS = {0x00: "TEB.ExceptionList", 0x08: "TEB.StackBase", 0x10: "TEB.StackLimit", 0x30: "TEB.Self",
                  0x40: "TEB.ClientId.UniqueProcess", 0x48: "TEB.ClientId.UniqueThread",
                  0x60: "TEB.ProcessEnvironmentBlock", 0x68: "TEB.LastErrorValue"}
    LDR_FIELDS = {0x10: "InLoadOrderModuleList", 0x20: "InMemoryOrderModuleList",
                  0x30: "InInitializationOrderModuleList"}
    ENTRY_FIELDS = {0x00: "InLoadOrderLinks", 0x10: "InMemoryOrderLinks", 0x20: "InInitializationOrderLinks",
                    0x30: "DllBase", 0x38: "EntryPoint", 0x40: "SizeOfImage", 0x48: "FullDllName.Length",
                    0x50: "FullDllName.Buffer", 0x58: "BaseDllName.Length", 0x5A: "BaseDllName.MaximumLength",
                    0x60: "BaseDllName.Buffer"}

    def __init__(self, mem, cpu, profile, machine="x64"):
        self.machine = machine
        WinEnv.__init__(self, mem, cpu, profile)

    # -- loader structures ------------------------------------------------

    def ldr_alloc(self, size, align=8):
        return WinEnv.ldr_alloc(self, size, max(align, 8 if size >= 8 else align))

    def write_unicode_string(self, addr, s):
        buf = self.put_wstr(s)
        n = len(s.encode("utf-16-le"))
        self.mem._raw_write(addr, struct.pack("<HHIQ", n, n + 2, 0, buf))

    def _ldr_add(self, mod, in_init=True):
        e = self.ldr_alloc(0x120)
        mod.ldr_entry = e
        self.mem._raw_write(e + 0x30, struct.pack("<QQQ", mod.base, 0, mod.size))
        self.write_unicode_string(e + 0x48, mod.path)
        self.write_unicode_string(e + 0x58, mod.display)
        self.mem._raw_write(e + 0x68, struct.pack("<IH", 0x80004, 0xFFFF))
        self.load_order.append(mod)
        if in_init:
            self.init_order.append(mod)
        self._relink()

    def _set_ldr_size(self, mod):
        self.mem._raw_write(mod.ldr_entry + 0x40, struct.pack("<Q", mod.size))

    def _relink(self):
        mem = self.mem
        for head_off, link_off, mods in ((0x10, 0x00, self.load_order), (0x20, 0x10, self.load_order),
                                         (0x30, 0x20, self.init_order)):
            head = self.ldr + head_off
            nodes = [head] + [m.ldr_entry + link_off for m in mods]
            for i, node in enumerate(nodes):
                mem._raw_write(node, struct.pack("<QQ", nodes[(i + 1) % len(nodes)], nodes[i - 1]))

    # -- process setup ----------------------------------------------------

    def setup(self, entry, stack_top=STACK_TOP, stack_size=STACK_SIZE, thread_param=0, host_image=None, args=None):
        mem = self.mem
        p = self.p
        o = self.os
        mem.map(KUSER_ADDR, 0x1000, "KUSER_SHARED_DATA", perms="r", kind="system")
        mem.map(LOADER_ADDR, LOADER_SIZE, "loader data", kind="system")
        mem.map(AUTOSTUB_ADDR, AUTOSTUB_SIZE, "unknown-API stubs", kind="system")
        mem.map(PEB_ADDR, 0x1000, "PEB", kind="system")
        mem.map(TEB_ADDR, 0x2000 if TEB_ADDR + 0x2000 <= PEB_ADDR else 0x1000, "TEB", kind="system")
        stack_base = stack_top - stack_size
        mem.map(stack_base, stack_size, "stack", kind="stack")
        if host_image:
            hb, hsize, hname = host_image
            host = Module(hname.lower(), hname, hb, hsize, "C:\\Users\\%s\\Downloads\\%s" % (p["user_name"], hname),
                          {}, {}, set())
        else:
            host_base = HOST_BASE
            if any(mem.is_mapped(host_base + off) for off in range(0, 0x11000, 0x1000)):
                host_base = mem.find_free(0x11000, start=0x01000000)
            img, size, _, _, _ = build_image(p["process_name"], host_base, [], is_dll=False, machine=self.machine)
            mem.map(host_base, size, p["process_name"], kind="image", data=img)
            host = Module(p["process_name"].lower(), p["process_name"], host_base, size, p["process_path"],
                          {}, {}, set())
        self.host = host
        self.process_heap = self.alloc(0x100000, kind="heap", name="process heap", source="loader")
        self.heaps = {self.process_heap: {"next": self.process_heap + 0x1000, "end": self.process_heap + 0x100000}}

        self.ldr = self.ldr_alloc(0x58)
        mem._raw_write(self.ldr, struct.pack("<II", 0x58, 1))
        for off in (0x10, 0x20, 0x30):
            mem._raw_write(self.ldr + off, struct.pack("<QQ", self.ldr + off, self.ldr + off))
        self._ldr_add(host, in_init=False)
        for name in o["load_order"]:
            self.load_library(name, quiet=True, in_init=False)
        self.init_order = [self.modules[n] for n in o["init_order"]]
        self._relink()

        params = self.ldr_alloc(0x100)
        self.write_unicode_string(params + 0x60, p["process_path"])
        self.write_unicode_string(params + 0x70, p["command_line"])
        self.cmdline_a = self.put_astr(p["command_line"])
        self.cmdline_w = self.put_wstr(p["command_line"])

        peb = PEB_ADDR
        mem._raw_write(peb + 0x02, bytes([1 if p["debugger"] else 0]))
        mem._raw_write(peb + 0x10, struct.pack("<Q", host.base))
        mem._raw_write(peb + 0x18, struct.pack("<Q", self.ldr))
        mem._raw_write(peb + 0x20, struct.pack("<Q", params))
        mem._raw_write(peb + 0x30, struct.pack("<Q", self.process_heap))
        mem._raw_write(peb + 0xB8, struct.pack("<I", p["cpu_count"]))
        mem._raw_write(peb + 0xBC, struct.pack("<I", 0x70 if p["debugger"] else 0))
        mem._raw_write(peb + 0x118, struct.pack("<IIHH", o["major"], o["minor"], o["build"], 0))
        mem._raw_write(peb + 0x124, struct.pack("<I", 2))
        mem._raw_write(self.process_heap + 0x70,
                       struct.pack("<II", 0x50000062 if p["debugger"] else 0x2, 0x40000060 if p["debugger"] else 0))

        teb = TEB_ADDR
        self.seh_head = 0
        mem._raw_write(teb + 0x08, struct.pack("<QQ", stack_top, stack_base))
        mem._raw_write(teb + 0x30, struct.pack("<Q", teb))
        mem._raw_write(teb + 0x40, struct.pack("<QQ", 0x1A2C, 0x1B40))
        mem._raw_write(teb + 0x60, struct.pack("<Q", peb))
        self.cpu.teb = teb

        mem._raw_write(KUSER_ADDR + 0x264, struct.pack("<III", 1, o["major"], o["minor"]))
        mem._raw_write(KUSER_ADDR + 0x2D4, bytes([0]))
        mem._raw_write(KUSER_ADDR + 0x2E8, struct.pack("<I", p["ram_mb"] * 256))
        self._refresh_kuser()

        if args is None and thread_param == 0 and host_image is None:
            thread_param = self.make_caller_context()
        params_ = list(args) if args is not None else [thread_param]
        sp = (stack_top - 0x200) & ~0xF
        ret = self.internal["thread_return"]
        cpu = self.cpu
        cpu.regs = [0] * len(cpu.REGS)
        if self.machine == "x64":
            sp -= 8                                   # as if called: [rsp] = return address
            mem._raw_write(sp, struct.pack("<Q", ret))
            cpu.regs[4] = sp
            for i, reg in enumerate((1, 2, 8, 9)):     # rcx rdx r8 r9
                if i < len(params_):
                    cpu.regs[reg] = params_[i] & M64
        else:
            cpu.regs[31] = sp
            cpu.regs[30] = ret                        # LR
            for i, a in enumerate(params_[:8]):
                cpu.regs[i] = a & M64
        cpu.pc = entry
        cpu.cpuid_handler = self._cpuid

    def start_thread(self, t):
        stack = self.alloc(0x40000, kind="stack", name="thread stack", source="CreateThread")
        cpu = self.cpu
        cpu.regs = [0] * len(cpu.REGS)
        sp = (stack + 0x40000 - 0x200) & ~0xF
        if self.machine == "x64":
            sp -= 8
            self.mem._raw_write(sp, struct.pack("<Q", self.internal["thread_return"]))
            cpu.regs[4] = sp
            cpu.regs[1] = t["param"]
        else:
            cpu.regs[31] = sp
            cpu.regs[30] = self.internal["thread_return"]
            cpu.regs[0] = t["param"]
        cpu.pc = t["start"]
        self.mem._raw_write(TEB_ADDR + 0x08, struct.pack("<QQ", stack + 0x40000, stack))
        self.record("thread", action="started", start=t["start"], param=t["param"],
                    detail="running queued thread at 0x%X" % t["start"])

    # -- API dispatch -----------------------------------------------------

    def _arg(self, i):
        cpu = self.cpu
        if self.machine == "x64":
            if i < 4:
                return cpu.regs[(1, 2, 8, 9)[i]]
            return cpu.read_ptr(cpu.regs[4] + 0x28 + 8 * (i - 4))
        if i < 8:
            return cpu.regs[i]
        return cpu.read_ptr(cpu.regs[31] + 8 * (i - 8))

    def call_stub(self, addr):
        mod, name = self.stubs[addr]
        cpu = self.cpu
        if mod is None:
            return self._internal_stub(name)
        ret_addr = cpu.read_ptr(cpu.regs[4]) if self.machine == "x64" else cpu.regs[30]
        argc = mod.argc.get(name)
        spec = apis.SPECS.get(name)
        if argc is None and spec is not None:
            argc = len(spec)
        if argc is None:
            from ..apihash import wine_argc
            w = wine_argc(mod.name, name)
            if w and w[1] is not None:
                argc = w[1]
        nread = argc if argc is not None else 4
        args = []
        for i in range(nread):
            try:
                v = self._arg(i)
            except MemFault:
                v = 0
            args.append(v & M32 if v <= M32 or v >= 0xFFFFFFFF80000000 else v & M32)
        call = apis.Call(self, mod, name, args, ret_addr & M32, False)
        if name in self.syswatch.hooks and mod.name == "ntdll.dll":
            self.syswatch.seen_by_hook.add(name)
            call.notes.append("goes through the simulated EDR hook on %s (visible to the EDR)" % name)
        handler = apis.HANDLERS.get(name)
        stop = None
        if handler:
            try:
                rv = handler(self, call)
            except EmulationStop as s:
                stop = s
                rv = 0
            except MemFault as mf:
                rv = 0
                self.set_last_error(998)
                call.notes.append("bad pointer argument (%s): call fails with ERROR_NOACCESS" % mf)
        else:
            rv = apis.default_return(name)
            self.unmodeled[name] = self.unmodeled.get(name, 0) + 1
        rv = (rv or 0) & M64
        if call.redirect is None and rv <= M32 and rv & 0x80000000:
            rv |= 0xFFFFFFFF00000000          # -1, INVALID_HANDLE_VALUE etc. are 64-bit on x64
        ev = self.record("api", api="%s!%s" % (mod.display, name), module=mod.name, name=name,
                         args=call.formatted_args(), ret=rv, caller=ret_addr,
                         modeled=handler is not None and not call.partial,
                         synth=name in apis.SYNTHESIZED, argc_known=argc is not None,
                         category=call.category, detail=call.detail, iocs=call.iocs, notes=call.notes)
        if stop is not None:
            ev["stops"] = True
            raise stop
        if call.redirect is not None:      # the handler switched threads: state already set
            cpu.regs[0] = rv
            return ev
        cpu.regs[0] = rv
        if self.machine == "x64":
            cpu.pc = cpu.pop()
        else:
            cpu.pc = cpu.regs[30]
        return ev

    def _internal_stub(self, name):
        cpu = self.cpu
        if name == "thread_return":
            code = cpu.regs[0] & M32
            ev = self.record("thread", action="returned", exit_code=code)
            self._next_thread_or_stop("thread returned to loader (exit code 0x%X)" % code)
            return ev
        if self.machine == "x64":
            from . import seh64
            if name in ("seh_return", "veh_return", "filter_return"):
                return seh64.handler_returned(self, name)
            if name == "cfilter_return":
                return seh64.filter_returned(self)
        else:
            from . import seh_arm64
            if name in ("veh_return", "filter_return", "seh_return"):
                return seh_arm64.handler_returned(self, "filter_return" if name == "filter_return" else name)
        raise EmulationStop("unknown internal stub " + name)

    def dispatch_exception(self, fault, insn_addr):
        if self.machine == "x64":
            from . import seh64
            return seh64.dispatch(self, fault, insn_addr)
        from . import seh_arm64
        return seh_arm64.dispatch(self, fault, insn_addr)

    def raise_software(self, code, flags, params, ret_addr, ret_sp):
        """RaiseException from emulated code: the context is the caller's,
        right after the call returns (as RtlRaiseException captures it)."""
        regs = list(self.cpu.regs)
        if self.machine == "x64":
            from . import seh64
            regs[4] = ret_sp
            if not seh64.dispatch(self, None, ret_addr, code=code, params=params, flags=flags, ctx_regs=regs,
                                  ctx_rip=ret_addr):
                raise EmulationStop("unhandled exception", "RaiseException(0x%08X) reached no handler" % code)
            return
        from . import seh_arm64
        regs[31] = ret_sp
        if not seh_arm64.dispatch(self, None, ret_addr, code=code, params=params, flags=flags, ctx_regs=regs,
                                  ctx_pc=ret_addr):
            raise EmulationStop("unhandled exception", "RaiseException(0x%08X) reached no handler" % code)

    def capture_context(self, addr, ret_addr, ret_sp):
        regs = list(self.cpu.regs)
        if self.machine == "x64":
            from . import seh64
            regs[4] = ret_sp
            seh64.write_context(self.mem, addr, regs, ret_addr, self.cpu.flags)
        else:
            from . import seh_arm64
            regs[31] = ret_sp
            seh_arm64.write_context(self.mem, addr, regs, ret_addr, self.cpu.flags)

    def _restore_context(self, ctx):
        if self.machine == "x64":
            from . import seh64
            regs, rip, eflags = seh64.read_context(self.mem, ctx)
            self.cpu.regs = regs
            self.cpu.pc = rip
            self.cpu.flags = (eflags | 2) & ~0x100
            self.cpu._pending_reset = True
            return
        from . import seh_arm64
        regs, pc, cpsr = seh_arm64.read_context(self.mem, ctx)
        self.cpu.regs = regs
        self.cpu.pc = pc
        self.cpu.flags = cpsr
        self.cpu._pending_reset = True
