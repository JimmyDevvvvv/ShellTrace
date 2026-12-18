"""
The fake Windows process a sample runs inside.

What it builds in emulated memory, at the offsets real code reads:
  - TEB (fs:[0]) with SEH chain head, stack bounds, PEB pointer, LastError,
    and WOW32Reserved (the WOW64 syscall gate) on WOW64 profiles
  - PEB with BeingDebugged, Ldr, ProcessParameters, ProcessHeap,
    NtGlobalFlag, NumberOfProcessors and OS version fields
  - PEB_LDR_DATA with all three module lists (load, memory, init order),
    ordered the way the chosen Windows version orders them
  - LDR_DATA_TABLE_ENTRYs with DllBase and UNICODE_STRING names
    (Length/MaximumLength/Buffer, NUL-terminated as hashing loops expect)
  - real PE images for each DLL, with export tables (see pe.py)
  - KUSER_SHARED_DATA with version, tick count and the XP SystemCall slot
  - a host .exe image, process parameters, a process heap, a stack

What it keeps as state (and reports as events):
  files, registry, sockets/DNS/HTTP, spawned processes, injected memory,
  allocations and protection changes, mutexes, threads, exceptions.

Execution reaching an export's address is intercepted and handled in
Python (apis.py); the callee-cleanup rules of stdcall vs cdecl are applied
when it returns.
"""

import hashlib
import struct

from ..x86 import CpuFault, MemFault
from ..x86.decoder import EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
from .pe import build_image, SLOT
from .dlls import DLLS, CDECL, normalize_dll_name
from . import apis

M32 = 0xFFFFFFFF

TEB_ADDR = 0x7FFDE000
PEB_ADDR = 0x7FFDF000
KUSER_ADDR = 0x7FFE0000
LOADER_ADDR = 0x7FFB0000
LOADER_SIZE = 0x20000
AUTOSTUB_ADDR = 0x7FF90000
AUTOSTUB_SIZE = 0x10000
HOST_BASE = 0x00400000
STACK_TOP = 0x00130000
STACK_SIZE = 0x00100000
REMOTE_BASE = 0x02A00000
CPU_HZ = 3000000000

INTERNAL = ["thread_return", "seh_return", "veh_return", "filter_return", "Wow64Transition",
            "KiFastSystemCall", "cfilter_return"]

DISPLAY_NAMES_NT6 = {"kernel32.dll": "KERNEL32.DLL", "kernelbase.dll": "KERNELBASE.dll",
                     "user32.dll": "USER32.dll", "ws2_32.dll": "WS2_32.dll",
                     "advapi32.dll": "ADVAPI32.dll", "wininet.dll": "WININET.dll",
                     "shell32.dll": "SHELL32.dll"}

EXC_CODES = {
    "unmapped-read": 0xC0000005, "unmapped-write": 0xC0000005, "unmapped-exec": 0xC0000005,
    "int3": 0x80000003, "divide": 0xC0000094, "privileged": 0xC0000096,
    "invalid-opcode": 0xC000001D, "decode": 0xC000001D, "int": 0xC0000005,
}
EXC_NAMES = {0xC0000005: "EXCEPTION_ACCESS_VIOLATION", 0x80000003: "EXCEPTION_BREAKPOINT",
             0xC0000094: "EXCEPTION_INT_DIVIDE_BY_ZERO", 0xC0000096: "EXCEPTION_PRIV_INSTRUCTION",
             0xC000001D: "EXCEPTION_ILLEGAL_INSTRUCTION", 0x80000004: "EXCEPTION_SINGLE_STEP",
             0x80000001: "STATUS_GUARD_PAGE_VIOLATION", 0xC00000FD: "EXCEPTION_STACK_OVERFLOW",
             0xC0000008: "STATUS_INVALID_HANDLE", 0x40010006: "DBG_PRINTEXCEPTION_C",
             0x4001000A: "DBG_PRINTEXCEPTION_WIDE_C", 0x406D1388: "MS_VC_EXCEPTION (thread naming)",
             0xE06D7363: "C++ exception (MSVC throw)"}

PREDEF_KEYS = {0x80000000: "HKCR", 0x80000001: "HKCU", 0x80000002: "HKLM",
               0x80000003: "HKU", 0x80000005: "HKCC"}


class EmulationStop(Exception):
    def __init__(self, reason, detail=""):
        self.reason = reason
        self.detail = detail
        Exception.__init__(self, "%s%s" % (reason, (": " + detail) if detail else ""))


class Module(object):
    def __init__(self, name, display, base, size, path, exports, argc, cdecl, synthetic=False):
        self.name = name
        self.display = display
        self.base = base
        self.size = size
        self.path = path
        self.exports = exports
        self.argc = argc
        self.cdecl = cdecl
        self.synthetic = synthetic
        self.ldr_entry = 0
        self.layout = None
        self.sorted_names = sorted(exports)


def norm_path(p):
    return p.replace("/", "\\").lower()


class WinEnv(object):
    def __init__(self, mem, cpu, profile):
        self.mem = mem
        self.cpu = cpu
        self.p = profile
        self.os = profile["os"]
        self.extra_exports = {}
        self.extra_cdecl = {}
        self.events = []
        self.step_index = 0
        self.modules = {}
        self.load_order = []
        self.init_order = []
        self.stubs = {}
        self.internal = {}
        self.handles = {}
        self._next_handle = 0x7C
        self.files = {}
        self.registry = {}
        self.sockets = {}
        from . import handler_packs
        handler_packs.load_builtin_packs()
        handler_packs.synth_families(self)
        from .netsim import NetSim, load_scenario
        self.net = NetSim(load_scenario(profile.get("net")), legacy_recv=profile.get("recv_data", "").encode("latin-1"))
        self.dns_names = {}
        self.processes = []
        self.injections = []
        self.injection_payloads = []
        self.allocations = []
        self.mutexes = {}
        self.pending_threads = []
        self.veh = []
        from .syscalls import SyscallWatch
        self.syswatch = SyscallWatch()
        self.sys_by_num = {}
        self.sys_by_name = {}
        self.sys_machine = getattr(self, "machine", "x86")
        self.os_name = profile.get("os_name", "win10")
        self._ntdll_sys = None
        self.dll_patches = {}
        self.unhandled_filter = 0
        self.exc_stack = []
        self.unmodeled = {}
        self.autostub_next = AUTOSTUB_ADDR
        self._ldr_next = LOADER_ADDR
        self.tsc0 = cpu.tsc
        self.sleep_ms_total = 0
        self.last_wsa_error = 0
        self.thread_count = 1
        self._load_profile_state()

    # ------------------------------------------------------------------
    # small helpers
    # ------------------------------------------------------------------

    def new_handle(self, kind, **obj):
        h = self._next_handle
        self._next_handle += 4
        obj["type"] = kind
        self.handles[h] = obj
        return h

    def tick_ms(self):
        return self.p["tick_start_ms"] + (self.cpu.tsc - self.tsc0) // (CPU_HZ // 1000)

    def advance_time(self, ms):
        self.cpu.tsc += int(ms) * (CPU_HZ // 1000)
        self.sleep_ms_total += int(ms)
        self._refresh_kuser()

    def set_last_error(self, code):
        self.mem.w32(TEB_ADDR + 0x34, code)

    def get_last_error(self):
        return self.mem.u32(TEB_ADDR + 0x34)

    def ldr_alloc(self, size, align=4):
        addr = (self._ldr_next + align - 1) & ~(align - 1)
        self._ldr_next = addr + size
        if self._ldr_next > LOADER_ADDR + LOADER_SIZE:
            raise EmulationStop("loader region exhausted")
        return addr

    def put_wstr(self, s):
        data = s.encode("utf-16-le") + b"\x00\x00"
        a = self.ldr_alloc(len(data), 2)
        self.mem._raw_write(a, data)
        return a

    def put_astr(self, s):
        data = s.encode("latin-1") + b"\x00"
        a = self.ldr_alloc(len(data))
        self.mem._raw_write(a, data)
        return a

    def write_unicode_string(self, addr, s):
        buf = self.put_wstr(s)
        n = len(s) * 2
        self.mem._raw_write(addr, struct.pack("<HHI", n, n + 2, buf))

    def alloc(self, size, kind="alloc", name="", prot=0x04, source="", base=None):
        size = max(int(size), 1)
        size = (size + 0xFFF) & ~0xFFF
        if base:
            base &= ~0xFFF
            if any(self.mem.is_mapped(base + off) for off in range(0, size, 0x1000)):
                base = None
        if not base:
            base = self.mem.find_free(size)
        self.mem.map(base, size, name or kind, kind=kind)
        rec = {"base": base, "size": size, "prot": prot, "prot_history": [prot], "source": source,
               "step": self.step_index, "executed": False}
        self.allocations.append(rec)
        return base

    def allocation_at(self, addr):
        for a in self.allocations:
            if a["base"] <= addr < a["base"] + a["size"]:
                return a
        return None

    def record(self, kind, **data):
        data["kind"] = kind
        data["step"] = self.step_index
        data["seq"] = len(self.events)
        self.events.append(data)
        return data

    # ------------------------------------------------------------------
    # profile state: files, registry
    # ------------------------------------------------------------------

    def _load_profile_state(self):
        for path, content in self.p["files"].items():
            self.files[norm_path(path)] = {"path": path, "data": bytearray(content.encode("latin-1")),
                                           "by_sample": False}
        for key, values in self.p["registry"].items():
            k = self._reg_store(key)
            for name, data in values.items():
                k["values"][name.lower()] = (name, 1, (data.encode("utf-16-le") + b"\x00\x00"))

    def _reg_store(self, path, create=True):
        lp = path.lower()
        if lp not in self.registry:
            if not create:
                return None
            self.registry[lp] = {"path": path, "values": {}, "by_sample": False}
        return self.registry[lp]

    def reg_key_exists(self, path):
        lp = path.lower().rstrip("\\")
        if lp in self.registry:
            return True
        prefix = lp + "\\"
        return any(k.startswith(prefix) for k in self.registry)

    def key_path(self, hkey, sub):
        if hkey in PREDEF_KEYS:
            base = PREDEF_KEYS[hkey]
        else:
            h = self.handles.get(hkey)
            if not h or h["type"] != "key":
                return None
            base = h["path"]
        sub = (sub or "").strip("\\")
        return base + ("\\" + sub if sub else "")

    # ------------------------------------------------------------------
    # process setup
    # ------------------------------------------------------------------

    def setup(self, entry, stack_top=STACK_TOP, stack_size=STACK_SIZE, thread_param=0, host_image=None, args=None):
        mem = self.mem
        p = self.p
        o = self.os
        mem.map(KUSER_ADDR, 0x1000, "KUSER_SHARED_DATA", perms="r", kind="system")
        mem.map(LOADER_ADDR, LOADER_SIZE, "loader data", kind="system")
        mem.map(AUTOSTUB_ADDR, AUTOSTUB_SIZE, "unknown-API stubs", kind="system")
        mem.map(PEB_ADDR, 0x1000, "PEB", kind="system")
        mem.map(TEB_ADDR, 0x1000, "TEB", kind="system")
        stack_base = stack_top - stack_size
        mem.map(stack_base, stack_size, "stack", kind="stack")

        # host executable
        if host_image:
            # the sample is itself the process image (PE input)
            hb, hsize, hname = host_image
            host = Module(hname.lower(), hname, hb, hsize, "C:\\Users\\%s\\Downloads\\%s" % (p["user_name"], hname),
                          {}, {}, set())
        else:
            host_base = HOST_BASE
            if any(mem.is_mapped(host_base + off) for off in range(0, 0x11000, 0x1000)):
                host_base = mem.find_free(0x11000, start=0x01000000)
            img, size, _, _, _ = build_image(p["process_name"], host_base, [], is_dll=False)
            mem.map(host_base, size, p["process_name"], kind="image", data=img)
            host = Module(p["process_name"].lower(), p["process_name"], host_base, size, p["process_path"],
                          {}, {}, set())
        self.host = host

        # process heap
        self.process_heap = self.alloc(0x100000, kind="heap", name="process heap", source="loader")
        self.heaps = {self.process_heap: {"next": self.process_heap + 0x1000, "end": self.process_heap + 0x100000}}

        # PEB_LDR_DATA
        self.ldr = self.ldr_alloc(0x30)
        mem._raw_write(self.ldr, struct.pack("<II", 0x30, 1))
        for off in (0x0C, 0x14, 0x1C):
            mem._raw_write(self.ldr + off, struct.pack("<II", self.ldr + off, self.ldr + off))

        self._ldr_add(host, in_init=False)
        for name in o["load_order"]:
            self.load_library(name, quiet=True, in_init=False)
        # init order is its own list
        self.init_order = [self.modules[n] for n in o["init_order"]]
        self._relink()

        # process parameters
        params = self.ldr_alloc(0x90)
        self.write_unicode_string(params + 0x38, p["process_path"])
        self.write_unicode_string(params + 0x40, p["command_line"])
        self.cmdline_a = self.put_astr(p["command_line"])
        self.cmdline_w = self.put_wstr(p["command_line"])

        # PEB
        peb = PEB_ADDR
        mem._raw_write(peb + 0x02, bytes([1 if p["debugger"] else 0]))
        mem._raw_write(peb + 0x08, struct.pack("<I", host.base))
        mem._raw_write(peb + 0x0C, struct.pack("<I", self.ldr))
        mem._raw_write(peb + 0x10, struct.pack("<I", params))
        mem._raw_write(peb + 0x18, struct.pack("<I", self.process_heap))
        mem._raw_write(peb + 0x64, struct.pack("<I", p["cpu_count"]))
        mem._raw_write(peb + 0x68, struct.pack("<I", 0x70 if p["debugger"] else 0))
        mem._raw_write(peb + 0xA4, struct.pack("<IIHH", o["major"], o["minor"], o["build"], 0))
        mem._raw_write(peb + 0xB0, struct.pack("<I", 2))
        # heap flags checked by anti-debug code (ProcessHeap->Flags/ForceFlags)
        heap_flags_off = 0x40 if o["major"] >= 6 else 0x0C
        mem._raw_write(self.process_heap + heap_flags_off,
                       struct.pack("<II", 0x50000062 if p["debugger"] else 0x2, 0x40000060 if p["debugger"] else 0))

        # TEB
        teb = TEB_ADDR
        self.seh_head = 0xFFFFFFFF
        mem._raw_write(teb + 0x00, struct.pack("<III", 0xFFFFFFFF, stack_top, stack_base))
        mem._raw_write(teb + 0x18, struct.pack("<I", teb))
        mem._raw_write(teb + 0x20, struct.pack("<II", 0x1A2C, 0x1B40))
        mem._raw_write(teb + 0x30, struct.pack("<I", peb))
        if o["wow64"]:
            mem._raw_write(teb + 0xC0, struct.pack("<I", self.internal["Wow64Transition"]))
        self.cpu.fs_base = teb

        # KUSER_SHARED_DATA
        mem._raw_write(KUSER_ADDR + 0x264, struct.pack("<III", 1, o["major"], o["minor"]))
        mem._raw_write(KUSER_ADDR + 0x2D4, bytes([0]))
        mem._raw_write(KUSER_ADDR + 0x2E8, struct.pack("<I", p["ram_mb"] * 256))
        mem._raw_write(KUSER_ADDR + 0x300, struct.pack("<I", self.internal["KiFastSystemCall"]))
        self._refresh_kuser()

        # initial stack: thread start routine is called with one parameter
        # and returns into the loader's thread-exit path.
        esp = stack_top - 0x100
        self.cpu.regs[ESP] = esp
        if args is None and thread_param == 0 and host_image is None:
            thread_param = self.make_caller_context()
        params = list(args) if args is not None else [thread_param]
        mem._raw_write(esp, struct.pack("<I", self.internal["thread_return"]) +
                       b"".join(struct.pack("<I", a & M32) for a in params))
        self.cpu.regs[EBP] = 0
        self.cpu.eip = entry
        # CPU hooks
        self.cpu.cpuid_handler = self._cpuid
        self.cpu.io_handler = self._io
        self.cpu.syscall_handler = self._syscall

    def make_caller_context(self, size=0x1000):
        """Injected migration stubs (MSF apc/migrate/remotethread) are entered
        with a pointer to a context block the injector set up; run standalone
        that pointer is 0 and they fault immediately. Hand them a mapped,
        zeroed block whose words point back at the block, so pointer-chasing
        stays in-bounds and the stub runs its resolver and injection calls
        instead of faulting at step two."""
        step = 8 if getattr(self, "machine", "x86") != "x86" else 4
        ctx = self.alloc(size, kind="alloc", name="caller context (synthesized)", source="caller-context")
        self.mem._raw_write(ctx, ctx.to_bytes(step, "little") * ((size // step) - 1))
        self.caller_context = ctx
        return ctx

    def _refresh_kuser(self):
        t = self.tick_ms() & M32
        try:
            self.mem._raw_write(KUSER_ADDR + 0x0, struct.pack("<II", t, 0x0FA00000))
            self.mem._raw_write(KUSER_ADDR + 0x320, struct.pack("<III", t, 0, 0))
        except MemFault:
            pass

    # ------------------------------------------------------------------
    # loader
    # ------------------------------------------------------------------

    def _display_name(self, name):
        if self.os["major"] >= 6:
            return DISPLAY_NAMES_NT6.get(name, name)
        return name

    def _sysdir(self):
        return "C:\\Windows\\SysWOW64" if self.os["wow64"] else "C:\\Windows\\System32"

    def add_exports(self, dll, names):
        """Make extra real exports resolvable (names found as API hashes in the
        sample or in a decoded stage). Argument sizes come from Wine.
        Returns the names that were new."""
        from ..apihash import wine_argc
        n = normalize_dll_name(dll)
        extra = self.extra_exports.setdefault(n, {})
        new = []
        for name in names:
            if name in extra or name in DLLS.get(n, {}):
                continue
            w = wine_argc(n, name)
            extra[name] = w[1] if w and w[1] is not None and w[0] == "stdcall" else None
            if w and w[0] in ("cdecl", "varargs"):
                self.extra_cdecl.setdefault(n, set()).add(name)
                extra[name] = w[1]
            new.append(name)
        if new and n in self.modules:
            self._rebuild_module(n)
        return new

    def _image_args(self, n, argc):
        """(export names, extra build_image kwargs) -- ntdll gets real syscall stubs."""
        names = list(argc)
        if n != "ntdll.dll":
            return names, {}
        from . import syscalls as sc
        machine = getattr(self, "machine", "x86")
        by, authoritative, meta = sc.build_table(self.os_name, machine, names,
                                                 build=self.os.get("build") if hasattr(self, "os") else None)
        self.sys_by_num = by
        self.sys_by_name = {v: k for k, v in by.items()}
        self.sys_authoritative = authoritative       # SSNs that are build-accurate
        self.sys_table_meta = meta
        self.sys_machine = machine
        sys_argc = {}
        for nm in by.values():
            a = argc.get(nm)
            if a is None and nm in apis.SPECS:
                a = len(apis.SPECS[nm])
            if a is None:
                from ..apihash import wine_argc
                w = wine_argc("ntdll.dll", nm)
                a = w[1] if w and w[1] is not None else 0
            sys_argc[nm] = a
        names = sorted(set(names) | set(by.values()) | {"Zw" + nm[2:] for nm in by.values()})
        return names, {"syscalls": dict(self.sys_by_name), "sys_argc": sys_argc, "wow64": bool(self.os.get("wow64"))}

    def _after_build(self, n, mod, layout):
        if n != "ntdll.dll" or not layout.get("sys_count"):
            return
        self._ntdll_sys = (mod.base, layout["sys_rva"], layout["sys_stride"], layout["sys_count"],
                           mod.base + layout["funcs_rva"], mod.base + layout["funcs_rva"] + 4 * layout["n"])
        hooks = self.p.get("edr_hooks") or []
        if hooks:
            from . import syscalls as sc
            style = self.p.get("edr_hook_style", "start")
            if hooks in ("common", ["common"]):
                hooks = sc.COMMON_HOOKS
            base, rva, stride = mod.base, layout["sys_rva"], layout["sys_stride"]
            for nm in hooks:
                ssn = self.sys_by_name.get(nm)
                if ssn is None:
                    continue
                at = base + rva + stride * ssn
                cur = self.mem.read(at, stride)
                jmp_from = at + (3 if style == "after-mov" and self.sys_machine == "x64" else 0) + 5
                hook_target = 0x7FF80000 - jmp_from        # rel32 into a (never executed) EDR hook area
                self.mem._raw_write(at, sc.hook_stub(self.sys_machine, cur, style, hook_target))
                self.syswatch.hooks[nm] = style

    def _map_exports(self, mod, exports):
        for fn, addr in sorted(exports.items()):
            if fn.startswith("Zw") and addr in self.stubs and self.stubs[addr][0] is mod:
                continue                       # Nt and Zw share a stub: keep the Nt name
            self.stubs[addr] = (mod, fn)

    def _rebuild_module(self, n):
        """Rebuild a loaded fake DLL's export table in place with the extra names."""
        mod = self.modules[n]
        argc = dict(DLLS.get(n, {}))
        argc.update(self.extra_exports.get(n, {}))
        internals = INTERNAL if n == "ntdll.dll" else ()
        names, extra = self._image_args(n, argc)
        img, size, exports, internal, layout = build_image(self._display_name(n), mod.base, names, internals,
                                                           machine=getattr(self, "machine", "x86"), **extra)
        if size > mod.size:
            for off in range(mod.size, size, 0x1000):
                if self.mem.is_mapped(mod.base + off):
                    self.record("note", text="could not add exports to %s (no room)" % n)
                    return False
            self.mem.map(mod.base + mod.size, size - mod.size, n, perms="rx", kind="image")
        for addr in [a for a, (m, _) in self.stubs.items() if m is mod and a < mod.base + max(size, mod.size) and a >= mod.base]:
            del self.stubs[addr]
        self.mem._raw_write(mod.base, bytes(img))
        mod.size = max(size, mod.size)
        mod.exports.update(exports)
        mod.argc.update({k: v for k, v in argc.items()})
        mod.sorted_names = sorted(exports)
        mod.cdecl = set(mod.cdecl) | self.extra_cdecl.get(n, set())
        mod.layout = layout
        self._map_exports(mod, exports)
        for iname, addr in internal.items():
            self.internal[iname] = addr
            self.stubs[addr] = (None, iname)
        self._after_build(n, mod, layout)
        self._set_ldr_size(mod)
        return True

    def _set_ldr_size(self, mod):
        self.mem._raw_write(mod.ldr_entry + 0x20, struct.pack("<I", mod.size))

    def load_library(self, name, quiet=False, in_init=True):
        n = normalize_dll_name(name)
        if n in self.modules:
            return self.modules[n].base
        bases = self.os["bases"]
        if n in DLLS or n in self.extra_exports:
            argc = dict(DLLS.get(n, {}))
            argc.update(self.extra_exports.get(n, {}))
            synthetic = n not in DLLS
        else:
            argc = {}
            synthetic = True
        internals = INTERNAL if n == "ntdll.dll" else ()
        base = bases.get(n)
        if base is None or any(self.mem.is_mapped(base + off) for off in range(0, 0x20000, 0x1000)):
            base = self.mem.find_free(0x40000, start=0x60000000)
        names, extra = self._image_args(n, argc)
        img, size, exports, internal, layout = build_image(self._display_name(n), base, names, internals,
                                                           machine=getattr(self, "machine", "x86"), **extra)
        self.mem.map(base, size, n, perms="rx", kind="image", data=img)
        mod = Module(n, self._display_name(n), base, size, self._sysdir() + "\\" + n, exports, argc,
                     CDECL.get(n, set()) | self.extra_cdecl.get(n, set()), synthetic)
        mod.layout = layout
        self.modules[n] = mod
        self._map_exports(mod, exports)
        for iname, addr in internal.items():
            self.internal[iname] = addr
            self.stubs[addr] = (None, iname)
        self._after_build(n, mod, layout)
        self._ldr_add(mod, in_init=in_init)
        if not quiet:
            self.record("module", name=n, base=base, synthetic=synthetic)
        return base

    def _ldr_add(self, mod, in_init=True):
        e = self.ldr_alloc(0x60)
        mod.ldr_entry = e
        self.mem._raw_write(e + 0x18, struct.pack("<III", mod.base, 0, mod.size))
        self.write_unicode_string(e + 0x24, mod.path)
        self.write_unicode_string(e + 0x2C, mod.display)
        self.mem._raw_write(e + 0x34, struct.pack("<IH", 0x80004, 0xFFFF))
        self.load_order.append(mod)
        if in_init:
            self.init_order.append(mod)
        self._relink()

    def _relink(self):
        mem = self.mem
        for head_off, link_off, mods in ((0x0C, 0x00, self.load_order), (0x14, 0x08, self.load_order),
                                         (0x1C, 0x10, self.init_order)):
            head = self.ldr + head_off
            nodes = [head] + [m.ldr_entry + link_off for m in mods]
            for i, node in enumerate(nodes):
                nxt = nodes[(i + 1) % len(nodes)]
                prv = nodes[i - 1]
                mem._raw_write(node, struct.pack("<II", nxt, prv))

    def module_by_base(self, base):
        if base == self.host.base:
            return self.host
        for m in self.modules.values():
            if m.base == base:
                return m
        return None

    def module_at(self, addr):
        for m in list(self.modules.values()) + [self.host]:
            if m.base <= addr < m.base + m.size:
                return m
        return None

    def get_proc_address(self, base, name):
        mod = self.module_by_base(base)
        if mod is None:
            return 0
        if isinstance(name, int):
            idx = name - 1
            if 0 <= idx < len(mod.sorted_names):
                return mod.exports[mod.sorted_names[idx]]
            return 0
        if name in mod.exports:
            return mod.exports[name]
        if mod is self.host:
            return 0
        # Not in our export list. Real Windows would most likely find it,
        # so hand back a synthetic stub rather than NULL (which would just
        # crash the sample) and flag it: its argument count is unknown.
        addr = self.autostub_next
        self.autostub_next += SLOT
        self.mem._raw_write(addr, bytes([0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3]))
        mod.exports[name] = addr
        self.stubs[addr] = (mod, name)
        return addr

    # ------------------------------------------------------------------
    # API dispatch
    # ------------------------------------------------------------------

    def is_stub(self, addr):
        return addr in self.stubs

    def call_stub(self, addr):
        mod, name = self.stubs[addr]
        if mod is None:
            return self._internal_stub(name)
        cpu = self.cpu
        mem = self.mem
        esp = cpu.regs[ESP]
        ret_addr = mem.u32(esp)
        argc = mod.argc.get(name)
        cdecl = name in mod.cdecl
        spec = apis.SPECS.get(name)
        if argc is None and spec is not None:
            argc = len(spec)
        if argc is None:
            # not modelled: take the real argument size from Wine's export specs
            from ..apihash import wine_argc
            w = wine_argc(mod.name, name)
            if w and w[1] is not None:
                argc = w[1]
                if w[0] in ("cdecl", "varargs"):
                    cdecl = True
        nread = argc if argc is not None else 4
        args = []
        for i in range(nread):
            try:
                args.append(mem.u32(esp + 4 + 4 * i))
            except MemFault:
                args.append(0)
        call = apis.Call(self, mod, name, args, ret_addr, argc is None)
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
                # Windows validates user pointers and fails the call
                # (ERROR_NOACCESS / partial copy) rather than crashing
                rv = 0
                self.set_last_error(998)
                call.notes.append("bad pointer argument (%s): call fails with ERROR_NOACCESS" % mf)
                call.detail = (call.detail + "; " if call.detail else "") + "fails: bad pointer"
        else:
            rv = apis.default_return(name)
            self.unmodeled[name] = self.unmodeled.get(name, 0) + 1
        if rv is None:
            rv = 0
        ev = self.record("api", api="%s!%s" % (mod.display, name), module=mod.name, name=name,
                         args=call.formatted_args(), ret=rv & M32, caller=ret_addr,
                         modeled=handler is not None and not call.partial,
                         synth=name in apis.SYNTHESIZED,
                         argc_known=argc is not None, category=call.category,
                         detail=call.detail, iocs=call.iocs, notes=call.notes)
        if stop is not None:
            ev["stops"] = True
            raise stop
        if call.redirect is not None:
            cpu.regs[EAX] = rv & M32
            return ev
        cpu.regs[EAX] = rv & M32
        cleanup = 0 if (cdecl or argc is None) else 4 * argc
        cpu.regs[ESP] = (esp + 4 + cleanup) & M32
        cpu.eip = ret_addr
        return ev

    def _internal_stub(self, name):
        cpu = self.cpu
        if name == "thread_return":
            code = cpu.regs[EAX]
            ev = self.record("thread", action="returned", exit_code=code)
            self._next_thread_or_stop("thread returned to loader (exit code 0x%X)" % code)
            return ev
        if name in ("seh_return", "veh_return", "filter_return", "cfilter_return"):
            return self._handler_returned(name.replace("cfilter", "filter"))
        if name in ("Wow64Transition", "KiFastSystemCall"):
            # entered from an ntdll stub (call edx / call [edx]): [esp] returns into
            # the stub, [esp+4] to its caller, arguments from [esp+8]
            esp = cpu.regs[ESP]
            ret = self.mem.u32(esp)
            mem = self.mem
            api_ev, sys_ev, stop = self.dispatch_syscall(cpu.regs[EAX], lambda i: mem.u32(esp + 8 + 4 * i),
                                                         name, ret)
            if stop is not None:
                raise stop
            if not getattr(self, "_sys_redirect", False):
                cpu.regs[EAX] = api_ev["ret"] & M32 if api_ev else 0xC000001C
                cpu.eip = cpu.pop()
            return api_ev or sys_ev
        raise EmulationStop("unknown internal stub " + name)

    def _next_thread_or_stop(self, reason):
        if self.pending_threads:
            t = self.pending_threads.pop(0)
            self.start_thread(t)
            return
        raise EmulationStop(reason)

    def start_thread(self, t):
        stack = self.alloc(0x40000, kind="stack", name="thread stack", source="CreateThread")
        esp = stack + 0x40000 - 0x100
        self.mem._raw_write(esp, struct.pack("<II", self.internal["thread_return"], t["param"]))
        self.cpu.regs = [0] * 8
        self.cpu.regs[ESP] = esp
        self.cpu.eip = t["start"]
        self.mem.w32(TEB_ADDR + 0x04, stack + 0x40000)
        self.mem.w32(TEB_ADDR + 0x08, stack)
        self.mem.w32(TEB_ADDR + 0x00, 0xFFFFFFFF)
        self.record("thread", action="started", start=t["start"], param=t["param"],
                    detail="running queued thread at 0x%08X" % t["start"])

    # ------------------------------------------------------------------
    # exceptions (VEH -> SEH -> unhandled filter), like KiUserExceptionDispatcher
    # ------------------------------------------------------------------

    def raise_software(self, code, flags, params, ret_addr, ret_esp):
        cpu = self.cpu
        cpu.regs[ESP] = ret_esp & M32
        cpu.eip = ret_addr & M32
        f = CpuFault("software", ret_addr, "RaiseException(0x%08X)" % code)
        f.code = code
        f.params = list(params)
        if not self.dispatch_exception(f, ret_addr):
            raise EmulationStop("unhandled exception", "RaiseException(0x%08X) reached no handler" % code)

    def capture_context(self, addr, ret_addr, ret_esp):
        c = bytearray(0x2CC)
        struct.pack_into("<I", c, 0x00, 0x1003F)
        r = self.cpu.regs
        struct.pack_into("<IIIIIIIIIIII", c, 0x9C, r[EDI], r[ESI], r[EBX], r[EDX], r[ECX], r[EAX],
                         r[EBP], ret_addr, 0x23, self.cpu.eflags, ret_esp, 0x2B)
        self.mem.write(addr, bytes(c))

    def dispatch_exception(self, fault, insn_addr):
        code = getattr(fault, "code", None) or EXC_CODES.get(fault.kind)
        if code is None:
            return False
        cpu = self.cpu
        if fault.kind == "int3" and self.p["debugger"]:
            # An attached debugger consumes the breakpoint; the program's
            # own handlers never see it. Classic int3 anti-debug relies on that.
            self.record("exception", code=code, name="EXCEPTION_BREAKPOINT", address=insn_addr,
                        fault="int3", fault_addr=insn_addr, consumed_by_debugger=True,
                        detail="debugger consumed the int3; no handler ran")
            cpu.eip = (insn_addr + 1) & M32
            return True
        mem = self.mem
        exc_addr = insn_addr
        if fault.kind == "unmapped-exec":
            exc_addr = fault.addr
            params = [8, fault.addr]
        elif fault.kind == "unmapped-read":
            params = [0, fault.addr]
        elif fault.kind == "unmapped-write":
            params = [1, fault.addr]
        else:
            params = list(getattr(fault, "params", []))
        esp = cpu.regs[ESP]
        try:
            ctx = ((esp - 0x2CC - 0x40) & ~0xF)
            rec = ctx - 0x60
            base = rec - 0x20
            if not mem.is_mapped(base) or not mem.is_mapped(esp - 4):
                return False
            c = bytearray(0x2CC)
            struct.pack_into("<I", c, 0x00, 0x1003F)
            struct.pack_into("<IIII", c, 0x8C, 0x2B, 0x53, 0x2B, 0x2B)
            r = cpu.regs
            struct.pack_into("<IIIIIIIIIIII", c, 0x9C, r[EDI], r[ESI], r[EBX], r[EDX], r[ECX], r[EAX],
                             r[EBP], exc_addr, 0x23, cpu.eflags, esp, 0x2B)
            mem.write(ctx, bytes(c))
            er = bytearray(0x50)
            struct.pack_into("<IIIII", er, 0, code, 0, 0, exc_addr, len(params))
            for i, v in enumerate(params):
                struct.pack_into("<I", er, 0x14 + 4 * i, v)
            mem.write(rec, bytes(er))
        except MemFault:
            return False
        frame = {"code": code, "ctx": ctx, "rec": rec, "base": base, "stage": "veh", "veh_i": 0,
                 "seh": mem.u32(TEB_ADDR), "addr": exc_addr}
        self.exc_stack.append(frame)
        self.record("exception", code=code, name=EXC_NAMES.get(code, hex(code)), address=exc_addr,
                    fault=fault.kind, fault_addr=fault.addr, detail=str(fault))
        if self._next_handler(frame):
            return True
        self.exc_stack.pop()
        return False

    def _next_handler(self, frame):
        cpu = self.cpu
        mem = self.mem
        if frame["stage"] == "veh":
            if frame["veh_i"] < len(self.veh):
                h = self.veh[frame["veh_i"]]
                frame["veh_i"] += 1
                ptrs = frame["base"] - 8
                mem.write(ptrs, struct.pack("<II", frame["rec"], frame["ctx"]))
                cpu.regs[ESP] = ptrs
                cpu.push(ptrs)
                cpu.push(self.internal["veh_return"])
                cpu.eip = h
                self.record("exception_handler", handler=h, type="VEH")
                return True
            frame["stage"] = "seh"
        if frame["stage"] == "seh":
            reg = frame["seh"]
            while reg not in (0, 0xFFFFFFFF):
                try:
                    handler = mem.u32(reg + 4)
                    nxt = mem.u32(reg)
                except MemFault:
                    break
                frame["seh"] = nxt
                cpu.regs[ESP] = frame["base"]
                cpu.push(0)
                cpu.push(frame["ctx"])
                cpu.push(reg)
                cpu.push(frame["rec"])
                cpu.push(self.internal["seh_return"])
                cpu.eip = handler
                self.record("exception_handler", handler=handler, type="SEH", frame=reg)
                return True
            frame["stage"] = "filter"
        if frame["stage"] == "filter":
            frame["stage"] = "done"
            if self.unhandled_filter and not self.p["debugger"]:
                ptrs = frame["base"] - 8
                mem.write(ptrs, struct.pack("<II", frame["rec"], frame["ctx"]))
                cpu.regs[ESP] = ptrs
                cpu.push(ptrs)
                cpu.push(self.internal["filter_return"])
                cpu.eip = self.unhandled_filter
                self.record("exception_handler", handler=self.unhandled_filter, type="UnhandledExceptionFilter")
                return True
        return False

    def _handler_returned(self, kind):
        cpu = self.cpu
        if not self.exc_stack:
            raise EmulationStop("exception handler returned with no exception in flight")
        frame = self.exc_stack[-1]
        eax = cpu.regs[EAX]
        if kind == "seh_return":
            resume = eax == 0
        else:
            resume = eax == 0xFFFFFFFF
        if kind == "filter_return" and not resume:
            self.exc_stack.pop()
            raise EmulationStop("unhandled exception", "filter returned 0x%X; process terminates" % eax)
        if resume:
            self._restore_context(frame["ctx"])
            self.exc_stack.pop()
            return self.record("exception_resume", eip=cpu.eip, via=kind.replace("_return", "").upper(),
                               detail="handler resumed execution at 0x%08X" % cpu.eip)
        if self._next_handler(frame):
            return self.record("exception_continue_search", via=kind)
        self.exc_stack.pop()
        raise EmulationStop("unhandled exception", EXC_NAMES.get(frame["code"], hex(frame["code"])))

    def _restore_context(self, ctx):
        mem = self.mem
        vals = struct.unpack("<IIIIIIIIIIII", mem.read(ctx + 0x9C, 48))
        edi, esi, ebx, edx, ecx, eax, ebp, eip, _cs, eflags, esp, _ss = vals
        r = self.cpu.regs
        r[EDI], r[ESI], r[EBX], r[EDX], r[ECX], r[EAX], r[EBP], r[ESP] = edi, esi, ebx, edx, ecx, eax, ebp, esp
        self.cpu.eip = eip
        self.cpu.eflags = (eflags & 0x00FCFFFF) | 2

    # ------------------------------------------------------------------
    # CPU hooks
    # ------------------------------------------------------------------

    def _cpuid(self, leaf, sub):
        p = self.p
        if p["vm"]:
            # cpuid traps to the hypervisor: thousands of cycles instead of ~100,
            # which is what rdtsc-around-cpuid timing checks look for.
            self.cpu.tsc += 5000
        if leaf == 0:
            v = b"GenuineIntel"
            return (0x16, int.from_bytes(v[0:4], "little"), int.from_bytes(v[8:12], "little"),
                    int.from_bytes(v[4:8], "little"))
        hv_visible = bool(p["vm"]) and not p.get("hide_hypervisor_bit")
        if leaf == 1:
            ecx = 0x7FFAFBBF & ~(1 << 31)
            if hv_visible:
                ecx |= (1 << 31)
            return (0x000906ED, (p["cpu_count"] << 16) | 0x0800, ecx, 0xBFEBFBFF)
        if 0x40000000 <= leaf <= 0x400000FF:
            if not hv_visible:
                return (0, 0, 0, 0)
            from .profiles import VM_ARTIFACTS
            v = VM_ARTIFACTS[p["vm"]]["cpuid_vendor"].encode().ljust(12, b"\x00")
            return (0x40000010, int.from_bytes(v[0:4], "little"), int.from_bytes(v[4:8], "little"),
                    int.from_bytes(v[8:12], "little"))
        if leaf == 0x80000000:
            return (0x80000008, 0, 0, 0)
        if 0x80000002 <= leaf <= 0x80000004:
            brand = p["cpu_brand"].encode().ljust(48, b"\x00")
            chunk = brand[(leaf - 0x80000002) * 16:(leaf - 0x80000002) * 16 + 16]
            return tuple(int.from_bytes(chunk[i:i + 4], "little") for i in range(0, 16, 4))
        return (0, 0, 0, 0)

    def _io(self, cpu, port, size, is_in, value):
        # VMware "backdoor" port: only answers inside VMware; elsewhere a
        # user-mode IN faults with a privileged-instruction exception.
        if self.p["vm"] == "vmware" and (port & 0xFFFF) == 0x5658 and cpu.regs[EAX] == 0x564D5868:
            self.record("vm_probe", technique="VMware backdoor I/O port", answered=True)
            cpu.regs[EBX] = 0x564D5868
            return 6 if is_in else 0
        self.record("vm_probe", technique="I/O port access 0x%X" % port, answered=False,
                    detail="user-mode IN/OUT raises EXCEPTION_PRIV_INSTRUCTION outside a VM backdoor")
        raise CpuFault("privileged", cpu.eip, "in/out port 0x%X" % port)

    def _syscall(self, cpu, kind):
        """sysenter / int 0x2e executed by the sample (32-bit)."""
        mem = self.mem
        if kind == "int2e":
            base = cpu.regs[EDX]                    # EDX -> the caller's arguments
        else:
            base = cpu.regs[EDX] + 8                # KiFastSystemCall: EDX = ESP at the stub's call
        api_ev, sys_ev, stop = self.dispatch_syscall(cpu.regs[EAX], lambda i: mem.u32(base + 4 * i),
                                                     kind, cpu.eip)
        self._sys_pending = [e for e in (api_ev, sys_ev) if e]
        self._sys_stop = stop
        if not getattr(self, "_sys_redirect", False):
            cpu.regs[EAX] = (api_ev["ret"] if api_ev else 0xC000001C) & M32

    def take_syscall(self):
        evs = getattr(self, "_sys_pending", None) or []
        stop = getattr(self, "_sys_stop", None)
        self._sys_pending, self._sys_stop = [], None
        return evs, stop

    def sample_bytes(self):
        return getattr(self, "_sample_bytes", b"")

    def dispatch_syscall(self, num, read_arg, via, pc):
        """Run system call `num` through the Nt handler it names.
        Returns (api_event, syscall_event, EmulationStop or None)."""
        from . import syscalls as sc
        num &= 0xFFFFFFFF
        ssn = num & 0xFFF if self.sys_machine == "x86" else num
        name = self.sys_by_num.get(ssn)
        ntdll = self.modules.get("ntdll.dll")
        if ntdll is not None and ntdll.base <= pc < ntdll.base + ntdll.size:
            origin = "indirect"
            origin_text = "executes the system call from inside ntdll (indirect syscall: the call stack looks legitimate)"
        else:
            origin = "direct"
            origin_text = "executes the system call instruction from its own code (direct syscall)"
        if via in ("Wow64Transition", "KiFastSystemCall"):
            if origin == "direct":
                origin_text = "calls the %s gate itself instead of an ntdll stub" % via
            else:
                origin_text = "enters an ntdll stub part-way, at the %s gate" % via
        res, how = sc.ssn_resolution(self, ssn, self.sample_bytes())
        hooked = name in self.syswatch.hooks if name else False
        if hooked:
            self.syswatch.bypassed.add(name)
        self._sys_redirect = False
        if name is None:
            sys_ev = self.record("syscall", number=num, name=None, via=via, origin=origin, address=pc,
                                 resolution=res, how=how, modeled=False,
                                 detail="system call 0x%X is not in the %s table: returned "
                                        "STATUS_INVALID_SYSTEM_SERVICE" % (num, self.os_name))
            return None, sys_ev, None
        handler = apis.HANDLERS.get(name) or apis.HANDLERS.get("Zw" + name[2:])
        spec = apis.SPECS.get(name)
        argc = len(spec) if spec is not None else None
        if argc is None:
            from ..apihash import wine_argc
            w = wine_argc("ntdll.dll", name)
            argc = w[1] if w and w[1] is not None else 4
        args = []
        for i in range(argc):
            try:
                v = read_arg(i)
            except MemFault:
                v = 0
            args.append(v & M32 if v <= M32 or v >= 0xFFFFFFFF80000000 else v & M32)
        call = apis.Call(self, ntdll, name, args, pc & M32, handler is None)
        stop = None
        if handler is not None:
            try:
                rv = handler(self, call)
            except EmulationStop as s:
                stop, rv = s, 0
            except MemFault as mf:
                rv = 0xC0000005
                call.notes.append("bad pointer argument (%s): STATUS_ACCESS_VIOLATION" % mf)
        else:
            rv = 0
            self.unmodeled[name] = self.unmodeled.get(name, 0) + 1
        rv = (rv or 0) & M32
        self._sys_redirect = call.redirect is not None
        notes = list(call.notes) + ["%s; number 0x%X %s" % (origin_text, num, how)]
        if hooked:
            notes.append("bypasses the simulated EDR hook on %s: the hook never sees this call" % name)
        api_ev = self.record("api", api="ntdll.dll!%s" % name, module="ntdll.dll", name=name,
                             args=call.formatted_args(), ret=rv, caller=pc, modeled=handler is not None,
                             argc_known=True, category=call.category, detail=call.detail, iocs=call.iocs,
                             notes=notes, syscall=True, via=via)
        sys_ev = self.record("syscall", number=num, name=name, via=via, origin=origin, address=pc,
                             resolution=res, how=how, modeled=handler is not None, bypassed_hook=hooked,
                             detail="%s via %s syscall 0x%X (%s)" % (name, origin, num, how))
        return api_ev, sys_ev, stop

    def note_dll_write(self, addr, data):
        """Writes into a loaded system DLL's code: unhooking, ETW/AMSI patches."""
        mod = self.module_at(addr)
        if mod is None or mod is self.host:
            return None
        fn = None
        best = 0
        for nm, a in mod.exports.items():
            if a <= addr and a > best:
                best, fn = a, nm
        key = (mod.name, fn)
        if key in self.dll_patches:
            self.dll_patches[key]["bytes"] += len(data)
            return None
        what = "patches %s!%s" % (mod.display, fn or "?")
        tech = "T1562.001"
        low = (fn or "").lower()
        if low in ("etweventwrite", "etweventwritefull", "nttraceevent", "etwnotificationregister"):
            what = "patches ETW (%s!%s) so events are never written" % (mod.display, fn)
            tech = "T1562.006"
        elif low.startswith("amsi"):
            what = "patches AMSI (%s!%s) so scans always report clean" % (mod.display, fn)
        elif mod.name == "ntdll.dll" and self._ntdll_sys is not None:
            base, rva, stride, count = self._ntdll_sys[:4]
            if base + rva <= addr < base + rva + stride * count:
                ssn = (addr - base - rva) // stride
                nm = self.sys_by_num.get(ssn, fn)
                if nm in self.syswatch.hooks:
                    what = "overwrites the hooked %s stub in ntdll (unhooking)" % nm
                else:
                    what = "overwrites the %s syscall stub in ntdll (unhooking / stub patching)" % nm
        info = {"module": mod.name, "function": fn, "address": addr, "bytes": len(data), "what": what,
                "technique": tech, "first_bytes": bytes(data[:16]).hex()}
        self.dll_patches[key] = info
        return self.record("dll_patch", detail=what, **{k: v for k, v in info.items() if k != "what"})

    # ------------------------------------------------------------------
    # "what is at this address" -- used to explain PEB walks and
    # export-table parsing in the trace
    # ------------------------------------------------------------------

    LDR_SIZE = 0x30
    ENTRY_SIZE = 0x60
    EXPORT_DD = 0x78
    PEB_FIELDS = {0x02: "PEB.BeingDebugged", 0x08: "PEB.ImageBaseAddress", 0x0C: "PEB.Ldr",
                  0x10: "PEB.ProcessParameters", 0x18: "PEB.ProcessHeap", 0x64: "PEB.NumberOfProcessors",
                  0x68: "PEB.NtGlobalFlag", 0xA4: "PEB.OSMajorVersion", 0xA8: "PEB.OSMinorVersion",
                  0xAC: "PEB.OSBuildNumber", 0xB0: "PEB.OSPlatformId"}
    TEB_FIELDS = {0x00: "TEB.ExceptionList (SEH chain)", 0x04: "TEB.StackBase", 0x08: "TEB.StackLimit",
                  0x18: "TEB.Self", 0x20: "TEB.ClientId.UniqueProcess", 0x24: "TEB.ClientId.UniqueThread",
                  0x30: "TEB.ProcessEnvironmentBlock", 0x34: "TEB.LastErrorValue",
                  0xC0: "TEB.WOW32Reserved (WOW64 syscall gate)"}
    LDR_FIELDS = {0x0C: "InLoadOrderModuleList", 0x14: "InMemoryOrderModuleList",
                  0x1C: "InInitializationOrderModuleList"}
    ENTRY_FIELDS = {0x00: "InLoadOrderLinks", 0x08: "InMemoryOrderLinks", 0x10: "InInitializationOrderLinks",
                    0x18: "DllBase", 0x1C: "EntryPoint", 0x20: "SizeOfImage", 0x24: "FullDllName.Length",
                    0x28: "FullDllName.Buffer", 0x2C: "BaseDllName.Length", 0x2E: "BaseDllName.MaximumLength",
                    0x30: "BaseDllName.Buffer"}
    EXPDIR_FIELDS = {0x0C: "Name", 0x10: "Base", 0x14: "NumberOfFunctions", 0x18: "NumberOfNames",
                     0x1C: "AddressOfFunctions", 0x20: "AddressOfNames", 0x24: "AddressOfNameOrdinals"}
    KUSER_FIELDS = {0x0: "KUSER_SHARED_DATA.TickCountLow", 0x264: "KUSER_SHARED_DATA.NtProductType",
                    0x268: "KUSER_SHARED_DATA.NtMajorVersion", 0x26C: "KUSER_SHARED_DATA.NtMinorVersion",
                    0x2D4: "KUSER_SHARED_DATA.KdDebuggerEnabled", 0x300: "KUSER_SHARED_DATA.SystemCall",
                    0x320: "KUSER_SHARED_DATA.TickCount"}

    def describe_address(self, addr):
        if PEB_ADDR <= addr < PEB_ADDR + 0x1000:
            return self.PEB_FIELDS.get(addr - PEB_ADDR)
        if TEB_ADDR <= addr < TEB_ADDR + 0x1000:
            return self.TEB_FIELDS.get(addr - TEB_ADDR)
        if KUSER_ADDR <= addr < KUSER_ADDR + 0x1000:
            return self.KUSER_FIELDS.get(addr - KUSER_ADDR)
        if LOADER_ADDR <= addr < LOADER_ADDR + LOADER_SIZE:
            if self.ldr <= addr < self.ldr + self.LDR_SIZE:
                f = self.LDR_FIELDS.get(addr - self.ldr)
                return "PEB_LDR_DATA." + f if f else None
            for m in self.load_order:
                e = m.ldr_entry
                if e <= addr < e + self.ENTRY_SIZE:
                    f = self.ENTRY_FIELDS.get(addr - e)
                    return "LDR_ENTRY(%s).%s" % (m.display, f) if f else None
            for m in self.load_order:
                # module name strings
                pass
            return None
        m = self.module_at(addr)
        if m is None or m.layout is None:
            return None
        lay = m.layout
        rva = addr - m.base
        if rva == 0:
            return "%s DOS header (MZ)" % m.display
        if rva == 0x3C:
            return "%s IMAGE_DOS_HEADER.e_lfanew" % m.display
        if rva == lay["pe"]:
            return "%s PE signature" % m.display
        if rva == lay["pe"] + self.EXPORT_DD:
            return "%s DataDirectory[EXPORT].VirtualAddress" % m.display
        if rva == lay["pe"] + self.EXPORT_DD + 4:
            return "%s DataDirectory[EXPORT].Size" % m.display
        if lay["exp_rva"] <= rva < lay["exp_rva"] + 40:
            f = self.EXPDIR_FIELDS.get(rva - lay["exp_rva"])
            return "%s export directory .%s" % (m.display, f) if f else None
        n = lay["n"]
        if rva == 0x3C + 0 or rva == lay["pe"] + 0x18:
            return "%s optional header" % m.display
        if lay["funcs_rva"] <= rva < lay["funcs_rva"] + 4 * n:
            i = (rva - lay["funcs_rva"]) // 4
            return "%s AddressOfFunctions[%d] (%s)" % (m.display, i, lay["names"][i])
        if lay["names_rva"] <= rva < lay["names_rva"] + 4 * n:
            i = (rva - lay["names_rva"]) // 4
            return "%s AddressOfNames[%d] (%s)" % (m.display, i, lay["names"][i])
        if lay["ords_rva"] <= rva < lay["ords_rva"] + 2 * n:
            i = (rva - lay["ords_rva"]) // 2
            return "%s AddressOfNameOrdinals[%d] (%s)" % (m.display, i, lay["names"][i])
        if lay["name_rvas"] and lay["name_rvas"][0] <= rva < lay["exp_end"]:
            import bisect
            i = bisect.bisect_right(lay["name_rvas"], rva) - 1
            if 0 <= i < n:
                off = rva - lay["name_rvas"][i]
                return "%s export name \"%s\"%s" % (m.display, lay["names"][i], "" if off == 0 else "+%d" % off)
        return None

    # ------------------------------------------------------------------
    # summary for the trace
    # ------------------------------------------------------------------

    def summary(self):
        files = []
        for f in self.files.values():
            if f["by_sample"]:
                data = bytes(f["data"])
                files.append({"path": f["path"], "size": len(data),
                              "sha256": hashlib.sha256(data).hexdigest(),
                              "preview": data[:96].decode("latin-1"),
                              "deleted": f.get("deleted", False)})
        reg = []
        for k in self.registry.values():
            if k["by_sample"]:
                vals = {}
                changed = k.get("sample_values", set())
                for low, (name, typ, data) in k["values"].items():
                    if low in changed:
                        vals[name] = _reg_text(typ, data)
                reg.append({"key": k["path"], "values": vals,
                            "created": k.get("created_by_sample", False),
                            "deleted_values": sorted(k.get("deleted_values", []))})
        socks = []
        for h, s in self.sockets.items():
            socks.append({"handle": h, "remote": s.get("remote"), "bound": s.get("bound"),
                          "sent": bytes(s["sent"]).decode("latin-1")[:4096],
                          "sent_bytes": len(s["sent"]), "protocol": s.get("proto", "tcp")})
        allocs = []
        for a in self.allocations:
            if a["source"] in ("loader", "caller-context"):
                continue
            allocs.append({"base": "0x%08X" % a["base"], "size": a["size"],
                           "prot": [_prot_name(x) for x in a["prot_history"]],
                           "source": a["source"], "executed": a["executed"]})
        return {
            "profile": {"os": self.os["label"], "os_name": self.p["os_name"], "preset": self.p["preset"],
                        "vm": self.p["vm"], "debugger": self.p["debugger"],
                        "network": self.p["network"], "computer": self.p["computer_name"],
                        "user": self.p["user_name"]},
            "files_written": files,
            "registry_written": reg,
            "network": socks,
            "net": self.net.summary(),
            "processes": self.processes,
            "injections": self.injections,
            "allocations": allocs,
            "mutexes": sorted(self.mutexes),
            "unmodeled_apis": self.unmodeled,
            "modules": [{"name": m.display, "base": "0x%08X" % m.base, "synthetic": m.synthetic}
                        for m in self.load_order],
            "sleep_ms": self.sleep_ms_total,
            "syscalls": self._syscall_summary(),
            "dll_patches": [{k: (("0x%08X" % v) if k == "address" else v) for k, v in d.items()}
                            for d in self.dll_patches.values()],
        }

    def _syscall_summary(self):
        w = self.syswatch
        evs = [e for e in self.events if e["kind"] == "syscall"]
        meta = getattr(self, "sys_table_meta", {}) or {}
        return {"count": len(evs),
                "direct": sum(1 for e in evs if e.get("origin") == "direct"),
                "indirect": sum(1 for e in evs if e.get("origin") == "indirect"),
                "resolution": sorted({e.get("resolution") for e in evs if e.get("resolution")}),
                "names": sorted({e.get("name") or "0x%X" % e["number"] for e in evs}),
                "stub_bytes_read_from": sorted(self.sys_by_num.get(s, "0x%X" % s) for s in w.stub_reads),
                "table": {"os": meta.get("os"), "build": meta.get("build"),
                          "authoritative_count": len(getattr(self, "sys_authoritative", set())),
                          "fully_authoritative": meta.get("fully_authoritative", False)},
                "edr": {"hooked": sorted(w.hooks), "seen_by_hook": sorted(w.seen_by_hook),
                        "bypassed": sorted(w.bypassed)} if w.hooks else None}


def _prot_name(p):
    names = {0x01: "NOACCESS", 0x02: "R", 0x04: "RW", 0x08: "WC", 0x10: "X", 0x20: "RX",
             0x40: "RWX", 0x80: "WCX"}
    return names.get(p & 0xFF, "0x%X" % p)


def _reg_text(typ, data):
    if typ in (1, 2):
        try:
            return data.decode("utf-16-le").rstrip("\x00")
        except UnicodeDecodeError:
            return data.hex()
    if typ == 4 and len(data) >= 4:
        return struct.unpack("<I", data[:4])[0]
    return data.hex()
