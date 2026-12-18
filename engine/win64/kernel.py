"""
Kernel-mode driver emulation (x64).

ShellTrace loads a native .sys (IMAGE_SUBSYSTEM_NATIVE, imports from
ntoskrnl.exe / hal.dll), builds a minimal fake kernel, and runs DriverEntry
the way the I/O manager does:

    DriverEntry(RCX = DriverObject, RDX = RegistryPath)   -> NTSTATUS in RAX

A DRIVER_OBJECT and the surrounding structures exist at real offsets, so the
driver can fill its dispatch table (DriverObject->MajorFunction[], +0x70),
set DriverUnload (+0x68), create devices and symbolic links, register
process / image / registry notification callbacks, and allocate pool. After
DriverEntry returns, ShellTrace:

  - reports the dispatch routines, DriverUnload, devices and symbolic links
    the driver registered;
  - drives IRP_MJ_DEVICE_CONTROL (and CREATE/CLOSE) with a synthetic IRP, so
    the handler's IOCTL logic runs;
  - invokes each registered notification callback with plausible arguments;
  - flags rootkit behaviour: notification callbacks, SSDT references, walking
    the EPROCESS ActiveProcessLinks list, DKOM unlinking, patching kernel
    code, and disabling Driver Signature Enforcement / PatchGuard-adjacent
    structures.

This is a triage model, not a kernel: pool is plain memory, there is no
scheduler or real object manager, and only the APIs below are modelled.
Everything the fake kernel supplies is marked in the trace.
"""

import struct

from ..winenv.env import EmulationStop, LOADER_ADDR, LOADER_SIZE, AUTOSTUB_ADDR, AUTOSTUB_SIZE
from ..x86.memory import MemFault
from .env64 import Env64
from . import kapis

M64 = (1 << 64) - 1

# kernel-space layout (the emulator still keeps everything below 4 GB so the
# existing 32-bit-pointer handlers stay valid; these are "kernel" by role)
DRIVER_OBJECT = 0x50000000
REGPATH = 0x50001000
KERNEL_BASES = {"ntoskrnl.exe": 0x51000000, "hal.dll": 0x52000000}
POOL_BASE = 0x54000000
DEVICE_BASE = 0x55000000
IRP_BASE = 0x56000000
SSDT_ADDR = 0x53000000
EPROCESS_BASE = 0x58000000


class KernelEnv(Env64):
    # DRIVER_OBJECT offsets (x64)
    DRVO_DEVICE = 0x08
    DRVO_DRIVERSTART = 0x18
    DRVO_DRIVERSIZE = 0x20
    DRVO_DRIVERINIT = 0x2C
    DRVO_UNLOAD = 0x68
    DRVO_MAJORFUNCTION = 0x70        # 28 pointers
    IRP_MJ = {0: "CREATE", 2: "CLOSE", 14: "DEVICE_CONTROL", 15: "INTERNAL_DEVICE_CONTROL",
              16: "SHUTDOWN", 18: "CLEANUP"}

    def __init__(self, mem, cpu, profile, machine="x64"):
        self.kernel = True
        self.pool_next = POOL_BASE
        self.device_next = DEVICE_BASE
        self.devices = []
        self.symlinks = []
        self.callbacks = []          # {type, routine}
        self.driver_object = DRIVER_OBJECT
        self.rootkit = []            # behavioural notes for the report
        self.ssdt_access = []
        Env64.__init__(self, mem, cpu, profile, machine=machine)

    # -- setup ------------------------------------------------------------

    def setup(self, entry, stack_top=None, stack_size=0x40000, thread_param=0, host_image=None, args=None):
        mem = self.mem
        p = self.p
        stack_top = 0x00120000
        mem.map(stack_top - stack_size, stack_size, "kernel stack", kind="stack")
        mem.map(LOADER_ADDR, LOADER_SIZE, "loader data", kind="system")
        mem.map(AUTOSTUB_ADDR, AUTOSTUB_SIZE, "unknown-API stubs", kind="system")
        self.process_heap = self.alloc(0x100000, kind="heap", name="pool reserve", source="loader")
        self.heaps = {self.process_heap: {"next": self.process_heap + 0x1000, "end": self.process_heap + 0x100000}}
        # the loaded driver image is already mapped by the runner; load the
        # fake kernel modules it imports from
        for name in ("ntoskrnl.exe", "hal.dll"):
            self.load_kernel_module(name)
        # DRIVER_OBJECT + RegistryPath
        mem.map(DRIVER_OBJECT, 0x1000, "DRIVER_OBJECT", kind="system")
        mem.map(REGPATH, 0x1000, "RegistryPath", kind="system")
        from ..winenv.env import Module
        drv_start = host_image[0] if host_image else 0
        drv_size = host_image[1] if host_image else 0
        hname = host_image[2] if host_image else "driver.sys"
        self.host = Module(hname.lower(), hname, drv_start, drv_size,
                           "\\SystemRoot\\system32\\drivers\\" + hname, {}, {}, set())
        mem._raw_write(DRIVER_OBJECT + self.DRVO_DRIVERSTART, struct.pack("<QQ", drv_start, drv_size))
        self.write_unicode_string(REGPATH, "\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Services\\sample")
        mem.map(SSDT_ADDR, 0x2000, "KeServiceDescriptorTable", kind="system")
        # stack: DriverEntry called with a return address on top
        sp = (stack_top - 0x200) & ~0xF
        sp -= 8
        ret = self.internal.get("driver_return", 0)
        mem._raw_write(sp, struct.pack("<Q", ret))
        cpu = self.cpu
        cpu.regs = [0] * len(cpu.REGS)
        cpu.regs[4] = sp              # RSP
        cpu.regs[1] = DRIVER_OBJECT   # RCX
        cpu.regs[2] = REGPATH         # RDX
        cpu.pc = entry
        cpu.cpuid_handler = self._cpuid

    def load_kernel_module(self, name):
        from ..winenv.pe import build_image
        base = KERNEL_BASES.get(name) or self.mem.find_free(0x80000, start=0x51000000)
        argc = dict(kapis.EXPORTS.get(name, {}))
        internals = ("driver_return", "callback_return") if name == "ntoskrnl.exe" else ()
        img, size, exports, internal, layout = build_image(name, base, list(argc), internals, machine="x64")
        self.mem.map(base, size, name, perms="rx", kind="image", data=img)
        from ..winenv.env import Module
        mod = Module(name, name, base, size, "\\SystemRoot\\system32\\" + name, exports, argc, set())
        mod.layout = layout
        self.modules[name] = mod
        self.load_order.append(mod)
        for fn, addr in exports.items():
            self.stubs[addr] = (mod, fn)
        for iname, addr in internal.items():
            self.internal[iname] = addr
            self.stubs[addr] = (None, iname)
        return base

    # -- API dispatch: kernel handlers first ------------------------------

    def call_stub(self, addr):
        mod, name = self.stubs[addr]
        if mod is None:
            return self._kernel_internal(name)
        if name in kapis.HANDLERS or name in kapis.SPECS:
            return self._kernel_call(mod, name)
        return Env64.call_stub(self, addr)

    def _kernel_internal(self, name):
        if name in ("driver_return", "callback_return"):
            raise EmulationStop(name)
        return Env64._internal_stub(self, name)

    def _kernel_call(self, mod, name):
        from ..winenv import apis
        cpu = self.cpu
        ret_addr = cpu.read_ptr(cpu.regs[4])
        spec = kapis.SPECS.get(name) or apis.SPECS.get(name)
        argc = len(spec) if spec else 4
        args = []
        for i in range(argc):
            try:
                args.append(self._arg(i))
            except MemFault:
                args.append(0)
        call = apis.Call(self, mod, name, args, ret_addr & 0xFFFFFFFF, False)
        call.spec_override = spec
        handler = kapis.HANDLERS.get(name)
        stop = None
        if handler:
            try:
                rv = handler(self, call)
            except EmulationStop as s:
                stop, rv = s, 0
            except MemFault as mf:
                rv = 0xC0000005
                call.notes.append("bad pointer (%s): STATUS_ACCESS_VIOLATION" % mf)
        else:
            rv = kapis.default_return(name)
            self.unmodeled[name] = self.unmodeled.get(name, 0) + 1
        rv = (rv or 0) & M64
        ev = self.record("api", api="%s!%s" % (mod.display, name), module=mod.name, name=name,
                         args=self._fmt_args(call, spec), ret=rv, caller=ret_addr,
                         modeled=handler is not None, kernel=True, category=call.category,
                         detail=call.detail, iocs=call.iocs, notes=call.notes)
        if stop is not None:
            ev["stops"] = True
            raise stop
        cpu.regs[0] = rv
        if call.redirect is None:
            cpu.pc = cpu.pop()
        return ev

    def _fmt_args(self, call, spec):
        out = []
        for i in range(len(spec or [])):
            nm, t = spec[i]
            v = call[i]
            text = None
            try:
                if t in ("s", "w") and v:
                    text = '"%s"' % self.mem.wstring(v, 200)
                elif t == "a" and v:
                    text = '"%s"' % self.mem.cstring(v, 200)
            except Exception:
                pass
            out.append({"name": nm, "value": "0x%X" % v, "text": text})
        return out

    # -- pool / devices (used by handlers) --------------------------------

    def pool_alloc(self, size, tag=None, nonpaged=True):
        size = max(size, 8)
        addr = self.pool_next
        self.pool_next = (self.pool_next + size + 0xF) & ~0xF
        self.mem.map(addr, (size + 0xFFF) & ~0xFFF, "pool %s" % (tag or ""), kind="alloc")
        self.allocations.append({"base": addr, "size": size, "prot_history": [0x40], "source": "pool",
                                 "executed": False, "tag": tag})
        return addr

    def new_device(self, name=None):
        addr = self.device_next
        self.device_next += 0x200
        self.mem.map(addr, 0x200, "DEVICE_OBJECT %s" % (name or ""), kind="system")
        self.mem._raw_write(addr + 0x08, struct.pack("<Q", self.driver_object))   # ->DriverObject
        self.devices.append({"address": "0x%X" % addr, "name": name})
        return addr

    def note_rootkit(self, technique, detail, attack=None):
        self.rootkit.append({"technique": technique, "detail": detail, "attack": attack})
        return self.record("rootkit", technique=technique, detail=detail, attack=attack)

    # -- reading what the driver registered -------------------------------

    def dispatch_table(self):
        out = {}
        for i in range(28):
            try:
                fn = struct.unpack("<Q", self.mem.read(DRIVER_OBJECT + self.DRVO_MAJORFUNCTION + 8 * i, 8))[0]
            except MemFault:
                continue
            if fn and fn != self.internal.get("driver_return"):
                out[i] = fn
        return out

    def driver_unload(self):
        try:
            fn = struct.unpack("<Q", self.mem.read(DRIVER_OBJECT + self.DRVO_UNLOAD, 8))[0]
            return fn or None
        except MemFault:
            return None

    def summary(self):
        s = Env64.summary(self)
        s["kernel"] = {"devices": self.devices, "symlinks": self.symlinks,
                       "callbacks": self.callbacks, "rootkit": self.rootkit,
                       "ssdt_access": self.ssdt_access,
                       "dispatch": {self.IRP_MJ.get(i, "0x%X" % i): "0x%X" % fn
                                    for i, fn in self.dispatch_table().items()},
                       "unload": ("0x%X" % self.driver_unload()) if self.driver_unload() else None,
                       "pool_allocations": sum(1 for a in self.allocations if a["source"] == "pool")}
        return s


# ---------------------------------------------------------------------------
# runner
# ---------------------------------------------------------------------------

from .runner64 import Runner64, hx     # noqa: E402


class KernelRunner(Runner64):
    """Runs an x64 driver: DriverEntry, then its registered dispatch routines
    and callbacks, each as a labelled continuation of the same trace."""

    def _make_env(self):
        return KernelEnv(self.mem, self.cpu, self.profile, machine="x64")

    def run(self):
        Runner64.run(self)
        entry_status = self.cpu.regs[0] & 0xFFFFFFFF
        self._exercise()
        self.done = True
        self.stop = {"reason": "driver emulation complete",
                     "detail": "DriverEntry returned 0x%08X; dispatch routines and callbacks exercised"
                               % entry_status}
        trace = self.trace()
        trace["meta"]["mode"] = "kernel-driver"
        return trace

    def _exercise(self):
        """After DriverEntry returns, drive the dispatch routines and invoke
        the callbacks the driver registered, so their code actually runs."""
        if self.stop and self.stop.get("reason") not in ("driver_return",):
            return
        env = self.env
        status = self.cpu.regs[0] & 0xFFFFFFFF
        env.record("driver", action="DriverEntry returned", status="0x%08X" % status,
                   detail="DriverEntry returned 0x%08X" % status)
        budget = 40000
        # IRP dispatch: DEVICE_CONTROL, then CREATE/CLOSE
        disp = env.dispatch_table()
        for mj in (14, 0, 2):
            fn = disp.get(mj)
            if fn:
                self._run_entry(fn, self._make_irp(mj), "IRP_MJ_%s dispatch" % env.IRP_MJ.get(mj, mj), budget)
        # notification / registry callbacks
        for cb in env.callbacks:
            fn = int(cb["routine"], 16)
            self._run_entry(fn, self._callback_args(cb["type"]), "%s callback" % cb["type"], budget)
        # DriverUnload
        un = env.driver_unload()
        if un:
            self._run_entry(un, [env.driver_object], "DriverUnload", budget)

    def _make_irp(self, mj):
        env = self.env
        irp = IRP_BASE
        env.mem.map(irp, 0x400, "IRP", kind="system")
        dev = env.devices and int(env.devices[0]["address"], 16) or env.new_device("sample")
        # a minimal IRP + IO_STACK_LOCATION with a plausible IOCTL and buffers
        inbuf = env.pool_alloc(0x100, tag="irpi")
        outbuf = env.pool_alloc(0x100, tag="irpo")
        env.mem._raw_write(irp + 0x18, struct.pack("<Q", inbuf))     # AssociatedIrp.SystemBuffer
        iostack = irp + 0xB8
        env.mem._raw_write(irp + 0xB8, struct.pack("<Q", iostack + 0x40))
        sl = iostack + 0x40
        env.mem._raw_write(sl, bytes([mj]))
        env.mem._raw_write(sl + 0x08, struct.pack("<IIQ", 0x100, 0x100, 0x222003))   # output/input len, IOCTL
        return [dev, irp]

    def _callback_args(self, ctype):
        if "process" in ctype:
            return [0x58000000, 0x1337, 1]        # EPROCESS, PID, create=TRUE
        if "image" in ctype:
            return [0, 0x1337, 0x50000000]
        if "registry" in ctype:
            return [0, 0, 0]
        return [0, 0, 0]

    def _run_entry(self, addr, args, label, budget):
        env, cpu = self.env, self.cpu
        if not env.mem.is_mapped(addr):
            return
        env.record("driver", action="invoke", entry=hx(addr), detail="runs %s at %s" % (label, hx(addr)))
        self.done = False
        self.stop = None
        cpu._pending_reset = True
        stack_top = 0x00118000
        sp = (stack_top - 0x80) & ~0xF
        sp -= 8
        ret = env.internal.get("callback_return", env.internal.get("driver_return", 0))
        env.mem._raw_write(sp, struct.pack("<Q", ret))
        cpu.regs = [0] * len(cpu.REGS)
        cpu.regs[4] = sp
        for reg, v in zip((1, 2, 8, 9), args):       # rcx rdx r8 r9
            cpu.regs[reg] = v & M64
        cpu.pc = addr
        start = len(self.steps)
        self.steps.append({"addr": hx(addr), "text": "; --- %s ---" % label, "bytes": "", "marker": label})
        limit = start + budget
        while not self.done and len(self.steps) < limit:
            self.step_once()
        if not self.done:
            env.record("driver", action="budget", detail="%s hit the step budget" % label)
        self.done = False
        self.stop = None
