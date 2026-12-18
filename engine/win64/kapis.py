"""
Kernel-mode API handlers (ntoskrnl.exe / hal.dll), in the style of
engine/winenv/apis.py but for driver code. Each handler gets (env, call),
reads args with call[i], annotates the call, and returns the NTSTATUS / value
placed in RAX. `env` is a KernelEnv.

Only the APIs drivers commonly touch during load and IOCTL handling are
modelled; the rest get an arity-correct default and are flagged. Behaviours
that matter for triage (pool, devices, symbolic links, notification
callbacks, SSDT/DKOM/kernel-patch rootkit patterns) are recorded.
"""

import struct

HANDLERS = {}
SPECS = {}

STATUS_SUCCESS = 0
STATUS_UNSUCCESSFUL = 0xC0000001


def kapi(names, spec=""):
    parsed = []
    for tok in spec.split():
        t, n = tok.split(":", 1)
        parsed.append((n, t))

    def deco(fn):
        for n in names.split():
            HANDLERS[n] = fn
            SPECS[n] = parsed
        return fn
    return deco


def default_return(name):
    # most Nt*/Zw*/Rtl* return NTSTATUS; pointer-returning routines handled explicitly
    return 0


# ---------------------------------------------------------------------- pool
@kapi("ExAllocatePool ExAllocatePoolWithTag ExAllocatePool2 ExAllocatePool3 ExAllocatePoolZero",
      "x:PoolType x:NumberOfBytes x:Tag")
def ExAllocatePool(env, c):
    c.category = "memory"
    if c.name in ("ExAllocatePool2", "ExAllocatePool3"):
        size, tagv = c[1], c[2]
    else:
        size, tagv = c[1], c[2]
    tag = struct.pack("<I", tagv & 0xFFFFFFFF).decode("latin-1").rstrip("\x00") if tagv else None
    nonpaged = (c[0] & 1) == 0
    addr = env.pool_alloc(size, tag=tag, nonpaged=nonpaged)
    c.detail = "allocates %d bytes of %s pool%s" % (size, "NonPaged" if nonpaged else "Paged",
                                                    " (tag '%s')" % tag if tag else "")
    if nonpaged and c[0] in (0, 512):
        c.notes.append("NonPagedPool allocation (often used to stage executable kernel code)")
    return addr


@kapi("ExFreePool ExFreePoolWithTag", "p:P x:Tag")
def ExFreePool(env, c):
    c.category = "memory"
    return 0


@kapi("MmAllocateContiguousMemory MmAllocateNonCachedMemory", "x:NumberOfBytes p:Max")
def MmAllocateContiguous(env, c):
    c.category = "memory"
    return env.pool_alloc(c[0], tag="Mm", nonpaged=True)


# ------------------------------------------------------------- devices / IRPs
@kapi("IoCreateDevice", "p:DriverObject x:DeviceExtensionSize p:DeviceName x:DeviceType x:Characteristics "
      "b:Exclusive p:DeviceObject")
def IoCreateDevice(env, c):
    c.category = "misc"
    name = None
    try:
        if c[2]:
            name = env.mem.wstring(struct.unpack("<Q", env.mem.read(c[2] + 8, 8))[0], 200)
    except Exception:
        pass
    dev = env.new_device(name)
    if c[6]:
        env.mem._raw_write(c[6], struct.pack("<Q", dev))
    c.detail = "creates device %s" % (name or "(unnamed)")
    return STATUS_SUCCESS


@kapi("IoCreateSymbolicLink", "p:SymbolicLinkName p:DeviceName")
def IoCreateSymbolicLink(env, c):
    c.category = "misc"
    link = dev = None
    try:
        link = env.mem.wstring(struct.unpack("<Q", env.mem.read(c[0] + 8, 8))[0], 200)
        dev = env.mem.wstring(struct.unpack("<Q", env.mem.read(c[1] + 8, 8))[0], 200)
    except Exception:
        pass
    env.symlinks.append({"link": link, "device": dev})
    c.detail = "symbolic link %s -> %s (user mode can now open this device)" % (link, dev)
    c.ioc("device_symlink", link)
    return STATUS_SUCCESS


@kapi("IoDeleteDevice", "p:DeviceObject")
def IoDeleteDevice(env, c):
    return STATUS_SUCCESS


@kapi("IoDeleteSymbolicLink", "p:SymbolicLinkName")
def IoDeleteSymbolicLink(env, c):
    return STATUS_SUCCESS


@kapi("IofCompleteRequest IoCompleteRequest", "p:Irp i:PriorityBoost")
def IoCompleteRequest(env, c):
    c.category = "misc"
    return 0


# ----------------------------------------------------------------- callbacks
def _callback(env, c, ctype, routine, attack, detail):
    env.callbacks.append({"type": ctype, "routine": "0x%X" % routine})
    env.note_rootkit(ctype, detail, attack)
    c.category = "evasion"
    c.detail = detail
    return STATUS_SUCCESS


@kapi("PsSetCreateProcessNotifyRoutine PsSetCreateProcessNotifyRoutineEx PsSetCreateProcessNotifyRoutineEx2",
      "p:NotifyRoutine b:Remove")
def PsSetCreateProcessNotifyRoutine(env, c):
    if c[1]:
        return STATUS_SUCCESS
    return _callback(env, c, "process-notify", c[0], "T1547.006",
                     "registers a process creation notification callback at 0x%X "
                     "(sees every process start; used to hide or block processes)" % c[0])


@kapi("PsSetCreateThreadNotifyRoutine PsSetCreateThreadNotifyRoutineEx", "p:NotifyRoutine")
def PsSetCreateThreadNotifyRoutine(env, c):
    return _callback(env, c, "thread-notify", c[0], "T1547.006",
                     "registers a thread creation notification callback at 0x%X" % c[0])


@kapi("PsSetLoadImageNotifyRoutine PsSetLoadImageNotifyRoutineEx", "p:NotifyRoutine")
def PsSetLoadImageNotifyRoutine(env, c):
    return _callback(env, c, "image-notify", c[0], "T1547.006",
                     "registers an image-load notification callback at 0x%X "
                     "(sees every DLL/driver load)" % c[0])


@kapi("CmRegisterCallback CmRegisterCallbackEx", "p:Function p:Context p:Cookie")
def CmRegisterCallback(env, c):
    return _callback(env, c, "registry-callback", c[0], "T1547.006",
                     "registers a registry notification callback at 0x%X "
                     "(can hide or protect registry keys)" % c[0])


@kapi("ObRegisterCallbacks", "p:CallbackRegistration p:RegistrationHandle")
def ObRegisterCallbacks(env, c):
    return _callback(env, c, "object-callback", c[0], "T1562.001",
                     "registers object-manager callbacks (often used to strip handle access "
                     "to protected processes, e.g. an AV/EDR process)")


# ------------------------------------------------------- process / DKOM-ish
@kapi("PsLookupProcessByProcessId", "i:ProcessId p:Process")
def PsLookupProcessByProcessId(env, c):
    c.category = "discovery"
    import struct as _s
    ep = EPROCESS = 0x58000000
    if c[1]:
        env.mem._raw_write(c[1], _s.pack("<Q", ep))
    env.note_rootkit("eprocess-lookup", "looks up an EPROCESS by PID %d (DKOM / process tampering precursor)" % c[0],
                     "T1014")
    c.detail = "looks up EPROCESS for pid %d" % c[0]
    return STATUS_SUCCESS


@kapi("PsGetCurrentProcess IoGetCurrentProcess", "")
def PsGetCurrentProcess(env, c):
    return 0x58000000


@kapi("ZwQuerySystemInformation NtQuerySystemInformation", "x:Class p:Info x:Len p:Ret")
def ZwQuerySystemInformation(env, c):
    c.category = "discovery"
    if c[0] == 11:
        env.note_rootkit("module-enum", "enumerates loaded kernel modules (SystemModuleInformation): "
                         "locate ntoskrnl base for offset math / SSDT", "T1082")
    return STATUS_SUCCESS


# --------------------------------------------------------- strings / utility
@kapi("RtlInitUnicodeString", "p:DestinationString w:SourceString")
def RtlInitUnicodeString(env, c):
    try:
        s = env.mem.wstring(c[1], 400) if c[1] else ""
        n = len(s.encode("utf-16-le"))
        env.mem._raw_write(c[0], struct.pack("<HHIQ", n, n + 2, 0, c[1]))
    except Exception:
        pass
    return 0


@kapi("RtlCopyUnicodeString RtlInitAnsiString RtlCopyMemory RtlMoveMemory", "p:a p:b x:c")
def _rtl_copy(env, c):
    c.category = "memory"
    if c.name in ("RtlCopyMemory", "RtlMoveMemory"):
        n = c[2]
        if 0 < n <= 0x1000000:
            try:
                env.mem.write(c[0], env.mem.read(c[1], n))
            except Exception:
                pass
    return 0


@kapi("DbgPrint DbgPrintEx KdPrint vDbgPrintEx", "a:Format")
def DbgPrint(env, c):
    c.category = "misc"
    try:
        fmt = env.mem.cstring(c[0] if c.name in ("DbgPrint",) else c[2], 300)
        c.detail = "DbgPrint: %s" % fmt.strip()
    except Exception:
        pass
    return 0


@kapi("MmGetSystemRoutineAddress", "p:SystemRoutineName")
def MmGetSystemRoutineAddress(env, c):
    # the kernel-mode GetProcAddress: resolves an ntoskrnl/hal export by name
    c.category = "module"
    try:
        name = env.mem.wstring(struct.unpack("<Q", env.mem.read(c[0] + 8, 8))[0], 200)
    except Exception:
        name = None
    addr = 0
    if name:
        for m in ("ntoskrnl.exe", "hal.dll"):
            mod = env.modules.get(m)
            if mod and name in mod.exports:
                addr = mod.exports[name]
                break
        if not addr and name:
            mod = env.modules.get("ntoskrnl.exe")
            if mod:
                addr = env.get_proc_address(mod.base, name)
    c.detail = "resolves kernel routine %s -> 0x%X" % (name, addr)
    if name and (name.startswith("Nt") or name in ("KeServiceDescriptorTable",)):
        env.note_rootkit("routine-resolve", "resolves %s dynamically (syscall/SSDT tampering precursor)" % name,
                         "T1014")
    return addr


# --------------------------------------------------------------- bugcheck / misc
@kapi("KeBugCheck KeBugCheckEx", "x:Code")
def KeBugCheck(env, c):
    from ..winenv.env import EmulationStop
    raise EmulationStop("KeBugCheck", "bugcheck 0x%X (the driver crashed the machine)" % c[0])


@kapi("KeDelayExecutionThread", "x:Mode b:Alertable p:Interval")
def KeDelayExecutionThread(env, c):
    c.category = "evasion"
    return 0


@kapi("ExGetPreviousMode PsGetCurrentProcessId KeGetCurrentIrql", "")
def _zero(env, c):
    return 0


# ----------------------------------------------------------------------
# export lists for the fake kernel modules (name -> stdcall-ish arg count;
# x64 ignores the count for cleanup, it is only used for the display arity)
# ----------------------------------------------------------------------

_NTOSKRNL = [
    "ExAllocatePool", "ExAllocatePoolWithTag", "ExAllocatePool2", "ExAllocatePool3", "ExAllocatePoolZero",
    "ExFreePool", "ExFreePoolWithTag", "MmAllocateContiguousMemory", "MmAllocateNonCachedMemory",
    "IoCreateDevice", "IoCreateSymbolicLink", "IoDeleteDevice", "IoDeleteSymbolicLink",
    "IofCompleteRequest", "IoCompleteRequest", "IoGetCurrentProcess",
    "PsSetCreateProcessNotifyRoutine", "PsSetCreateProcessNotifyRoutineEx", "PsSetCreateProcessNotifyRoutineEx2",
    "PsSetCreateThreadNotifyRoutine", "PsSetLoadImageNotifyRoutine", "CmRegisterCallback", "CmRegisterCallbackEx",
    "ObRegisterCallbacks", "PsLookupProcessByProcessId", "PsGetCurrentProcess", "PsGetCurrentProcessId",
    "ZwQuerySystemInformation", "NtQuerySystemInformation", "RtlInitUnicodeString", "RtlCopyUnicodeString",
    "RtlInitAnsiString", "RtlCopyMemory", "RtlMoveMemory", "DbgPrint", "DbgPrintEx", "KdPrint", "vDbgPrintEx",
    "MmGetSystemRoutineAddress", "KeBugCheck", "KeBugCheckEx", "KeDelayExecutionThread", "ExGetPreviousMode",
    "KeGetCurrentIrql", "KeServiceDescriptorTable", "IoCreateSymbolicLink", "KeInitializeSpinLock",
    "KeAcquireSpinLockRaiseToDpc", "KeReleaseSpinLock", "MmMapIoSpace", "MmUnmapIoSpace", "ZwClose",
    "ZwOpenKey", "ZwSetValueKey", "ZwCreateKey",
]
_HAL = ["KeStallExecutionProcessor", "HalGetBusData", "KeQueryPerformanceCounter"]


def _argc(names):
    return {n: len(SPECS.get(n, [("a", "x")])) for n in names}


EXPORTS = {
    "ntoskrnl.exe": _argc(_NTOSKRNL),
    "hal.dll": _argc(_HAL),
}
