"""
System calls: numbers, real-looking ntdll stubs, dispatch, and how the
sample obtained the number.

Stubs
  ntdll's Nt*/Zw* exports point at byte-accurate syscall stubs laid out in
  SSN order with the real stride, so code that reads a stub to learn its
  number (Hell's Gate), walks to a neighbour when the stub is hooked
  (Halo's / Tartarus' Gate), or sorts the Zw* exports by address
  (FreshyCalls / SysWhispers2) finds what it would on Windows:

    x64   4C 8B D1  B8 nn nn 00 00  F6 04 25 08 03 FE 7F 01  75 03  0F 05  C3  CD 2E  C3  (32-byte stride)
    WOW64 B8 nn nn 00 00  BA <Wow64Transition>  FF D2  C2 xx xx  90              (16-byte stride)
    XP    B8 nn nn 00 00  BA 00 03 FE 7F  FF 12  C2 xx xx  90                    (16-byte stride)
    ARM64 svc #nn ; ret                                                          (16-byte stride)

  A normal call into a stub is still intercepted at its first byte and
  handled in Python. Only a `syscall` / `sysenter` / `int 2e` / `svc`
  instruction the sample executes itself, or one inside a stub it entered
  part-way (an indirect syscall), reaches dispatch() here.

Numbers
  0x00-0x62 follow Windows 10/11 x64 (also WOW64), exactly; Windows 7 is the
  same block shifted by 3; XP uses its own small table. Numbers above 0x62
  are assigned in alphabetical order to the remaining modelled Nt functions,
  which is self-consistent (every dynamic resolution technique works) but
  NOT build-accurate: a sample that hard-codes a high number for one
  specific build is flagged as such rather than silently mis-named.

Classification (per executed syscall)
  origin      direct (syscall instruction in the sample) | indirect (inside ntdll)
  resolution  hells_gate | halos_gate | tartarus_gate | sorted_exports | hardcoded | unknown
  edr         whether a simulated user-mode hook on that function was bypassed
"""

import struct

# Windows 10 / 11 x64 (and WOW64) system service numbers 0x00-0x62
WIN10_LOW = """
NtAccessCheck NtWorkerFactoryWorkerReady NtAcceptConnectPort NtMapUserPhysicalPagesScatter
NtWaitForSingleObject NtCallbackReturn NtReadFile NtDeviceIoControlFile NtWriteFile NtRemoveIoCompletion
NtReleaseSemaphore NtReplyWaitReceivePort NtReplyPort NtSetInformationThread NtSetEvent NtClose
NtQueryObject NtQueryInformationFile NtOpenKey NtEnumerateValueKey NtFindAtom NtQueryDefaultLocale
NtQueryKey NtQueryValueKey NtAllocateVirtualMemory NtQueryInformationProcess NtWaitForMultipleObjects32
NtWriteFileGather NtSetInformationProcess NtCreateKey NtFreeVirtualMemory NtImpersonateClientOfPort
NtReleaseMutant NtQueryInformationToken NtRequestWaitReplyPort NtQueryVirtualMemory NtOpenThreadToken
NtQueryInformationThread NtOpenProcess NtSetInformationFile NtMapViewOfSection NtAccessCheckAndAuditAlarm
NtUnmapViewOfSection NtReplyWaitReceivePortEx NtTerminateProcess NtSetEventBoostPriority NtReadFileScatter
NtOpenThreadTokenEx NtOpenProcessTokenEx NtQueryPerformanceCounter NtEnumerateKey NtOpenFile
NtDelayExecution NtQueryDirectoryFile NtQuerySystemInformation NtOpenSection NtQueryTimer NtFsControlFile
NtWriteVirtualMemory NtCloseObjectAuditAlarm NtDuplicateObject NtQueryAttributesFile NtClearEvent
NtReadVirtualMemory NtOpenEvent NtAdjustPrivilegesToken NtDuplicateToken NtContinue
NtQueryDefaultUILanguage NtQueueApcThread NtYieldExecution NtAddAtom NtCreateEvent
NtQueryVolumeInformationFile NtCreateSection NtFlushBuffersFile NtApphelpCacheControl NtCreateProcessEx
NtCreateThread NtIsProcessInJob NtProtectVirtualMemory NtQuerySection NtResumeThread NtTerminateThread
NtReadRequestData NtCreateFile NtQueryEvent NtWriteRequestData NtOpenDirectoryObject
NtAccessCheckByTypeAndAuditAlarm NtQuerySystemTime NtWaitForMultipleObjects NtSetInformationObject
NtCancelIoFile NtTraceEvent NtPowerInformation NtSetValueKey NtCancelTimer NtSetTimer
""".split()
EXACT_MAX = len(WIN10_LOW) - 1          # 0x62

# well-known syscalls above the stable block that loaders use (numbered alphabetically after it)
HIGH_EXTRA = ["NtAlertResumeThread", "NtAllocateVirtualMemoryEx", "NtCreateProcess", "NtCreateThreadEx",
              "NtCreateUserProcess", "NtGetContextThread", "NtLoadDriver", "NtOpenThread", "NtQueueApcThreadEx",
              "NtRaiseException", "NtSetContextThread", "NtSetSystemInformation", "NtSuspendThread", "NtTestAlert",
              "NtUnloadDriver", "NtMapViewOfSectionEx", "NtCreateSectionEx", "NtDeleteValueKey", "NtDeleteKey",
              "NtSuspendProcess", "NtResumeProcess", "NtFlushInstructionCache", "NtQuerySystemEnvironmentValue"]

# Windows XP SP3 (native 32-bit), the functions shellcode of that era used
XP_TABLE = {0x11: "NtAllocateVirtualMemory", 0x19: "NtClose", 0x25: "NtCreateFile", 0x32: "NtCreateSection",
            0x35: "NtCreateThread", 0x3B: "NtDelayExecution", 0x53: "NtFreeVirtualMemory",
            0x55: "NtGetContextThread", 0x6C: "NtMapViewOfSection", 0x7A: "NtOpenProcess",
            0x89: "NtProtectVirtualMemory", 0x9A: "NtQueryInformationProcess", 0xAD: "NtQuerySystemInformation",
            0xB4: "NtQueueApcThread", 0xB7: "NtReadFile", 0xCE: "NtResumeThread", 0xD5: "NtSetContextThread",
            0x101: "NtTerminateProcess", 0x10B: "NtUnmapViewOfSection", 0x112: "NtWriteFile",
            0x115: "NtWriteVirtualMemory"}

# functions an EDR typically hooks in user mode (the "common" preset for --edr-hooks)
COMMON_HOOKS = ["NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtReadVirtualMemory",
                "NtCreateThreadEx", "NtQueueApcThread", "NtQueueApcThreadEx", "NtMapViewOfSection",
                "NtCreateSection", "NtOpenProcess", "NtResumeThread", "NtSetContextThread", "NtUnmapViewOfSection",
                "NtCreateUserProcess", "NtAllocateVirtualMemoryEx"]

STUB_X64 = 32
STUB_X86 = 16
SSN_OFF = {"x64": 4, "x86": 1, "arm64": 0}


import json as _json
import os as _os

_DATA = None


def _load_data():
    """The versioned SSN tables (engine/winenv/syscall_tables.json). Falls back
    to the built-in constants if the file is missing or unreadable."""
    global _DATA
    if _DATA is not None:
        return _DATA
    path = _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), "syscall_tables.json")
    try:
        with open(path) as f:
            _DATA = _json.load(f)
    except Exception:
        _DATA = {"low": list(WIN10_LOW), "high_fallback": list(HIGH_EXTRA),
                 "builds": {"win10": {"low_shift": 0, "high": {}},
                            "win7": {"low_shift": -3, "high": {}},
                            "win11": {"low_shift": 0, "high": {}},
                            "winxp": {"map": {("0x%X" % k): v for k, v in XP_TABLE.items()}}}}
    return _DATA


def build_table(os_name, machine, ntdll_names=(), build=None):
    """Return (ssn->name, authoritative_ssns, meta).

    `authoritative_ssns` is the set of SSNs whose number is build-accurate (the
    stable low block for a known build, plus any name listed in that build's
    'high' map). Numbers outside it are self-consistent but assigned
    alphabetically, so they are flagged rather than trusted. `meta` records the
    build the table came from and whether it is fully authoritative."""
    data = _load_data()
    low_names = data.get("low", list(WIN10_LOW))
    builds = data.get("builds", {})
    binfo = builds.get(os_name, {})
    meta = {"os": os_name, "build": binfo.get("build", build), "fully_authoritative": False,
            "source": "syscall_tables.json" if _DATA else "builtin"}

    if os_name == "winxp" and machine == "x86":
        raw = binfo.get("map") or {("0x%X" % k): v for k, v in XP_TABLE.items()}
        by = {int(k, 16): v for k, v in raw.items()}
        meta["fully_authoritative"] = bool(binfo.get("authoritative"))
        return by, set(by), meta

    shift = binfo.get("low_shift", 0)
    low = low_names[-shift:] if shift < 0 else low_names
    by = {i: n for i, n in enumerate(low)}
    authoritative = set(range(len(low))) if binfo.get("authoritative_low", True) else set()

    high = dict(binfo.get("high", {}))        # authoritative per-build Nt* -> ssn
    used = set(by.values())
    for name, ssn in high.items():
        by[int(ssn)] = name
        authoritative.add(int(ssn))
        used.add(name)
    meta["fully_authoritative"] = bool(high) and not (set(ntdll_names) - used)

    # anything still unresolved gets a self-consistent (NOT build-accurate) number
    extra = set(data.get("high_fallback", HIGH_EXTRA))
    rest = sorted((set(n for n in ntdll_names if n.startswith("Nt")) | extra) - used)
    nxt = len(low_names)
    for n in rest:
        while nxt in by:
            nxt += 1
        by[nxt] = n
        nxt += 1
    return by, authoritative, meta


def table(os_name, machine, ntdll_names=(), build=None):
    """Back-compat: {ssn: name} only."""
    return build_table(os_name, machine, ntdll_names, build)[0]


def exact_limit(os_name):
    return EXACT_MAX - (3 if os_name == "win7" else 0)


def stub_bytes(machine, ssn, argc=0, gate=0):
    if machine == "x64":
        return (b"\x4C\x8B\xD1\xB8" + struct.pack("<I", ssn) + b"\xF6\x04\x25\x08\x03\xFE\x7F\x01\x75\x03\x0F\x05"
                b"\xC3\xCD\x2E\xC3" + b"\x0F\x1F\x84\x00\x00\x00\x00\x00")
    if machine == "arm64":
        return struct.pack("<II", 0xD4000001 | ((ssn & 0xFFFF) << 5), 0xD65F03C0) + b"\x00" * 8
    ret = struct.pack("<H", 4 * argc)
    if gate:                                 # WOW64: call edx -> Wow64Transition
        return b"\xB8" + struct.pack("<I", ssn) + b"\xBA" + struct.pack("<I", gate) + b"\xFF\xD2\xC2" + ret + b"\x90"
    return b"\xB8" + struct.pack("<I", ssn) + b"\xBA\x00\x03\xFE\x7F\xFF\x12\xC2" + ret + b"\x90"


def stub_stride(machine):
    return STUB_X64 if machine == "x64" else STUB_X86


def hook_stub(machine, data, style, target):
    """Overwrite a stub's first bytes the way an EDR's inline hook does."""
    b = bytearray(data)
    if machine == "x64" and style == "after-mov":
        b[3:8] = b"\xE9" + struct.pack("<i", target)       # mov r10,rcx ; jmp hook   (Tartarus' Gate case)
    elif machine in ("x64", "x86"):
        b[0:5] = b"\xE9" + struct.pack("<i", target)       # jmp hook at the entry     (Halo's Gate case)
    return bytes(b)


# ---------------------------------------------------------------------------
# what the sample read (fed by the runners)
# ---------------------------------------------------------------------------

class SyscallWatch(object):
    def __init__(self):
        self.stub_reads = {}          # ssn -> set(offsets in the stub)
        self.read_steps = {}          # ssn -> first step
        self.export_reads = 0         # reads of ntdll's AddressOfFunctions / names array
        self.hooks = {}               # name -> style
        self.seen_by_hook = set()
        self.bypassed = set()
        self.patches = []

    def note(self, env, addr, step):
        lay = getattr(env, "_ntdll_sys", None)
        if lay is None:
            return
        base, rva, stride, count, funcs_lo, funcs_hi = lay
        rel = addr - (base + rva)
        if 0 <= rel < stride * count:
            ssn, off = divmod(rel, stride)
            self.stub_reads.setdefault(ssn, set()).add(off)
            self.read_steps.setdefault(ssn, step)
        elif funcs_lo <= addr < funcs_hi:
            self.export_reads += 1


def ssn_resolution(env, num, sample_bytes=b""):
    """How the sample got syscall number `num`: (code, explanation)."""
    w = env.syswatch
    m = env.sys_machine
    off = SSN_OFF.get(m, 1)
    name = env.sys_by_num.get(num, "syscall 0x%X" % num)
    read_ssn = {s for s, offs in w.stub_reads.items() if any(off <= o < off + 2 for o in offs)}
    hook_probe = {s for s, offs in w.stub_reads.items() if offs & {0, 1, 2, 3}}
    hooked_target = name in w.hooks
    if num in read_ssn:
        return "hells_gate", "read the number from the %s stub in ntdll (Hell's Gate)" % name
    neighbours = sorted(read_ssn - {num}, key=lambda s: abs(s - num))
    if neighbours:
        k = neighbours[0] - num
        probe3 = any(3 in w.stub_reads.get(s, ()) for s in hook_probe) or w.hooks.get(name) == "after-mov"
        tech, who = ("tartarus_gate", "Tartarus' Gate") if probe3 else ("halos_gate", "Halo's Gate")
        return tech, ("derived the number from a neighbouring stub (%s at distance %+d)%s (%s)"
                      % (env.sys_by_num.get(neighbours[0], "?"), k,
                         ", because the target stub is hooked" if hooked_target else "", who))
    if w.export_reads >= 16:
        return "sorted_exports", ("derived the number by sorting ntdll's Zw* exports by address "
                                  "(FreshyCalls / SysWhispers2 style, no stub bytes read)")
    if sample_bytes and (b"\xB8" + struct.pack("<I", num)) in sample_bytes:
        authoritative = num in getattr(env, "sys_authoritative", set())
        build = (getattr(env, "sys_table_meta", {}) or {}).get("build")
        if authoritative:
            tail = "; matches the %s build %s table" % (env.os_name, build) if build else ""
        else:
            tail = ("; ShellTrace's number for this name is not build-accurate (no authoritative "
                    "high-SSN table loaded for %s build %s -- see syscall_tables.json)" % (env.os_name, build))
        return "hardcoded", "hard-coded number in the sample (SysWhispers1 style, build-specific)" + tail
    return "unknown", "the number was computed at run time"
