"""
Python implementations of Windows APIs, as seen by the sample.

Each handler gets (env, call) and returns the value placed in EAX. It can
read arguments (call[i], call.str(i)), touch emulated memory, change the
fake machine's state, and annotate the call:

    call.category  one of process, file, registry, network, memory,
                   injection, evasion, discovery, persistence, privilege,
                   crypto, module, sync, ui, misc
    call.detail    one-line plain-English description
    call.ioc(type, value)   indicators for the report layer

SPECS gives argument names/types for display:
    s auto ANSI/wide string (by the API's A/W suffix)   a ANSI   w wide
    i int   x hex   p pointer   h handle   b bool
"""

import hashlib
import re
import struct

from ..x86.decoder import EAX, ECX, EDX, ESP

M32 = 0xFFFFFFFF
INVALID_HANDLE = 0xFFFFFFFF
CURRENT_PROCESS = 0xFFFFFFFF
CURRENT_THREAD = 0xFFFFFFFE

HANDLERS = {}
SPECS = {}
SYNTHESIZED = set()    # names whose handler was generated/declared, not hand-written
EXEC_PROT = (0x10, 0x20, 0x40, 0x80)
PROT_NAMES = {0x01: "PAGE_NOACCESS", 0x02: "PAGE_READONLY", 0x04: "PAGE_READWRITE",
              0x08: "PAGE_WRITECOPY", 0x10: "PAGE_EXECUTE", 0x20: "PAGE_EXECUTE_READ",
              0x40: "PAGE_EXECUTE_READWRITE", 0x80: "PAGE_EXECUTE_WRITECOPY"}

ANALYSIS_DEVICES = {"\\\\.\\sice": None, "\\\\.\\ntice": None, "\\\\.\\siwvid": None,
                    "\\\\.\\vboxguest": "virtualbox", "\\\\.\\vboxminirdrdn": "virtualbox",
                    "\\\\.\\hgfs": "vmware", "\\\\.\\vmci": "vmware"}


def api(names, spec=""):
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
    if name.startswith(("Nt", "Zw", "Rtl")):
        return 0
    return 1


class Call(object):
    def __init__(self, env, mod, name, args, ret_addr, partial):
        self.env = env
        self.mod = mod
        self.name = name
        self.args = args
        self.ret_addr = ret_addr
        self.partial = partial
        self.wide = name.endswith("W") or name.startswith(("_w", "wcs"))
        self.category = None
        self.detail = ""
        self.iocs = []
        self.notes = []
        self.redirect = None

    def __getitem__(self, i):
        return self.args[i] if i < len(self.args) else 0

    def str(self, i, maxlen=2048):
        p = self[i]
        if not p:
            return None
        return self.env.mem.wstring(p, maxlen) if self.wide else self.env.mem.cstring(p, maxlen)

    def astr(self, i, maxlen=2048):
        p = self[i]
        return self.env.mem.cstring(p, maxlen) if p else None

    def wstr(self, i, maxlen=2048):
        p = self[i]
        return self.env.mem.wstring(p, maxlen) if p else None

    def ioc(self, typ, value):
        if value is None:
            return
        item = {"type": typ, "value": value}
        if item not in self.iocs:
            self.iocs.append(item)

    def formatted_args(self):
        spec = SPECS.get(self.name)
        if spec is None:
            argc = self.mod.argc.get(self.name) if self.mod else None
            n = argc if argc is not None else len(self.args)
            spec = [("arg%d" % (i + 1), "x") for i in range(n)]
        out = []
        mem = self.env.mem
        for i, (name, t) in enumerate(spec):
            v = self[i]
            text = None
            try:
                if t in ("s", "a", "w") and v:
                    wide = (t == "w") or (t == "s" and self.wide)
                    s = mem.wstring(v, 260) if wide else mem.cstring(v, 260)
                    text = '"%s"' % s.replace("\\", "\\\\").replace('"', '\\"')
                elif t == "i":
                    text = str(v - (1 << 32) if v & 0x80000000 else v)
                elif t == "b":
                    text = "TRUE" if v else "FALSE"
            except Exception:
                text = None
            out.append({"name": name, "value": "0x%08X" % v, "text": text})
        return out


# ----------------------------------------------------------------------
# helpers
# ----------------------------------------------------------------------

def _write_str(env, ptr, size_chars, s, wide):
    """Copy s (+NUL) into a caller buffer of size_chars; returns chars written (no NUL)."""
    if not ptr or size_chars == 0:
        return 0
    s = s[:max(size_chars - 1, 0)]
    if wide:
        env.mem.write(ptr, s.encode("utf-16-le") + b"\x00\x00")
    else:
        env.mem.write(ptr, s.encode("latin-1", "replace") + b"\x00")
    return len(s)


def _expand(env, s):
    if not s:
        return s
    out = s
    for k, v in env.p["env_vars"].items():
        out = out.replace("%" + k + "%", v).replace("%" + k.upper() + "%", v)
    return out


def _sockaddr(env, ptr):
    try:
        fam, port_be = struct.unpack("<HH", env.mem.read(ptr, 4))
    except Exception:
        return None, None
    port = ((port_be & 0xFF) << 8) | (port_be >> 8)
    try:
        if fam == 23:                                    # AF_INET6: sockaddr_in6
            import ipaddress
            ip6 = ipaddress.IPv6Address(env.mem.read(ptr + 8, 16))
            return "[%s]" % ip6.compressed, port
        ipb = env.mem.read(ptr + 4, 4)
    except Exception:
        return None, port
    return "%d.%d.%d.%d" % tuple(ipb), port


def _fake_ip(name):
    h = hashlib.sha256(name.lower().encode()).digest()
    return "10.%d.%d.%d" % (h[0], h[1], max(h[2], 1))


def _heap_alloc(env, size, heap=None, zero=True):
    size = max(int(size), 1)
    heap = heap if heap in env.heaps else env.process_heap
    hp = env.heaps[heap]
    size8 = (size + 7) & ~7
    if size8 > 0x40000 or hp["next"] + size8 + 8 > hp["end"]:
        return env.alloc(size, kind="heap", name="heap block", source="HeapAlloc")
    addr = hp["next"] + 8
    env.mem._raw_write(hp["next"], struct.pack("<II", size, 0xABABABAB))
    hp["next"] = addr + size8
    if zero:
        env.mem._raw_write(addr, b"\x00" * size8)
    return addr


def _file_obj(env, path):
    from .env import norm_path
    return env.files.get(norm_path(path))


def _new_file(env, path, data=b""):
    from .env import norm_path
    f = {"path": path, "data": bytearray(data), "by_sample": True}
    env.files[norm_path(path)] = f
    return f


# ----------------------------------------------------------------------
# modules
# ----------------------------------------------------------------------

@api("LoadLibraryA LoadLibraryW", "s:lpLibFileName")
def LoadLibrary(env, c):
    name = c.str(0)
    c.category = "module"
    if not name:
        env.set_last_error(87)
        return 0
    base = env.load_library(name)
    mod = env.module_by_base(base)
    c.detail = "loaded %s at 0x%08X%s" % (mod.display, base, " (unknown DLL, synthesized without exports)" if mod.synthetic else "")
    return base


@api("LoadLibraryExA LoadLibraryExW", "s:lpLibFileName h:hFile x:dwFlags")
def LoadLibraryEx(env, c):
    return LoadLibrary(env, c)


@api("GetModuleHandleA GetModuleHandleW", "s:lpModuleName")
def GetModuleHandle(env, c):
    from .dlls import normalize_dll_name
    c.category = "module"
    name = c.str(0)
    if not name:
        return env.host.base
    n = normalize_dll_name(name)
    if n == env.host.name:
        return env.host.base
    m = env.modules.get(n)
    if not m:
        env.set_last_error(126)
        c.detail = "%s is not loaded" % name
        return 0
    return m.base


@api("GetModuleHandleExA GetModuleHandleExW", "x:dwFlags s:lpModuleName p:phModule")
def GetModuleHandleEx(env, c):
    sub = Call(env, c.mod, c.name.replace("Ex", ""), [c[1]], c.ret_addr, False)
    base = GetModuleHandle(env, sub)
    if c[2]:
        env.mem.w32(c[2], base)
    return 1 if base else 0


@api("GetProcAddress", "h:hModule a:lpProcName")
def GetProcAddress(env, c):
    c.category = "module"
    base, p = c[0], c[1]
    mod = env.module_by_base(base)
    if p < 0x10000:
        name = int(p)
        c.detail = "ordinal %d" % name
    else:
        name = env.mem.cstring(p, 256)
    addr = env.get_proc_address(base, name)
    if not addr:
        env.set_last_error(127)
        return 0
    if mod and isinstance(name, str) and (mod.argc.get(name) is None and not mod.synthetic):
        c.notes.append("%s is not in the emulator's export list; returned a stub with unknown argument count" % name)
    c.detail = "%s!%s -> 0x%08X" % (mod.display if mod else "?", name, addr)
    return addr


@api("FreeLibrary", "h:hLibModule")
def FreeLibrary(env, c):
    c.category = "module"
    return 1


@api("LdrLoadDll", "p:PathToFile x:Flags p:ModuleFileName p:ModuleHandle")
def LdrLoadDll(env, c):
    c.category = "module"
    us = c[2]
    n, _m, buf = struct.unpack("<HHI", env.mem.read(us, 8))
    name = env.mem.read(buf, n).decode("utf-16-le", "replace")
    base = env.load_library(name)
    env.mem.w32(c[3], base)
    c.detail = "loaded %s at 0x%08X" % (name, base)
    return 0


@api("LdrGetProcedureAddress", "h:ModuleHandle p:FunctionName i:Ordinal p:FunctionAddress")
def LdrGetProcedureAddress(env, c):
    c.category = "module"
    if c[1]:
        n, _m, buf = struct.unpack("<HHI", env.mem.read(c[1], 8))
        name = env.mem.read(buf, n).decode("latin-1")
    else:
        name = int(c[2])
    addr = env.get_proc_address(c[0], name)
    if c[3]:
        env.mem.w32(c[3], addr)
    return 0 if addr else 0xC0000139


# ----------------------------------------------------------------------
# memory
# ----------------------------------------------------------------------

def _valloc(env, c, size, prot, base, source, remote_handle=None):
    c.category = "memory"
    if remote_handle is not None and remote_handle != CURRENT_PROCESS:
        h = env.handles.get(remote_handle, {})
        addr = 0x02A00000 + 0x10000 * len(env.injections)
        env.injections.append({"step": env.step_index, "action": "alloc", "target": h.get("name", "?"),
                               "pid": h.get("pid"), "address": "0x%08X" % addr, "size": size,
                               "prot": PROT_NAMES.get(prot, hex(prot))})
        c.category = "injection"
        c.detail = "allocated %d bytes (%s) in %s" % (size, PROT_NAMES.get(prot, hex(prot)), h.get("name", "another process"))
        return addr
    if size == 0:
        env.set_last_error(87)
        return 0
    addr = env.alloc(size, kind="alloc", name=source, prot=prot, source=source, base=base or None)
    c.detail = "allocated %d bytes at 0x%08X (%s)" % (size, addr, PROT_NAMES.get(prot, hex(prot)))
    if prot in EXEC_PROT:
        c.notes.append("executable memory requested up front")
    return addr


@api("VirtualAlloc", "p:lpAddress x:dwSize x:flAllocationType x:flProtect")
def VirtualAlloc(env, c):
    return _valloc(env, c, c[1], c[3], c[0], "VirtualAlloc")


@api("VirtualAllocEx", "h:hProcess p:lpAddress x:dwSize x:flAllocationType x:flProtect")
def VirtualAllocEx(env, c):
    return _valloc(env, c, c[2], c[4], c[1], "VirtualAllocEx", remote_handle=c[0])


@api("NtAllocateVirtualMemory ZwAllocateVirtualMemory",
     "h:ProcessHandle p:BaseAddress x:ZeroBits p:RegionSize x:AllocationType x:Protect")
def NtAllocateVirtualMemory(env, c):
    base = env.mem.u32(c[1]) if c[1] else 0
    size = env.mem.u32(c[3]) if c[3] else 0
    addr = _valloc(env, c, size, c[5], base, c.name, remote_handle=c[0])
    if c[1]:
        env.mem.w32(c[1], addr)
    if c[3]:
        env.mem.w32(c[3], (size + 0xFFF) & ~0xFFF)
    return 0 if addr else 0xC0000017


def _vprotect(env, c, addr, size, prot, old_ptr, remote=None):
    c.category = "memory"
    if remote is not None and remote != CURRENT_PROCESS:
        c.category = "injection"
        c.detail = "changed protection in another process to %s" % PROT_NAMES.get(prot, hex(prot))
        if old_ptr:
            env.mem.w32(old_ptr, 0x04)
        return 1
    a = env.allocation_at(addr)
    old = a["prot"] if a else (0x20 if env.module_at(addr) else 0x04)
    if a:
        a["prot"] = prot
        a["prot_history"].append(prot)
    if old_ptr:
        env.mem.w32(old_ptr, old)
    c.detail = "0x%08X (+%d) %s -> %s" % (addr, size, PROT_NAMES.get(old, hex(old)), PROT_NAMES.get(prot, hex(prot)))
    if prot in EXEC_PROT and old not in EXEC_PROT:
        c.notes.append("memory made executable after being writable: classic unpack-then-run pattern")
    return 1


@api("VirtualProtect", "p:lpAddress x:dwSize x:flNewProtect p:lpflOldProtect")
def VirtualProtect(env, c):
    return _vprotect(env, c, c[0], c[1], c[2], c[3])


@api("VirtualProtectEx", "h:hProcess p:lpAddress x:dwSize x:flNewProtect p:lpflOldProtect")
def VirtualProtectEx(env, c):
    return _vprotect(env, c, c[1], c[2], c[3], c[4], remote=c[0])


@api("NtProtectVirtualMemory ZwProtectVirtualMemory",
     "h:ProcessHandle p:BaseAddress p:RegionSize x:NewProtect p:OldProtect")
def NtProtectVirtualMemory(env, c):
    addr = env.mem.u32(c[1])
    size = env.mem.u32(c[2])
    _vprotect(env, c, addr, size, c[3], c[4], remote=c[0])
    return 0


@api("VirtualFree", "p:lpAddress x:dwSize x:dwFreeType")
def VirtualFree(env, c):
    c.category = "memory"
    return 1


@api("VirtualFreeEx", "h:hProcess p:lpAddress x:dwSize x:dwFreeType")
def VirtualFreeEx(env, c):
    c.category = "memory"
    return 1


@api("VirtualQuery", "p:lpAddress p:lpBuffer x:dwLength")
def VirtualQuery(env, c):
    c.category = "memory"
    addr = c[0]
    r = env.mem.region_at(addr)
    if not r or not c[1]:
        return 0
    a = env.allocation_at(addr)
    prot = a["prot"] if a else (0x20 if r.kind == "image" else 0x04)
    typ = 0x1000000 if r.kind == "image" else 0x20000
    env.mem.write(c[1], struct.pack("<IIIIIII", addr & ~0xFFF, r.base, prot, r.size, 0x1000, prot, typ))
    return 28


@api("HeapCreate", "x:flOptions x:dwInitialSize x:dwMaximumSize")
def HeapCreate(env, c):
    c.category = "memory"
    size = max(c[2], 0x100000)
    base = env.alloc(size, kind="heap", name="private heap", source="HeapCreate",
                     prot=0x40 if c[0] & 0x40000 else 0x04)
    env.heaps[base] = {"next": base + 0x1000, "end": base + size}
    if c[0] & 0x40000:
        c.notes.append("HEAP_CREATE_ENABLE_EXECUTE: executable heap")
    return base


@api("GetProcessHeap", "")
def GetProcessHeap(env, c):
    return env.process_heap


@api("HeapAlloc RtlAllocateHeap", "h:hHeap x:dwFlags x:dwBytes")
def HeapAlloc(env, c):
    c.category = "memory"
    return _heap_alloc(env, c[2], c[0])


@api("HeapReAlloc", "h:hHeap x:dwFlags p:lpMem x:dwBytes")
def HeapReAlloc(env, c):
    new = _heap_alloc(env, c[3], c[0])
    if c[2]:
        try:
            old = env.mem.u32(c[2] - 8)
            env.mem.write(new, env.mem.read(c[2], min(old, c[3])))
        except Exception:
            pass
    return new


@api("HeapFree RtlFreeHeap", "h:hHeap x:dwFlags p:lpMem")
def HeapFree(env, c):
    return 1


@api("LocalAlloc GlobalAlloc", "x:uFlags x:uBytes")
def LocalAlloc(env, c):
    c.category = "memory"
    return _heap_alloc(env, c[1])


@api("LocalFree GlobalFree", "p:hMem")
def LocalFree(env, c):
    return 0


@api("malloc", "x:size")
def malloc(env, c):
    return _heap_alloc(env, c[0])


@api("calloc", "x:num x:size")
def calloc(env, c):
    return _heap_alloc(env, c[0] * c[1])


@api("realloc", "p:ptr x:size")
def realloc(env, c):
    sub = Call(env, c.mod, "HeapReAlloc", [env.process_heap, 0, c[0], c[1]], c.ret_addr, False)
    return HeapReAlloc(env, sub)


@api("free", "p:ptr")
def free(env, c):
    return 0


@api("memcpy memmove", "p:dest p:src x:count")
def memcpy(env, c):
    if c[2]:
        env.mem.write(c[0], env.mem.read(c[1], c[2]))
    return c[0]


@api("RtlMoveMemory", "p:Destination p:Source x:Length")
def RtlMoveMemory(env, c):
    if c[2]:
        env.mem.write(c[0], env.mem.read(c[1], c[2]))
    return 0


@api("memset", "p:dest x:c x:count")
def memset(env, c):
    if c[2]:
        env.mem.write(c[0], bytes([c[1] & 0xFF]) * c[2])
    return c[0]


@api("RtlFillMemory", "p:Destination x:Length x:Fill")
def RtlFillMemory(env, c):
    if c[1]:
        env.mem.write(c[0], bytes([c[2] & 0xFF]) * c[1])
    return 0


@api("RtlZeroMemory", "p:Destination x:Length")
def RtlZeroMemory(env, c):
    if c[1]:
        env.mem.write(c[0], b"\x00" * c[1])
    return 0


@api("memcmp", "p:buf1 p:buf2 x:count")
def memcmp(env, c):
    a = env.mem.read(c[0], c[2])
    b = env.mem.read(c[1], c[2])
    return 0 if a == b else (1 if a > b else M32)


def _write_remote(env, c, handle, addr, buf, size, written_ptr):
    data = env.mem.read(buf, size) if size else b""
    if handle == CURRENT_PROCESS:
        env.mem.write(addr, data)
        c.category = "memory"
        c.detail = "wrote %d bytes into own memory at 0x%08X" % (size, addr)
    else:
        h = env.handles.get(handle, {})
        sha = hashlib.sha256(data).hexdigest()
        env.injections.append({"step": env.step_index, "action": "write", "target": h.get("name", "?"),
                               "pid": h.get("pid"), "address": "0x%08X" % addr, "size": size,
                               "sha256": sha, "preview_hex": data[:64].hex()})
        env.injection_payloads.append({"target": h.get("name", "?"), "address": "0x%08X" % addr,
                                       "addr": addr, "data": data})
        c.category = "injection"
        c.detail = "wrote %d bytes into %s at 0x%08X" % (size, h.get("name", "another process"), addr)
        c.ioc("injected_payload_sha256", sha)
    if written_ptr:
        env.mem.w32(written_ptr, size)


@api("WriteProcessMemory", "h:hProcess p:lpBaseAddress p:lpBuffer x:nSize p:lpNumberOfBytesWritten")
def WriteProcessMemory(env, c):
    _write_remote(env, c, c[0], c[1], c[2], c[3], c[4])
    return 1


@api("NtWriteVirtualMemory ZwWriteVirtualMemory",
     "h:ProcessHandle p:BaseAddress p:Buffer x:NumberOfBytesToWrite p:NumberOfBytesWritten")
def NtWriteVirtualMemory(env, c):
    _write_remote(env, c, c[0], c[1], c[2], c[3], c[4])
    return 0


@api("ReadProcessMemory", "h:hProcess p:lpBaseAddress p:lpBuffer x:nSize p:lpNumberOfBytesRead")
def ReadProcessMemory(env, c):
    c.category = "discovery"
    if c[0] == CURRENT_PROCESS:
        env.mem.write(c[2], env.mem.read(c[1], c[3]))
    if c[4]:
        env.mem.w32(c[4], c[3])
    return 1


# ----------------------------------------------------------------------
# processes and threads
# ----------------------------------------------------------------------

def _spawn(env, c, cmdline, method, app=None, flags=0, si=0, pi=0):
    c.category = "process"
    pid = 4200 + 4 * len(env.processes)
    proc = {"step": env.step_index, "method": method, "command_line": cmdline, "application": app,
            "pid": pid, "suspended": bool(flags & 0x4)}
    redirect = None
    if si:
        try:
            dwflags = env.mem.u32(si + 0x2C)
            if dwflags & 0x100:
                hin, hout, herr = struct.unpack("<III", env.mem.read(si + 0x38, 12))
                for hh in (hin, hout, herr):
                    s = env.sockets.get(hh)
                    if s is not None:
                        redirect = s.get("remote") or s.get("bound")
                proc["std_handles"] = ["0x%X" % hin, "0x%X" % hout, "0x%X" % herr]
        except Exception:
            pass
    if redirect:
        proc["io_redirected_to_socket"] = redirect
        c.notes.append("process stdin/stdout/stderr wired to a socket (%s): remote shell" % redirect)
    env.processes.append(proc)
    hp = env.new_handle("process", name=(app or cmdline or "?").split("\\")[-1], pid=pid)
    ht = env.new_handle("thread", pid=pid)
    if pi:
        env.mem.write(pi, struct.pack("<IIII", hp, ht, pid, pid + 4))
    c.ioc("command_line", cmdline or app)
    c.detail = "%s: %s%s" % (method, cmdline or app, " (suspended)" if proc["suspended"] else "")
    if proc["suspended"]:
        c.notes.append("child created suspended: often the first step of process hollowing")
    return hp


@api("WinExec", "a:lpCmdLine i:uCmdShow")
def WinExec(env, c):
    _spawn(env, c, c.astr(0), "WinExec")
    return 33


@api("CreateProcessA CreateProcessW",
     "s:lpApplicationName s:lpCommandLine p:lpProcessAttributes p:lpThreadAttributes b:bInheritHandles "
     "x:dwCreationFlags p:lpEnvironment s:lpCurrentDirectory p:lpStartupInfo p:lpProcessInformation")
def CreateProcess(env, c):
    _spawn(env, c, c.str(1), c.name, app=c.str(0), flags=c[5], si=c[8], pi=c[9])
    return 1


@api("ShellExecuteA ShellExecuteW", "h:hwnd s:lpOperation s:lpFile s:lpParameters s:lpDirectory i:nShowCmd")
def ShellExecute(env, c):
    f = c.str(2) or ""
    params = c.str(3)
    _spawn(env, c, f + (" " + params if params else ""), c.name + "(%s)" % (c.str(1) or "open"))
    if f.lower().startswith(("http://", "https://")):
        c.ioc("url", f)
    return 42


@api("ShellExecuteExA ShellExecuteExW", "p:pExecInfo")
def ShellExecuteEx(env, c):
    info = c[0]
    verb_p, file_p, params_p = struct.unpack("<III", env.mem.read(info + 0x0C, 12))
    rd = env.mem.wstring if c.wide else env.mem.cstring
    f = rd(file_p) if file_p else ""
    p = rd(params_p) if params_p else ""
    _spawn(env, c, f + (" " + p if p else ""), c.name + "(%s)" % (rd(verb_p) if verb_p else "open"))
    return 1


@api("system _wsystem", "s:command")
def system(env, c):
    _spawn(env, c, c.str(0), c.name)
    return 0


@api("ExitProcess RtlExitUserProcess", "x:uExitCode")
def ExitProcess(env, c):
    from .env import EmulationStop
    c.category = "process"
    c.detail = "process exit (code %d)" % c[0]
    raise EmulationStop("ExitProcess", "exit code %d" % c[0])


@api("exit _exit", "i:status")
def exit_(env, c):
    return ExitProcess(env, c)


@api("ExitThread RtlExitUserThread", "x:dwExitCode")
def ExitThread(env, c):
    c.category = "process"
    c.detail = "thread exit (code %d)" % c[0]
    env._next_thread_or_stop("ExitThread (code %d)" % c[0])
    c.redirect = True
    return 0


@api("TerminateProcess NtTerminateProcess", "h:hProcess x:uExitCode")
def TerminateProcess(env, c):
    from .env import EmulationStop
    c.category = "process"
    if c[0] in (CURRENT_PROCESS, 0):
        c.detail = "terminates itself"
        raise EmulationStop("TerminateProcess", "exit code %d" % c[1])
    h = env.handles.get(c[0], {})
    c.detail = "terminates %s" % h.get("name", "a process")
    return 1 if c.name == "TerminateProcess" else 0


def _queue_thread(env, c, start, param, process=CURRENT_PROCESS, suspended=False):
    if process not in (CURRENT_PROCESS, 0):
        h = env.handles.get(process, {})
        env.injections.append({"step": env.step_index, "action": "remote_thread", "target": h.get("name", "?"),
                               "pid": h.get("pid"), "start": "0x%08X" % start})
        c.category = "injection"
        c.detail = "starts a thread in %s at 0x%08X" % (h.get("name", "another process"), start)
        return env.new_handle("thread", remote=True)
    c.category = "process"
    env.pending_threads.append({"start": start, "param": param})
    env.thread_count += 1
    c.detail = "new thread at 0x%08X (runs after the current thread ends)" % start
    return env.new_handle("thread", start=start)


@api("CreateThread", "p:lpThreadAttributes x:dwStackSize p:lpStartAddress p:lpParameter x:dwCreationFlags p:lpThreadId")
def CreateThread(env, c):
    h = _queue_thread(env, c, c[2], c[3])
    if c[5]:
        env.mem.w32(c[5], 0x2000 + 4 * env.thread_count)
    return h


@api("CreateRemoteThread", "h:hProcess p:lpThreadAttributes x:dwStackSize p:lpStartAddress p:lpParameter x:dwCreationFlags p:lpThreadId")
def CreateRemoteThread(env, c):
    return _queue_thread(env, c, c[3], c[4], process=c[0])


@api("CreateRemoteThreadEx", "h:hProcess p:lpThreadAttributes x:dwStackSize p:lpStartAddress p:lpParameter x:dwCreationFlags p:lpAttributeList p:lpThreadId")
def CreateRemoteThreadEx(env, c):
    return _queue_thread(env, c, c[3], c[4], process=c[0])


@api("NtCreateThreadEx ZwCreateThreadEx",
     "p:ThreadHandle x:DesiredAccess p:ObjectAttributes h:ProcessHandle p:StartRoutine p:Argument x:CreateFlags "
     "x:ZeroBits x:StackSize x:MaximumStackSize p:AttributeList")
def NtCreateThreadEx(env, c):
    h = _queue_thread(env, c, c[4], c[5], process=c[3])
    if c[0]:
        env.mem.w32(c[0], h)
    return 0


@api("RtlCreateUserThread",
     "h:Process p:SecurityDescriptor b:CreateSuspended x:StackZeroBits p:StackReserved p:StackCommit "
     "p:StartAddress p:StartParameter p:ThreadHandle p:ClientId")
def RtlCreateUserThread(env, c):
    h = _queue_thread(env, c, c[6], c[7], process=c[0])
    if c[8]:
        env.mem.w32(c[8], h)
    return 0


@api("_beginthreadex", "p:security x:stack_size p:start_address p:arglist x:initflag p:thrdaddr")
def beginthreadex(env, c):
    return _queue_thread(env, c, c[2], c[3])


@api("QueueUserAPC", "p:pfnAPC h:hThread x:dwData")
def QueueUserAPC(env, c):
    h = env.handles.get(c[1], {})
    c.category = "injection"
    env.injections.append({"step": env.step_index, "action": "apc", "target": h.get("pid"), "start": "0x%08X" % c[0]})
    c.detail = "queues APC at 0x%08X" % c[0]
    return 1


@api("NtQueueApcThread", "h:ThreadHandle p:ApcRoutine p:ApcArgument1 p:ApcArgument2 p:ApcArgument3")
def NtQueueApcThread(env, c):
    c.category = "injection"
    env.injections.append({"step": env.step_index, "action": "apc", "start": "0x%08X" % c[1]})
    c.detail = "queues APC at 0x%08X" % c[1]
    return 0


@api("SetThreadContext NtSetContextThread", "h:hThread p:lpContext")
def SetThreadContext(env, c):
    c.category = "injection"
    try:
        eip = env.mem.u32(c[1] + 0xB8)
        eax = env.mem.u32(c[1] + 0xB0)
    except Exception:
        eip = eax = 0
    env.injections.append({"step": env.step_index, "action": "set_context", "eip": "0x%08X" % eip,
                           "eax": "0x%08X" % eax})
    c.detail = "rewrites a thread's context (EIP=0x%08X, EAX=0x%08X): process hollowing pattern" % (eip, eax)
    return 1 if c.name == "SetThreadContext" else 0


@api("GetThreadContext NtGetContextThread", "h:hThread p:lpContext")
def GetThreadContext(env, c):
    c.category = "injection"
    return 1 if c.name == "GetThreadContext" else 0


@api("NtUnmapViewOfSection ZwUnmapViewOfSection", "h:ProcessHandle p:BaseAddress")
def NtUnmapViewOfSection(env, c):
    c.category = "injection"
    c.detail = "unmaps the image of another process: process hollowing pattern"
    env.injections.append({"step": env.step_index, "action": "unmap", "address": "0x%08X" % c[1]})
    return 0


@api("ResumeThread", "h:hThread")
def ResumeThread(env, c):
    c.category = "process"
    return 1


@api("SuspendThread", "h:hThread")
def SuspendThread(env, c):
    return 0


@api("OpenProcess", "x:dwDesiredAccess b:bInheritHandle i:dwProcessId")
def OpenProcess(env, c):
    c.category = "injection" if c[0] & 0x0038 else "discovery"
    names = env.p["processes"]
    pid = c[2]
    name = names[(pid // 4) % len(names)] if pid else "?"
    c.detail = "opens pid %d (%s) with access 0x%X" % (pid, name, c[0])
    return env.new_handle("process", pid=pid, name=name)


@api("GetCurrentProcess", "")
def GetCurrentProcess(env, c):
    return CURRENT_PROCESS


@api("GetCurrentThread", "")
def GetCurrentThread(env, c):
    return CURRENT_THREAD


@api("GetCurrentProcessId", "")
def GetCurrentProcessId(env, c):
    return 0x1A2C


@api("GetCurrentThreadId", "")
def GetCurrentThreadId(env, c):
    return 0x1B40


@api("WaitForSingleObject", "h:hHandle i:dwMilliseconds")
def WaitForSingleObject(env, c):
    return 0


@api("WaitForSingleObjectEx", "h:hHandle i:dwMilliseconds b:bAlertable")
def WaitForSingleObjectEx(env, c):
    return 0


# ----------------------------------------------------------------------
# anti-analysis surface
# ----------------------------------------------------------------------

@api("IsDebuggerPresent", "")
def IsDebuggerPresent(env, c):
    from .env import PEB_ADDR
    c.category = "evasion"
    v = env.mem.u8(PEB_ADDR + 2)
    c.detail = "debugger check -> %s" % ("present" if v else "not present")
    return 1 if v else 0


@api("CheckRemoteDebuggerPresent", "h:hProcess p:pbDebuggerPresent")
def CheckRemoteDebuggerPresent(env, c):
    c.category = "evasion"
    if c[1]:
        env.mem.w32(c[1], 1 if env.p["debugger"] else 0)
    c.detail = "debugger check -> %s" % ("present" if env.p["debugger"] else "not present")
    return 1


@api("NtQueryInformationProcess ZwQueryInformationProcess",
     "h:ProcessHandle i:ProcessInformationClass p:ProcessInformation x:ProcessInformationLength p:ReturnLength")
def NtQueryInformationProcess(env, c):
    from .env import PEB_ADDR
    cls = c[1]
    dbg = env.p["debugger"]
    c.category = "discovery"
    names = {0: "ProcessBasicInformation", 7: "ProcessDebugPort", 0x1E: "ProcessDebugObjectHandle",
             0x1F: "ProcessDebugFlags", 0x1A: "ProcessWow64Information", 0x1B: "ProcessImageFileName"}
    c.detail = names.get(cls, "class %d" % cls)
    out = c[2]
    if cls == 7:
        c.category = "evasion"
        env.mem.w32(out, M32 if dbg else 0)
    elif cls == 0x1F:
        c.category = "evasion"
        env.mem.w32(out, 0 if dbg else 1)
    elif cls == 0x1E:
        c.category = "evasion"
        if not dbg:
            env.mem.w32(out, 0)
            return 0xC0000353
        env.mem.w32(out, 0x88)
    elif cls == 0:
        env.mem.write(out, struct.pack("<IIIIII", 0, PEB_ADDR, 1, 8, 0x1A2C, 0x0F80))
    elif cls == 0x1A:
        env.mem.w32(out, 0x7EFDE000 if env.os["wow64"] else 0)
    if c[4]:
        env.mem.w32(c[4], 4)
    return 0


@api("NtSetInformationThread ZwSetInformationThread",
     "h:ThreadHandle i:ThreadInformationClass p:ThreadInformation x:ThreadInformationLength")
def NtSetInformationThread(env, c):
    if c[1] == 0x11:
        c.category = "evasion"
        c.detail = "ThreadHideFromDebugger: detaches the thread from any debugger"
    return 0


@api("OutputDebugStringA OutputDebugStringW", "s:lpOutputString")
def OutputDebugString(env, c):
    c.category = "evasion"
    c.detail = "debug output: %r" % (c.str(0),)
    return 0


@api("DebugBreak DbgBreakPoint", "")
def DebugBreak(env, c):
    c.category = "evasion"
    c.notes.append("explicit breakpoint request")
    return 0


@api("GetTickCount", "")
def GetTickCount(env, c):
    c.category = "evasion"
    return env.tick_ms() & M32


@api("GetTickCount64", "")
def GetTickCount64(env, c):
    c.category = "evasion"
    t = env.tick_ms()
    env.cpu.regs[EDX] = (t >> 32) & M32
    return t & M32


@api("QueryPerformanceCounter", "p:lpPerformanceCount")
def QueryPerformanceCounter(env, c):
    c.category = "evasion"
    v = (env.cpu.tsc // 300) & ((1 << 64) - 1)
    env.mem.write(c[0], struct.pack("<Q", v))
    return 1


@api("QueryPerformanceFrequency", "p:lpFrequency")
def QueryPerformanceFrequency(env, c):
    env.mem.write(c[0], struct.pack("<Q", 10000000))
    return 1


def _sleep(env, c, ms):
    c.category = "evasion"
    if ms == M32:
        c.detail = "sleeps forever (INFINITE)"
        ms = 0
    else:
        c.detail = "sleeps %d ms (time fast-forwarded)" % ms
    if ms >= 60000:
        c.notes.append("long sleep: common sandbox-timeout evasion")
    env.advance_time(ms)


@api("Sleep", "i:dwMilliseconds")
def Sleep(env, c):
    _sleep(env, c, c[0])
    return 0


@api("SleepEx", "i:dwMilliseconds b:bAlertable")
def SleepEx(env, c):
    _sleep(env, c, c[0])
    return 0


@api("NtDelayExecution ZwDelayExecution", "b:Alertable p:DelayInterval")
def NtDelayExecution(env, c):
    v = struct.unpack("<q", env.mem.read(c[1], 8))[0]
    ms = (-v) // 10000 if v < 0 else 0
    _sleep(env, c, ms)
    return 0


def _sysinfo(env, ptr):
    env.mem.write(ptr, struct.pack("<HHIIIIIIIHH", 0, 0, 0x1000, 0x10000, 0x7FFEFFFF,
                                   (1 << env.p["cpu_count"]) - 1, env.p["cpu_count"], 586, 0x10000, 6, 0x9E0D))


@api("GetSystemInfo GetNativeSystemInfo", "p:lpSystemInfo")
def GetSystemInfo(env, c):
    c.category = "discovery"
    _sysinfo(env, c[0])
    c.detail = "%d processors" % env.p["cpu_count"]
    if env.p["cpu_count"] < 2:
        c.notes.append("single CPU is a common sandbox tell")
    return 0


@api("GlobalMemoryStatusEx", "p:lpBuffer")
def GlobalMemoryStatusEx(env, c):
    c.category = "discovery"
    total = env.p["ram_mb"] * 1024 * 1024
    env.mem.write(c[0], struct.pack("<IIQQQQQQQ", 64, 35, total, total // 2, total * 2, total, 0x7FFE0000,
                                    0x7F000000, 0))
    c.detail = "%d MB RAM" % env.p["ram_mb"]
    return 1


@api("GetDiskFreeSpaceExA GetDiskFreeSpaceExW", "s:lpDirectoryName p:lpFreeBytesAvailable p:lpTotalNumberOfBytes p:lpTotalNumberOfFreeBytes")
def GetDiskFreeSpaceEx(env, c):
    c.category = "discovery"
    total = env.p["disk_gb"] * 1024 ** 3
    for i, v in ((1, total // 3), (2, total), (3, total // 3)):
        if c[i]:
            env.mem.write(c[i], struct.pack("<Q", v))
    c.detail = "%d GB disk" % env.p["disk_gb"]
    return 1


@api("GetCursorPos", "p:lpPoint")
def GetCursorPos(env, c):
    c.category = "evasion"
    t = env.tick_ms()
    env.mem.write(c[0], struct.pack("<ii", 400 + (t // 7) % 900, 300 + (t // 11) % 500))
    return 1


@api("GetSystemMetrics", "i:nIndex")
def GetSystemMetrics(env, c):
    c.category = "discovery"
    w, h = env.p["screen"]
    return {0: w, 1: h, 80: 1}.get(c[0], 0)


@api("GetLastInputInfo", "p:plii")
def GetLastInputInfo(env, c):
    c.category = "evasion"
    env.mem.w32(c[0] + 4, (env.tick_ms() - 1500) & M32)
    return 1


@api("FindWindowA FindWindowW", "s:lpClassName s:lpWindowName")
def FindWindow(env, c):
    c.category = "evasion"
    c.detail = "looks for window class=%r title=%r" % (c.str(0), c.str(1))
    return 0


@api("GetForegroundWindow", "")
def GetForegroundWindow(env, c):
    return 0x000301A4


@api("CreateToolhelp32Snapshot", "x:dwFlags i:th32ProcessID")
def CreateToolhelp32Snapshot(env, c):
    c.category = "discovery"
    c.detail = "process snapshot"
    return env.new_handle("snapshot", procs=list(env.p["processes"]), idx=0)


def _proc_entry(env, c, first):
    h = env.handles.get(c[0])
    if not h or h["type"] != "snapshot":
        return 0
    if first:
        h["idx"] = 0
    if h["idx"] >= len(h["procs"]):
        env.set_last_error(18)
        return 0
    name = h["procs"][h["idx"]]
    pid = 4 * (h["idx"] + 1)
    h["idx"] += 1
    c.category = "discovery"
    c.detail = "process list -> %s" % name
    pe = c[1]
    env.mem.write(pe + 4, struct.pack("<IIIIIIII", 0, pid, 0, 0, 1, 4, 8, 0))
    if c.wide:
        env.mem.write(pe + 0x24, name.encode("utf-16-le") + b"\x00\x00")
    else:
        env.mem.write(pe + 0x24, name.encode() + b"\x00")
    return 1


@api("Process32First Process32FirstW", "h:hSnapshot p:lppe")
def Process32First(env, c):
    return _proc_entry(env, c, True)


@api("Process32Next Process32NextW", "h:hSnapshot p:lppe")
def Process32Next(env, c):
    return _proc_entry(env, c, False)


@api("GetVersion", "")
def GetVersion(env, c):
    c.category = "discovery"
    mj, mn, b = env.os["getversionex"]
    return (b << 16) | (mn << 8) | mj


def _osversioninfo(env, ptr, wide, real=False):
    mj, mn, b = (env.os["major"], env.os["minor"], env.os["build"]) if real else env.os["getversionex"]
    env.mem.write(ptr + 4, struct.pack("<IIII", mj, mn, b, 2))
    csd = env.os["csd"]
    if wide:
        env.mem.write(ptr + 20, csd.encode("utf-16-le") + b"\x00\x00")
    else:
        env.mem.write(ptr + 20, csd.encode() + b"\x00")
    return mj, mn, b


@api("GetVersionExA GetVersionExW", "p:lpVersionInformation")
def GetVersionEx(env, c):
    c.category = "discovery"
    mj, mn, b = _osversioninfo(env, c[0], c.wide)
    c.detail = "reports Windows %d.%d build %d" % (mj, mn, b)
    if (mj, mn) != (env.os["major"], env.os["minor"]):
        c.notes.append("GetVersionEx is compatibility-shimmed on Windows 8.1+; the real version is %d.%d" %
                       (env.os["major"], env.os["minor"]))
    return 1


@api("RtlGetVersion", "p:lpVersionInformation")
def RtlGetVersion(env, c):
    c.category = "discovery"
    mj, mn, b = _osversioninfo(env, c[0], True, real=True)
    c.detail = "reports Windows %d.%d build %d" % (mj, mn, b)
    return 0


@api("IsWow64Process", "h:hProcess p:Wow64Process")
def IsWow64Process(env, c):
    c.category = "discovery"
    env.mem.w32(c[1], 1 if env.os["wow64"] else 0)
    return 1


@api("GetUserNameA GetUserNameW", "p:lpBuffer p:pcbBuffer")
def GetUserName(env, c):
    c.category = "discovery"
    size = env.mem.u32(c[1])
    n = _write_str(env, c[0], size, env.p["user_name"], c.wide)
    env.mem.w32(c[1], n + 1)
    c.detail = "-> %s" % env.p["user_name"]
    return 1


@api("GetComputerNameA GetComputerNameW", "p:lpBuffer p:nSize")
def GetComputerName(env, c):
    c.category = "discovery"
    size = env.mem.u32(c[1])
    n = _write_str(env, c[0], size, env.p["computer_name"], c.wide)
    env.mem.w32(c[1], n)
    c.detail = "-> %s" % env.p["computer_name"]
    return 1


@api("GetComputerNameExA", "i:NameType p:lpBuffer p:nSize")
def GetComputerNameExA(env, c):
    c.category = "discovery"
    size = env.mem.u32(c[2])
    n = _write_str(env, c[1], size, env.p["computer_name"], False)
    env.mem.w32(c[2], n)
    return 1


@api("AddVectoredExceptionHandler RtlAddVectoredExceptionHandler", "x:First p:Handler")
def AddVectoredExceptionHandler(env, c):
    c.category = "evasion"
    if c[0]:
        env.veh.insert(0, c[1])
    else:
        env.veh.append(c[1])
    c.detail = "registers exception handler 0x%08X" % c[1]
    return 0x00A00000 + len(env.veh)


@api("RemoveVectoredExceptionHandler", "h:Handle")
def RemoveVectoredExceptionHandler(env, c):
    idx = c[0] - 0x00A00001
    if 0 <= idx < len(env.veh):
        env.veh.pop(idx)
    return 1


@api("SetUnhandledExceptionFilter", "p:lpTopLevelExceptionFilter")
def SetUnhandledExceptionFilter(env, c):
    c.category = "evasion"
    old = env.unhandled_filter
    env.unhandled_filter = c[0]
    c.detail = "top-level exception filter -> 0x%08X (only runs when no debugger is attached)" % c[0]
    return old


@api("RaiseException", "x:dwExceptionCode x:dwExceptionFlags i:nNumberOfArguments p:lpArguments")
def RaiseException(env, c):
    c.category = "evasion"
    c.detail = "raises exception 0x%08X" % c[0]
    n = min(c[2], 15)
    params = []
    if c[3] and n:
        w = 8 if getattr(env, "machine", "x86") != "x86" else 4
        params = [int.from_bytes(env.mem.read(c[3] + w * i, w), "little") for i in range(n)]
    c.redirect = True
    _raise_from_call(env, c, c[0], c[1], params)
    return env.cpu.regs[0]


def _raise_from_call(env, c, code, flags, params):
    """Dispatch a software exception whose context is the caller's, right after
    the call returns (what RtlRaiseException captures)."""
    m = getattr(env, "machine", "x86")
    if m == "x86":
        esp = env.cpu.regs[ESP]
        env.raise_software(code, flags, params, env.mem.u32(esp), esp + 4 + 4 * len(SPECS.get(c.name, [])))
    elif m == "arm64":
        env.raise_software(code, flags, params, env.cpu.regs[30], env.cpu.regs[31])
    else:
        sp = env.cpu.regs[4]
        env.raise_software(code, flags, params, env.cpu.read_ptr(sp), sp + 8)


@api("RtlAddFunctionTable", "p:FunctionTable x:EntryCount p:BaseAddress")
def RtlAddFunctionTable(env, c):
    c.category = "evasion"
    if not hasattr(env, "func_tables"):
        env.func_tables = []
    env.func_tables.insert(0, {"table": c[0], "count": c[1], "base": c[2]})
    c.detail = "registers %d unwind/exception entries for code at 0x%X (run-time SEH)" % (c[1], c[2])
    return 1


@api("RtlDeleteFunctionTable", "p:FunctionTable")
def RtlDeleteFunctionTable(env, c):
    tabs = getattr(env, "func_tables", [])
    env.func_tables = [t for t in tabs if t["table"] != c[0]]
    return 1 if len(env.func_tables) != len(tabs) else 0


@api("__C_specific_handler", "p:ExceptionRecord p:EstablisherFrame p:ContextRecord p:DispatcherContext")
def C_specific_handler(env, c):
    from ..win64 import seh64
    return seh64.c_specific_handler(env, c)


@api("RtlCaptureContext", "p:ContextRecord")
def RtlCaptureContext(env, c):
    c.category = "misc"
    m = getattr(env, "machine", "x86")
    if m == "x86":
        esp = env.cpu.regs[ESP]
        env.capture_context(c[0], env.mem.u32(esp), esp + 8)
    elif m == "arm64":
        env.capture_context(c[0], env.cpu.regs[30], env.cpu.regs[31])
    else:
        sp = env.cpu.regs[4]
        env.capture_context(c[0], env.cpu.read_ptr(sp), sp + 8)
    c.detail = "captures the caller's register context"
    return 0


@api("NtContinue ZwContinue RtlRestoreContext", "p:ContextRecord x:arg2")
def NtContinue(env, c):
    c.category = "evasion"
    env._restore_context(c[0])
    c.redirect = True
    pc = env.cpu.pc if hasattr(env.cpu, "pc") else env.cpu.eip
    c.detail = "loads a whole register context: execution continues at 0x%X" % pc
    c.notes.append("NtContinue/RtlRestoreContext transfers control without a call/jmp (used by sleep "
                   "obfuscation and loaders to hide the real entry)")
    return env.cpu.regs[0]


# ----------------------------------------------------------------------
# files
# ----------------------------------------------------------------------

@api("CreateFileA CreateFileW", "s:lpFileName x:dwDesiredAccess x:dwShareMode p:lpSecurityAttributes "
     "i:dwCreationDisposition x:dwFlagsAndAttributes h:hTemplateFile")
def CreateFile(env, c):
    path = _expand(env, c.str(0) or "")
    c.category = "file"
    disp = c[4]
    lp = path.lower()
    if lp.startswith("\\\\.\\") and not lp.startswith("\\\\.\\pipe\\"):
        c.category = "evasion"
        vm = ANALYSIS_DEVICES.get(lp, "absent")
        present = vm is not None and vm != "absent" and vm == env.p["vm"]
        c.detail = "opens device %s -> %s" % (path, "present" if present else "not found")
        if lp in ANALYSIS_DEVICES:
            c.notes.append("probe for an analysis tool or VM driver")
        if not present:
            env.set_last_error(2)
            return INVALID_HANDLE
        return env.new_handle("device", path=path)
    if lp.startswith("\\\\.\\pipe\\"):
        c.ioc("named_pipe", path)
        c.detail = "opens named pipe %s" % path
        return env.new_handle("pipe", path=path)
    f = _file_obj(env, path)
    exists = f is not None and not f.get("deleted")
    if disp == 3 and not exists:  # OPEN_EXISTING
        env.set_last_error(2)
        c.detail = "open %s -> not found" % path
        return INVALID_HANDLE
    if disp == 1 and exists:      # CREATE_NEW
        env.set_last_error(80)
        return INVALID_HANDLE
    if disp == 5 and not exists:
        env.set_last_error(2)
        return INVALID_HANDLE
    if not exists:
        f = _new_file(env, path)
        c.detail = "creates %s" % path
    elif disp in (2, 5):
        f["data"] = bytearray()
        f["by_sample"] = True
        f["deleted"] = False
        c.detail = "overwrites %s" % path
    else:
        c.detail = "opens %s" % path
    env.set_last_error(183 if exists and disp in (2, 4) else 0)
    if c[1] & 0x40000000 or disp in (1, 2, 4, 5):
        c.ioc("file_path", path)
    return env.new_handle("file", path=path, pos=0, obj=f)


def _handle_write(env, c, h, data):
    obj = env.handles.get(h)
    if obj is None:
        return False
    t = obj["type"]
    if t == "file":
        f = obj["obj"]
        pos = obj["pos"]
        buf = f["data"]
        if pos > len(buf):
            buf.extend(b"\x00" * (pos - len(buf)))
        buf[pos:pos + len(data)] = data
        obj["pos"] = pos + len(data)
        f["by_sample"] = True
        c.category = "file"
        c.detail = "writes %d bytes to %s" % (len(data), obj["path"])
        return True
    if t == "socket":
        s = env.sockets[h]
        s["sent"] += data
        c.category = "network"
        c.detail = "sends %d bytes to %s" % (len(data), s.get("remote"))
        return True
    if t in ("console", "pipe"):
        c.category = "misc"
        c.detail = "writes %r" % data[:80]
        return True
    return False


@api("WriteFile", "h:hFile p:lpBuffer x:nNumberOfBytesToWrite p:lpNumberOfBytesWritten p:lpOverlapped")
def WriteFile(env, c):
    data = env.mem.read(c[1], c[2]) if c[2] else b""
    ok = _handle_write(env, c, c[0], data)
    if c[3]:
        env.mem.w32(c[3], len(data) if ok else 0)
    return 1 if ok else 0


@api("ReadFile", "h:hFile p:lpBuffer x:nNumberOfBytesToRead p:lpNumberOfBytesRead p:lpOverlapped")
def ReadFile(env, c):
    obj = env.handles.get(c[0])
    n = 0
    if obj and obj["type"] == "file":
        f = obj["obj"]
        chunk = bytes(f["data"][obj["pos"]:obj["pos"] + c[2]])
        env.mem.write(c[1], chunk) if chunk else None
        obj["pos"] += len(chunk)
        n = len(chunk)
        c.category = "file"
        c.detail = "reads %d bytes from %s" % (n, obj["path"])
    elif obj and obj["type"] == "socket":
        recv_into(env, c, c[0], c[1], c[2], c[3])
        return 1
    if c[3]:
        env.mem.w32(c[3], n)
    return 1 if obj else 0


@api("CloseHandle NtClose ZwClose", "h:hObject")
def CloseHandle(env, c):
    return 1 if c.name == "CloseHandle" else 0


@api("DeleteFileA DeleteFileW", "s:lpFileName")
def DeleteFile(env, c):
    path = _expand(env, c.str(0) or "")
    c.category = "file"
    f = _file_obj(env, path)
    c.ioc("file_path", path)
    if f is None:
        env.set_last_error(2)
        return 0
    f["deleted"] = True
    f["by_sample"] = True
    c.detail = "deletes %s" % path
    return 1


@api("GetFileAttributesA GetFileAttributesW", "s:lpFileName")
def GetFileAttributes(env, c):
    path = _expand(env, c.str(0) or "")
    c.category = "discovery"
    f = _file_obj(env, path)
    lp = path.lower().rstrip("\\")
    is_dir = any(k.startswith(lp + "\\") for k in env.files)
    if (f and not f.get("deleted")) or is_dir:
        c.detail = "%s exists" % path
        return 0x10 if is_dir and not f else 0x80
    c.detail = "%s does not exist" % path
    env.set_last_error(2)
    return INVALID_HANDLE


@api("GetFileSize", "h:hFile p:lpFileSizeHigh")
def GetFileSize(env, c):
    obj = env.handles.get(c[0])
    if c[1]:
        env.mem.w32(c[1], 0)
    return len(obj["obj"]["data"]) if obj and obj["type"] == "file" else INVALID_HANDLE


@api("SetFilePointer", "h:hFile i:lDistanceToMove p:lpDistanceToMoveHigh i:dwMoveMethod")
def SetFilePointer(env, c):
    obj = env.handles.get(c[0])
    if not obj or obj["type"] != "file":
        return INVALID_HANDLE
    dist = c[1] - (1 << 32) if c[1] & 0x80000000 else c[1]
    base = {0: 0, 1: obj["pos"], 2: len(obj["obj"]["data"])}.get(c[3], 0)
    obj["pos"] = max(0, base + dist)
    return obj["pos"]


def _copy_move(env, c, src, dst, move):
    c.category = "file"
    src = _expand(env, src or "")
    dst = _expand(env, dst or "")
    f = _file_obj(env, src)
    c.ioc("file_path", dst)
    data = bytes(f["data"]) if f else b""
    _new_file(env, dst, data)
    if move and f:
        f["deleted"] = True
        f["by_sample"] = True
    c.detail = "%s %s -> %s" % ("moves" if move else "copies", src, dst)
    return 1


@api("CopyFileA CopyFileW", "s:lpExistingFileName s:lpNewFileName b:bFailIfExists")
def CopyFile(env, c):
    return _copy_move(env, c, c.str(0), c.str(1), False)


@api("MoveFileA MoveFileW", "s:lpExistingFileName s:lpNewFileName")
def MoveFile(env, c):
    return _copy_move(env, c, c.str(0), c.str(1), True)


@api("MoveFileExA", "s:lpExistingFileName s:lpNewFileName x:dwFlags")
def MoveFileEx(env, c):
    if not c[1]:
        c.category = "file"
        c.detail = "schedules %s for deletion%s" % (c.str(0), " at reboot" if c[2] & 4 else "")
        return 1
    return _copy_move(env, c, c.str(0), c.str(1), True)


@api("CreateDirectoryA CreateDirectoryW", "s:lpPathName p:lpSecurityAttributes")
def CreateDirectory(env, c):
    c.category = "file"
    c.detail = "creates directory %s" % c.str(0)
    return 1


@api("GetTempPathA GetTempPathW", "x:nBufferLength p:lpBuffer")
def GetTempPath(env, c):
    c.category = "discovery"
    return _write_str(env, c[1], c[0], env.p["env_vars"]["TEMP"] + "\\", c.wide)


@api("GetTempFileNameA GetTempFileNameW", "s:lpPathName s:lpPrefixString x:uUnique p:lpTempFileName")
def GetTempFileName(env, c):
    path = (c.str(0) or "").rstrip("\\")
    name = "%s\\%s%X.tmp" % (path, (c.str(1) or "")[:3], (c[2] or 0x4A7F) & 0xFFFF)
    _write_str(env, c[3], 260, name, c.wide)
    _new_file(env, name)
    return c[2] or 0x4A7F


@api("GetModuleFileNameA GetModuleFileNameW", "h:hModule p:lpFilename x:nSize")
def GetModuleFileName(env, c):
    c.category = "discovery"
    mod = env.module_by_base(c[0]) if c[0] else env.host
    path = mod.path if mod else env.p["process_path"]
    return _write_str(env, c[1], c[2], path, c.wide)


@api("GetSystemDirectoryA GetSystemDirectoryW", "p:lpBuffer x:uSize")
def GetSystemDirectory(env, c):
    return _write_str(env, c[0], c[1], env._sysdir(), c.wide)


@api("GetWindowsDirectoryA GetWindowsDirectoryW GetSystemWindowsDirectoryA", "p:lpBuffer x:uSize")
def GetWindowsDirectory(env, c):
    return _write_str(env, c[0], c[1], "C:\\Windows", c.wide)


@api("GetEnvironmentVariableA GetEnvironmentVariableW", "s:lpName p:lpBuffer x:nSize")
def GetEnvironmentVariable(env, c):
    c.category = "discovery"
    name = c.str(0) or ""
    for k, v in env.p["env_vars"].items():
        if k.lower() == name.lower():
            if c[2] <= len(v):
                return len(v) + 1
            return _write_str(env, c[1], c[2], v, c.wide)
    env.set_last_error(203)
    return 0


@api("ExpandEnvironmentStringsA ExpandEnvironmentStringsW", "s:lpSrc p:lpDst x:nSize")
def ExpandEnvironmentStrings(env, c):
    s = _expand(env, c.str(0) or "")
    if c[2] <= len(s):
        return len(s) + 1
    _write_str(env, c[1], c[2], s, c.wide)
    return len(s) + 1


@api("GetCommandLineA", "")
def GetCommandLineA(env, c):
    return env.cmdline_a


@api("GetCommandLineW", "")
def GetCommandLineW(env, c):
    return env.cmdline_w


@api("GetLastError", "")
def GetLastError(env, c):
    return env.get_last_error()


@api("SetLastError", "x:dwErrCode")
def SetLastError(env, c):
    env.set_last_error(c[0])
    return 0


@api("fopen", "a:filename a:mode")
def fopen(env, c):
    path = c.astr(0) or ""
    mode = c.astr(1) or "r"
    c.category = "file"
    f = _file_obj(env, path)
    if "r" in mode and f is None:
        return 0
    if "w" in mode or f is None:
        f = _new_file(env, path)
        c.ioc("file_path", path)
    return env.new_handle("file", path=path, pos=len(f["data"]) if "a" in mode else 0, obj=f)


@api("fwrite", "p:buffer x:size x:count h:stream")
def fwrite(env, c):
    data = env.mem.read(c[0], c[1] * c[2]) if c[1] * c[2] else b""
    _handle_write(env, c, c[3], data)
    return c[2]


@api("fclose", "h:stream")
def fclose(env, c):
    return 0


# ----------------------------------------------------------------------
# registry
# ----------------------------------------------------------------------

def _open_key(env, c, hkey, sub, out, create):
    path = env.key_path(hkey, sub)
    c.category = "registry"
    if path is None:
        return 6
    exists = env.reg_key_exists(path)
    if not exists and not create:
        c.detail = "open %s -> not found" % path
        return 2
    if create and not exists:
        k = env._reg_store(path)
        k["by_sample"] = True
        c.detail = "creates key %s" % path
        c.ioc("registry_key", path)
    else:
        c.detail = "opens %s" % path
    if out:
        env.mem.w32(out, env.new_handle("key", path=path))
    return 0


@api("RegOpenKeyExA RegOpenKeyExW", "h:hKey s:lpSubKey x:ulOptions x:samDesired p:phkResult")
def RegOpenKeyEx(env, c):
    return _open_key(env, c, c[0], c.str(1), c[4], False)


@api("RegOpenKeyA", "h:hKey s:lpSubKey p:phkResult")
def RegOpenKeyA(env, c):
    return _open_key(env, c, c[0], c.str(1), c[2], False)


@api("RegCreateKeyExA RegCreateKeyExW", "h:hKey s:lpSubKey x:Reserved s:lpClass x:dwOptions x:samDesired "
     "p:lpSecurityAttributes p:phkResult p:lpdwDisposition")
def RegCreateKeyEx(env, c):
    path = env.key_path(c[0], c.str(1))
    existed = path is not None and env.reg_key_exists(path)
    r = _open_key(env, c, c[0], c.str(1), c[7], True)
    if c[8]:
        env.mem.w32(c[8], 2 if existed else 1)
    return r


@api("RegCreateKeyA", "h:hKey s:lpSubKey p:phkResult")
def RegCreateKeyA(env, c):
    return _open_key(env, c, c[0], c.str(1), c[2], True)


PERSISTENCE_KEYS = ("\\currentversion\\run", "\\currentversion\\runonce", "\\winlogon",
                    "\\currentversion\\policies\\explorer\\run", "\\image file execution options")


@api("RegSetValueExA RegSetValueExW", "h:hKey s:lpValueName x:Reserved i:dwType p:lpData x:cbData")
def RegSetValueEx(env, c):
    c.category = "registry"
    h = env.handles.get(c[0])
    path = env.key_path(c[0], "") if (h or c[0] in (0x80000000, 0x80000001, 0x80000002)) else None
    if path is None:
        return 6
    name = c.str(1) or ""
    typ = c[3]
    raw = env.mem.read(c[4], c[5]) if c[5] else b""
    if typ in (1, 2) and not c.wide:
        data = raw.rstrip(b"\x00").decode("latin-1").encode("utf-16-le") + b"\x00\x00"
    else:
        data = raw
    k = env._reg_store(path)
    k["by_sample"] = True
    k["values"][name.lower()] = (name, typ, data)
    k.setdefault("sample_values", set()).add(name.lower())
    from .env import _reg_text
    text = _reg_text(typ, data)
    c.detail = "%s\\%s = %r" % (path, name or "(Default)", text)
    c.ioc("registry_value", "%s\\%s" % (path, name))
    if any(p in path.lower() for p in PERSISTENCE_KEYS):
        c.category = "persistence"
        c.notes.append("autostart registry location: runs at logon")
    return 0


@api("RegQueryValueExA RegQueryValueExW", "h:hKey s:lpValueName p:lpReserved p:lpType p:lpData p:lpcbData")
def RegQueryValueEx(env, c):
    c.category = "registry"
    path = env.key_path(c[0], "")
    k = env.registry.get((path or "").lower())
    name = (c.str(1) or "").lower()
    if not k or name not in k["values"]:
        c.detail = "query %s\\%s -> not found" % (path, name)
        return 2
    _n, typ, data = k["values"][name]
    if typ in (1, 2) and not c.wide:
        data = data.decode("utf-16-le").rstrip("\x00").encode("latin-1", "replace") + b"\x00"
    if c[3]:
        env.mem.w32(c[3], typ)
    size = env.mem.u32(c[5]) if c[5] else 0
    if c[5]:
        env.mem.w32(c[5], len(data))
    if c[4]:
        if size < len(data):
            return 234
        env.mem.write(c[4], data)
    c.detail = "query %s\\%s" % (path, name)
    return 0


@api("RegDeleteValueA", "h:hKey s:lpValueName")
def RegDeleteValueA(env, c):
    c.category = "registry"
    path = env.key_path(c[0], "")
    k = env.registry.get((path or "").lower())
    if k:
        k["values"].pop((c.str(1) or "").lower(), None)
        k["by_sample"] = True
        k.setdefault("deleted_values", set()).add(c.str(1) or "")
    c.detail = "deletes %s\\%s" % (path, c.str(1))
    return 0


@api("RegCloseKey", "h:hKey")
def RegCloseKey(env, c):
    return 0


# ----------------------------------------------------------------------
# services / privileges
# ----------------------------------------------------------------------

@api("OpenSCManagerA OpenSCManagerW", "s:lpMachineName s:lpDatabaseName x:dwDesiredAccess")
def OpenSCManager(env, c):
    c.category = "persistence"
    return env.new_handle("scm")


@api("CreateServiceA CreateServiceW",
     "h:hSCManager s:lpServiceName s:lpDisplayName x:dwDesiredAccess x:dwServiceType x:dwStartType "
     "x:dwErrorControl s:lpBinaryPathName s:lpLoadOrderGroup p:lpdwTagId s:lpDependencies "
     "s:lpServiceStartName s:lpPassword")
def CreateService(env, c):
    c.category = "persistence"
    c.detail = "creates service %s -> %s" % (c.str(1), c.str(7))
    c.ioc("service", c.str(1))
    c.ioc("command_line", c.str(7))
    return env.new_handle("service", name=c.str(1))


@api("StartServiceA", "h:hService i:dwNumServiceArgs p:lpServiceArgVectors")
def StartServiceA(env, c):
    c.category = "persistence"
    return 1


@api("OpenProcessToken", "h:ProcessHandle x:DesiredAccess p:TokenHandle")
def OpenProcessToken(env, c):
    c.category = "privilege"
    env.mem.w32(c[2], env.new_handle("token"))
    return 1


@api("LookupPrivilegeValueA LookupPrivilegeValueW", "s:lpSystemName s:lpName p:lpLuid")
def LookupPrivilegeValue(env, c):
    c.category = "privilege"
    name = c.str(1) or ""
    c.detail = name
    env.mem.write(c[2], struct.pack("<II", {"sedebugprivilege": 20, "seshutdownprivilege": 19}.get(name.lower(), 5), 0))
    if name.lower() == "sedebugprivilege":
        c.notes.append("SeDebugPrivilege lets a process open any other process (injection, credential theft)")
    return 1


@api("AdjustTokenPrivileges", "h:TokenHandle b:DisableAllPrivileges p:NewState x:BufferLength p:PreviousState p:ReturnLength")
def AdjustTokenPrivileges(env, c):
    c.category = "privilege"
    env.set_last_error(0)
    return 1


@api("RtlAdjustPrivilege", "i:Privilege b:Enable b:CurrentThread p:Enabled")
def RtlAdjustPrivilege(env, c):
    c.category = "privilege"
    c.detail = "privilege %d %s" % (c[0], "enabled" if c[1] else "disabled")
    if c[3]:
        env.mem.write(c[3], b"\x00")
    return 0


# ----------------------------------------------------------------------
# sync / misc
# ----------------------------------------------------------------------

@api("CreateMutexA CreateMutexW", "p:lpMutexAttributes b:bInitialOwner s:lpName")
def CreateMutex(env, c):
    c.category = "sync"
    name = c.str(2)
    if name:
        c.ioc("mutex", name)
        if name in env.mutexes:
            env.set_last_error(183)
            c.detail = "mutex %s already exists (another instance running)" % name
        else:
            env.mutexes[name] = True
            env.set_last_error(0)
            c.detail = "creates mutex %s" % name
    return env.new_handle("mutex", name=name)


@api("OpenMutexA OpenMutexW", "x:dwDesiredAccess b:bInheritHandle s:lpName")
def OpenMutex(env, c):
    c.category = "sync"
    name = c.str(2)
    c.ioc("mutex", name)
    if name in env.mutexes:
        return env.new_handle("mutex", name=name)
    env.set_last_error(2)
    c.detail = "mutex %s does not exist" % name
    return 0


@api("CreateEventA CreateEventW", "p:lpEventAttributes b:bManualReset b:bInitialState s:lpName")
def CreateEvent(env, c):
    return env.new_handle("event", name=c.str(3))


@api("GetStdHandle", "i:nStdHandle")
def GetStdHandle(env, c):
    return env.new_handle("console", which=c[0])


@api("MessageBoxA MessageBoxW", "h:hWnd s:lpText s:lpCaption x:uType")
def MessageBox(env, c):
    c.category = "ui"
    c.detail = "message box %r: %r" % (c.str(2), c.str(1))
    return 1


@api("MessageBoxExA", "h:hWnd a:lpText a:lpCaption x:uType x:wLanguageId")
def MessageBoxExA(env, c):
    return MessageBox(env, c)


@api("lstrlenA strlen", "a:lpString")
def lstrlenA(env, c):
    return len(c.astr(0) or "")


@api("lstrlenW wcslen", "w:lpString")
def lstrlenW(env, c):
    return len(c.wstr(0) or "")


@api("lstrcpyA strcpy", "p:lpString1 a:lpString2")
def lstrcpyA(env, c):
    env.mem.write(c[0], (c.astr(1) or "").encode("latin-1") + b"\x00")
    return c[0]


@api("lstrcpyW wcscpy", "p:lpString1 w:lpString2")
def lstrcpyW(env, c):
    env.mem.write(c[0], (c.wstr(1) or "").encode("utf-16-le") + b"\x00\x00")
    return c[0]


@api("lstrcatA strcat", "a:lpString1 a:lpString2")
def lstrcatA(env, c):
    s = (c.astr(0) or "") + (c.astr(1) or "")
    env.mem.write(c[0], s.encode("latin-1") + b"\x00")
    return c[0]


@api("lstrcatW", "w:lpString1 w:lpString2")
def lstrcatW(env, c):
    s = (c.wstr(0) or "") + (c.wstr(1) or "")
    env.mem.write(c[0], s.encode("utf-16-le") + b"\x00\x00")
    return c[0]


def _cmp(a, b):
    return 0 if a == b else (M32 if a < b else 1)


@api("lstrcmpA strcmp", "a:lpString1 a:lpString2")
def lstrcmpA(env, c):
    return _cmp(c.astr(0) or "", c.astr(1) or "")


@api("lstrcmpiA _stricmp", "a:lpString1 a:lpString2")
def lstrcmpiA(env, c):
    return _cmp((c.astr(0) or "").lower(), (c.astr(1) or "").lower())


@api("lstrcmpW", "w:lpString1 w:lpString2")
def lstrcmpW(env, c):
    return _cmp(c.wstr(0) or "", c.wstr(1) or "")


@api("lstrcmpiW", "w:lpString1 w:lpString2")
def lstrcmpiW(env, c):
    return _cmp((c.wstr(0) or "").lower(), (c.wstr(1) or "").lower())


@api("MultiByteToWideChar", "i:CodePage x:dwFlags a:lpMultiByteStr i:cbMultiByte p:lpWideCharStr i:cchWideChar")
def MultiByteToWideChar(env, c):
    n = c[3] - (1 << 32) if c[3] & 0x80000000 else c[3]
    if n < 0:
        s = (env.mem.cstring(c[2]) or "") + "\x00"
    else:
        s = env.mem.read(c[2], n).decode("latin-1")
    if c[5] == 0:
        return len(s)
    env.mem.write(c[4], s[:c[5]].encode("utf-16-le"))
    return min(len(s), c[5])


@api("WideCharToMultiByte", "i:CodePage x:dwFlags w:lpWideCharStr i:cchWideChar p:lpMultiByteStr "
     "i:cbMultiByte p:lpDefaultChar p:lpUsedDefaultChar")
def WideCharToMultiByte(env, c):
    n = c[3] - (1 << 32) if c[3] & 0x80000000 else c[3]
    if n < 0:
        s = (env.mem.wstring(c[2]) or "") + "\x00"
    else:
        s = env.mem.read(c[2], 2 * n).decode("utf-16-le", "replace")
    if c[5] == 0:
        return len(s)
    env.mem.write(c[4], s[:c[5]].encode("latin-1", "replace"))
    return min(len(s), c[5])


@api("SystemFunction032", "p:data p:key")
def SystemFunction032(env, c):
    """RC4 in place: loaders use this undocumented advapi32 export to decrypt payloads."""
    c.category = "crypto"
    dlen, _dmax, dbuf = struct.unpack("<III", env.mem.read(c[0], 12))
    klen, _kmax, kbuf = struct.unpack("<III", env.mem.read(c[1], 12))
    data = bytearray(env.mem.read(dbuf, dlen))
    key = env.mem.read(kbuf, klen)
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    i = j = 0
    for n in range(len(data)):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        data[n] ^= S[(S[i] + S[j]) & 0xFF]
    env.mem.write(dbuf, bytes(data))
    c.detail = "RC4-decrypts %d bytes at 0x%08X with a %d-byte key" % (dlen, dbuf, klen)
    c.ioc("rc4_key_hex", key.hex())
    return 0


@api("IsUserAnAdmin", "")
def IsUserAnAdmin(env, c):
    c.category = "discovery"
    return 0


# ----------------------------------------------------------------------
# network: winsock
# ----------------------------------------------------------------------

@api("WSAStartup", "x:wVersionRequested p:lpWSAData")
def WSAStartup(env, c):
    c.category = "network"
    if c[1]:
        env.mem.write(c[1], struct.pack("<HH", 0x0202, 0x0202) + b"WinSock 2.0\x00")
    return 0


@api("WSACleanup", "")
def WSACleanup(env, c):
    return 0


@api("WSAGetLastError", "")
def WSAGetLastError(env, c):
    return env.last_wsa_error


def _new_socket(env, c, af, typ, proto):
    c.category = "network"
    h = env.new_handle("socket")
    env.sockets[h] = {"af": af, "type": typ, "proto": "udp" if typ == 2 else "tcp", "remote": None,
                      "sent": bytearray(), "recv": bytearray()}
    c.detail = "%s socket" % env.sockets[h]["proto"]
    return h


@api("socket", "i:af i:type i:protocol")
def socket_(env, c):
    return _new_socket(env, c, c[0], c[1], c[2])


@api("WSASocketA WSASocketW", "i:af i:type i:protocol p:lpProtocolInfo x:g x:dwFlags")
def WSASocket(env, c):
    return _new_socket(env, c, c[0], c[1], c[2])


def _connect(env, c, s, addr_ptr):
    c.category = "network"
    ip, port = _sockaddr(env, addr_ptr)
    sock = env.sockets.get(s)
    target = "%s:%d" % (ip, port)
    c.ioc("ip_port", target)
    if sock is not None:
        sock["remote"] = target
    if env.p["network"] == "offline":
        env.last_wsa_error = 10060
        c.detail = "connect %s -> timed out (offline profile)" % target
        return M32
    host = env.dns_names.get(ip)
    data = env.net.tcp((ip or "").strip("[]"), port or 0, host=host)
    if sock is not None:
        sock["recv"] = bytearray(data)
    c.detail = "connect %s%s (simulated: %s)" % (target, " (%s)" % host if host else "",
                                                 "server sends %d bytes" % len(data) if data else "no data, peer closes")
    return 0


@api("connect", "h:s p:name i:namelen")
def connect(env, c):
    return _connect(env, c, c[0], c[1])


@api("WSAConnect", "h:s p:name i:namelen p:lpCallerData p:lpCalleeData p:lpSQOS p:lpGQOS")
def WSAConnect(env, c):
    return _connect(env, c, c[0], c[1])


@api("bind", "h:s p:addr i:namelen")
def bind(env, c):
    c.category = "network"
    ip, port = _sockaddr(env, c[1])
    s = env.sockets.get(c[0])
    if s is not None:
        s["bound"] = "%s:%d" % (ip, port)
    c.detail = "binds %s:%d" % (ip, port)
    c.ioc("listen_port", port)
    return 0


@api("listen", "h:s i:backlog")
def listen(env, c):
    c.category = "network"
    c.detail = "listens for incoming connections (bind shell pattern)"
    return 0


@api("accept WSAAccept", "h:s p:addr p:addrlen p:lpfnCondition x:dwCallbackData")
def accept(env, c):
    c.category = "network"
    srv = env.sockets.get(c[0], {})
    h = _new_socket(env, c, 2, 1, 6)
    bport = int(str(srv.get("bound", ":0")).rsplit(":", 1)[-1] or 0)
    client, data = env.net.accept(bport)
    env.sockets[h]["remote"] = "%s (simulated client)" % client
    env.sockets[h]["bound"] = srv.get("bound")
    env.sockets[h]["recv"] = bytearray(data)
    if c.name != "accept" and len(c.args) > 3 and c[3]:
        c.notes.append("condition callback 0x%08X not called (accepted unconditionally)" % c[3])
    c.detail = "accepts simulated client %s on %s%s" % (client, srv.get("bound"),
                                                        " (client sends %d bytes)" % len(data) if data else "")
    return h


@api("send", "h:s p:buf i:len x:flags")
def send(env, c):
    data = env.mem.read(c[1], c[2]) if c[2] else b""
    _handle_write(env, c, c[0], data)
    return len(data)


@api("sendto", "h:s p:buf i:len x:flags p:to i:tolen")
def sendto(env, c):
    data = env.mem.read(c[1], c[2]) if c[2] else b""
    ip, port = _sockaddr(env, c[4])
    s = env.sockets.get(c[0])
    if s is not None:
        s["remote"] = "%s:%d" % (ip, port)
        s["sent"] += data
    c.category = "network"
    c.ioc("ip_port", "%s:%d" % (ip, port))
    c.detail = "sends %d bytes to %s:%d (udp)" % (len(data), ip, port)
    return len(data)


def recv_into(env, c, h, buf, n, out_ptr=None):
    c.category = "network"
    s = env.sockets.get(h)
    if s is None:
        return M32
    chunk = bytes(s["recv"][:n])
    del s["recv"][:len(chunk)]
    if chunk:
        env.mem.write(buf, chunk)
    if out_ptr:
        env.mem.w32(out_ptr, len(chunk))
    c.detail = "receives %d bytes from %s%s" % (len(chunk), s.get("remote"),
                                                "" if chunk else " (no data configured: peer closed)")
    return len(chunk)


@api("recv", "h:s p:buf i:len x:flags")
def recv(env, c):
    return recv_into(env, c, c[0], c[1], c[2])


@api("closesocket", "h:s")
def closesocket(env, c):
    c.category = "network"
    return 0


@api("gethostbyname", "a:name")
def gethostbyname(env, c):
    c.category = "network"
    name = c.astr(0) or ""
    c.ioc("domain", name)
    ip = None if env.p["network"] == "offline" else env.net.resolve(name)
    if ip is None:
        env.last_wsa_error = 11001
        c.detail = "DNS %s -> no answer" % name
        return 0
    env.dns_names[ip] = name
    # Windows' per-thread hostent: struct (16) | aliases[1] | addr_list[2] | address
    blk = _heap_alloc(env, 96)
    nm = blk + 48
    env.mem.write(nm, name.encode()[:46] + b"\x00")
    env.mem.write(blk, struct.pack("<IIhhI", nm, blk + 16, 2, 4, blk + 20))
    env.mem.write(blk + 16, struct.pack("<III", 0, blk + 28, 0))
    env.mem.write(blk + 28, bytes(int(x) for x in ip.split(".")))
    c.detail = "DNS %s -> %s (simulated)" % (name, ip)
    return blk


@api("getaddrinfo", "a:pNodeName a:pServiceName p:pHints p:ppResult")
def getaddrinfo(env, c):
    c.category = "network"
    name = c.astr(0) or ""
    c.ioc("domain", name)
    ip = None if env.p["network"] == "offline" else env.net.resolve(name)
    if ip is None:
        return 11001
    env.dns_names[ip] = name
    port = int(c.astr(1) or "0") if (c.astr(1) or "0").isdigit() else 0
    blk = _heap_alloc(env, 64)
    sa = blk + 32
    env.mem.write(sa, struct.pack("<HH", 2, ((port & 0xFF) << 8) | (port >> 8)) + bytes(int(x) for x in ip.split(".")))
    env.mem.write(blk, struct.pack("<IIIIIIII", 0, 2, 1, 6, 16, 0, sa, 0))
    env.mem.w32(c[3], blk)
    c.detail = "DNS %s -> %s (sinkhole)" % (name, ip)
    return 0


@api("inet_addr", "a:cp")
def inet_addr(env, c):
    s = c.astr(0) or ""
    try:
        parts = [int(x) for x in s.split(".")]
        if len(parts) != 4:
            raise ValueError
        c.ioc("ip", s)
        return parts[0] | (parts[1] << 8) | (parts[2] << 16) | (parts[3] << 24)
    except ValueError:
        return M32


@api("htons ntohs", "x:hostshort")
def htons(env, c):
    v = c[0] & 0xFFFF
    return ((v & 0xFF) << 8) | (v >> 8)


@api("htonl ntohl", "x:hostlong")
def htonl(env, c):
    return int.from_bytes((c[0] & M32).to_bytes(4, "little"), "big")


# ----------------------------------------------------------------------
# network: wininet / urlmon
# ----------------------------------------------------------------------

@api("InternetOpenA InternetOpenW", "s:lpszAgent x:dwAccessType s:lpszProxy s:lpszProxyBypass x:dwFlags")
def InternetOpen(env, c):
    c.category = "network"
    c.ioc("user_agent", c.str(0))
    c.detail = "user agent %r" % c.str(0)
    return env.new_handle("inet", sub="session")


@api("InternetConnectA InternetConnectW", "h:hInternet s:lpszServerName i:nServerPort s:lpszUserName "
     "s:lpszPassword x:dwService x:dwFlags p:dwContext")
def InternetConnect(env, c):
    c.category = "network"
    host = c.str(1)
    port = c[2]
    c.ioc("domain", host)
    c.detail = "connects to %s:%d" % (host, port)
    return env.new_handle("inet", sub="connect", host=host, port=port)


@api("HttpOpenRequestA HttpOpenRequestW", "h:hConnect s:lpszVerb s:lpszObjectName s:lpszVersion "
     "s:lpszReferrer p:lplpszAcceptTypes x:dwFlags p:dwContext")
def HttpOpenRequest(env, c):
    c.category = "network"
    conn = env.handles.get(c[0], {})
    scheme = "https" if c[6] & 0x00800000 else "http"
    url = "%s://%s:%d%s" % (scheme, conn.get("host"), conn.get("port", 80), c.str(2) or "/")
    c.ioc("url", url)
    verb = c.str(1) or "GET"
    c.detail = "%s %s" % (verb, url)
    return env.new_handle("inet", sub="request", url=url, verb=verb, recv=bytearray(), status=0)


@api("HttpSendRequestA HttpSendRequestW", "h:hRequest s:lpszHeaders x:dwHeadersLength p:lpOptional x:dwOptionalLength")
def HttpSendRequest(env, c):
    c.category = "network"
    req = env.handles.get(c[0], {})
    if env.p["network"] == "offline":
        env.set_last_error(12007)
        c.detail = "sends HTTP request to %s -> fails (offline)" % req.get("url")
        return 0
    _http_exchange(env, c, req)
    return 1


@api("InternetOpenUrlA InternetOpenUrlW", "h:hInternet s:lpszUrl s:lpszHeaders x:dwHeadersLength x:dwFlags p:dwContext")
def InternetOpenUrl(env, c):
    c.category = "network"
    url = c.str(1)
    c.ioc("url", url)
    if env.p["network"] == "offline":
        env.set_last_error(12007)
        c.detail = "open %s -> failed (offline)" % url
        return 0
    req = {"url": url, "verb": "GET", "recv": bytearray(), "status": 0}
    _http_exchange(env, c, req)
    h = env.new_handle("inet", sub="request", **req)
    return h


def _http_exchange(env, c, req):
    """Ask the simulated Internet for the response to this request."""
    url = req.get("url") or ""
    m = re.match(r"^\w+://([^/:]+)", url)
    ip = env.net.resolve(m.group(1)) if m and not re.match(r"^[\d.]+$", m.group(1)) else (m.group(1) if m else None)
    status, headers, body = env.net.http(req.get("verb", "GET"), url, host_ip=ip)
    req["status"] = status
    req["headers"] = headers
    req["recv"] = bytearray(body)
    c.detail = "%s %s -> HTTP %d, %d bytes (simulated)" % (req.get("verb", "GET"), url, status, len(body))


@api("HttpQueryInfoA HttpQueryInfoW", "h:hRequest x:dwInfoLevel p:lpBuffer p:lpdwBufferLength p:lpdwIndex")
def HttpQueryInfo(env, c):
    c.category = "network"
    req = env.handles.get(c[0], {})
    level = c[1] & 0xFFFF
    if level == 19:                                   # HTTP_QUERY_STATUS_CODE
        if c[1] & 0x20000000:                         # HTTP_QUERY_FLAG_NUMBER
            env.mem.w32(c[2], req.get("status", 200))
        else:
            _write_str(env, c[2], 16, str(req.get("status", 200)), c.wide)
        return 1
    env.set_last_error(12150)
    return 0


@api("InternetSetOptionA InternetSetOptionW", "h:hInternet x:dwOption p:lpBuffer x:dwBufferLength")
def InternetSetOption(env, c):
    c.category = "network"
    if c[1] == 31:
        c.detail = "ignores TLS certificate errors (INTERNET_OPTION_SECURITY_FLAGS)"
    return 1


@api("InternetQueryDataAvailable", "h:hFile p:lpdwNumberOfBytesAvailable x:dwFlags p:dwContext")
def InternetQueryDataAvailable(env, c):
    h = env.handles.get(c[0], {})
    if c[1]:
        env.mem.w32(c[1], len(h.get("recv", b"")))
    return 1


# --- winhttp (all wide strings) -----------------------------------------

@api("WinHttpOpen", "w:pszAgentW x:dwAccessType w:pszProxyW w:pszProxyBypassW x:dwFlags")
def WinHttpOpen(env, c):
    c.category = "network"
    ua = c.wstr(0)
    c.ioc("user_agent", ua)
    c.detail = "user agent %r" % ua
    return env.new_handle("inet", sub="session")


@api("WinHttpConnect", "h:hSession w:pswzServerName i:nServerPort x:dwReserved")
def WinHttpConnect(env, c):
    c.category = "network"
    host = c.wstr(1)
    c.ioc("domain", host)
    c.detail = "connects to %s:%d" % (host, c[2])
    return env.new_handle("inet", sub="connect", host=host, port=c[2])


@api("WinHttpOpenRequest", "h:hConnect w:pwszVerb w:pwszObjectName w:pwszVersion w:pwszReferrer "
     "p:ppwszAcceptTypes x:dwFlags")
def WinHttpOpenRequest(env, c):
    c.category = "network"
    conn = env.handles.get(c[0], {})
    scheme = "https" if c[6] & 0x00800000 else "http"
    url = "%s://%s:%d%s" % (scheme, conn.get("host"), conn.get("port", 80), c.wstr(2) or "/")
    c.ioc("url", url)
    verb = c.wstr(1) or "GET"
    c.detail = "%s %s" % (verb, url)
    return env.new_handle("inet", sub="request", url=url, verb=verb, recv=bytearray(), status=0)


@api("WinHttpSendRequest", "h:hRequest w:lpszHeaders x:dwHeadersLength p:lpOptional x:dwOptionalLength "
     "x:dwTotalLength p:dwContext")
def WinHttpSendRequest(env, c):
    c.category = "network"
    req = env.handles.get(c[0], {})
    if env.p["network"] == "offline":
        env.set_last_error(12007)
        return 0
    _http_exchange(env, c, req)
    return 1


@api("WinHttpReceiveResponse", "h:hRequest p:lpReserved")
def WinHttpReceiveResponse(env, c):
    return 1


@api("WinHttpQueryDataAvailable", "h:hRequest p:lpdwNumberOfBytesAvailable")
def WinHttpQueryDataAvailable(env, c):
    h = env.handles.get(c[0], {})
    if c[1]:
        env.mem.w32(c[1], len(h.get("recv", b"")))
    return 1


@api("WinHttpReadData", "h:hRequest p:lpBuffer x:dwNumberOfBytesToRead p:lpdwNumberOfBytesRead")
def WinHttpReadData(env, c):
    c.category = "network"
    h = env.handles.get(c[0], {})
    buf = h.get("recv", bytearray())
    chunk = bytes(buf[:c[2]])
    del buf[:len(chunk)]
    if chunk:
        env.mem.write(c[1], chunk)
    if c[3]:
        env.mem.w32(c[3], len(chunk))
    c.detail = "reads %d bytes from %s" % (len(chunk), h.get("url"))
    return 1


@api("WinHttpQueryHeaders", "h:hRequest x:dwInfoLevel w:pwszName p:lpBuffer p:lpdwBufferLength p:lpdwIndex")
def WinHttpQueryHeaders(env, c):
    req = env.handles.get(c[0], {})
    if (c[1] & 0xFFFF) == 19:
        if c[1] & 0x20000000:
            env.mem.w32(c[3], req.get("status", 200))
        else:
            _write_str(env, c[3], 16, str(req.get("status", 200)), True)
        return 1
    env.set_last_error(12150)
    return 0


@api("WinHttpSetOption", "h:hInternet x:dwOption p:lpBuffer x:dwBufferLength")
def WinHttpSetOption(env, c):
    return 1


@api("WinHttpSetTimeouts", "h:hInternet i:nResolveTimeout i:nConnectTimeout i:nSendTimeout i:nReceiveTimeout")
def WinHttpSetTimeouts(env, c):
    return 1


@api("WinHttpCloseHandle", "h:hInternet")
def WinHttpCloseHandle(env, c):
    return 1


@api("InternetReadFile", "h:hFile p:lpBuffer x:dwNumberOfBytesToRead p:lpdwNumberOfBytesRead")
def InternetReadFile(env, c):
    c.category = "network"
    h = env.handles.get(c[0], {})
    buf = h.get("recv", bytearray())
    chunk = bytes(buf[:c[2]])
    del buf[:len(chunk)]
    if chunk:
        env.mem.write(c[1], chunk)
    env.mem.w32(c[3], len(chunk))
    c.detail = "reads %d bytes from %s" % (len(chunk), h.get("url"))
    return 1


@api("InternetCloseHandle", "h:hInternet")
def InternetCloseHandle(env, c):
    return 1


@api("InternetGetConnectedState", "p:lpdwFlags x:dwReserved")
def InternetGetConnectedState(env, c):
    c.category = "discovery"
    if c[0]:
        env.mem.w32(c[0], 0x02)
    return 0 if env.p["network"] == "offline" else 1


@api("URLDownloadToFileA URLDownloadToFileW", "p:pCaller s:szURL s:szFileName x:dwReserved p:lpfnCB")
def URLDownloadToFile(env, c):
    c.category = "network"
    url = c.str(1)
    path = _expand(env, c.str(2) or "")
    c.ioc("url", url)
    c.ioc("file_path", path)
    if env.p["network"] == "offline":
        c.detail = "download %s -> failed (offline)" % url
        return 0x800C0005
    status, _, body = env.net.http("GET", url)
    if status != 200:
        c.detail = "download %s -> HTTP %d, fails" % (url, status)
        return 0x800C0008
    _new_file(env, path, body)
    c.detail = "downloads %s to %s (%d bytes, simulated)" % (url, path, len(body))
    return 0


@api("SHGetFolderPathA SHGetFolderPathW", "h:hwnd i:csidl h:hToken x:dwFlags p:pszPath")
def SHGetFolderPath(env, c):
    folders = {0x1A: env.p["env_vars"]["APPDATA"], 0x1C: env.p["env_vars"]["APPDATA"].replace("Roaming", "Local"),
               0x07: env.p["env_vars"]["APPDATA"] + "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
               0x25: "C:\\Windows\\System32", 0x24: "C:\\Windows", 0x26: "C:\\Program Files"}
    path = folders.get(c[1] & 0xFF, env.p["env_vars"]["USERPROFILE"])
    _write_str(env, c[4], 260, path, c.wide)
    if (c[1] & 0xFF) == 0x07:
        c.category = "persistence"
        c.notes.append("Startup folder: files here run at logon")
    return 0
