"""
64-bit CPUs for ShellTrace: x86-64 and ARM64, executed by Unicorn (QEMU),
disassembled by Capstone. The 32-bit engine has its own pure-Python CPU;
for 64-bit code we use the battle-tested emulator directly.

Our Memory object stays the source of truth (journal for ghost paths,
write log for the trace, page counters for the mirror), exactly like the
32-bit Unicorn backend.
"""

import os

os.environ.setdefault("UC_IGNORE_REG_BREAK", "1")

from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_MEM_UNMAPPED, \
    UC_HOOK_MEM_WRITE, UC_HOOK_INTR, UC_HOOK_INSN, UC_HOOK_CODE, UC_PROT_ALL, UC_MEM_WRITE_UNMAPPED, \
    UC_MEM_FETCH_UNMAPPED
from unicorn import x86_const as X
from unicorn import arm64_const as A
import capstone
from capstone import x86 as csx
from capstone import arm64 as csa

from ..x86.cpu import CpuFault
from ..x86.memory import PAGE

M64 = (1 << 64) - 1

X64_REGS = ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13",
            "R14", "R15"]
X64_UC = [X.UC_X86_REG_RAX, X.UC_X86_REG_RCX, X.UC_X86_REG_RDX, X.UC_X86_REG_RBX, X.UC_X86_REG_RSP,
          X.UC_X86_REG_RBP, X.UC_X86_REG_RSI, X.UC_X86_REG_RDI, X.UC_X86_REG_R8, X.UC_X86_REG_R9,
          X.UC_X86_REG_R10, X.UC_X86_REG_R11, X.UC_X86_REG_R12, X.UC_X86_REG_R13, X.UC_X86_REG_R14,
          X.UC_X86_REG_R15]
ARM64_REGS = ["X%d" % i for i in range(29)] + ["FP", "LR", "SP"]
ARM64_UC = [getattr(A, "UC_ARM64_REG_X%d" % i) for i in range(29)] + [A.UC_ARM64_REG_X29, A.UC_ARM64_REG_X30,
                                                                      A.UC_ARM64_REG_SP]


class Insn64(object):
    __slots__ = ("addr", "length", "raw", "text", "mnemonic", "kind", "target", "cond", "hexbytes")

    def __init__(self):
        self.kind = None          # None | jcc | jmp | jmpind | call | callind | ret | special
        self.target = None
        self.cond = False


class Info64(object):
    __slots__ = ("insn", "branch", "call_target", "jump_target", "is_ret", "events")

    def __init__(self, insn):
        self.insn = insn
        self.branch = None
        self.call_target = None
        self.jump_target = None
        self.is_ret = False
        self.events = []


def _norm_x86(mn, ops):
    """Capstone -> the objdump-ish style the 32-bit engine and analysis use."""
    t = (mn + " " + ops).strip()
    t = t.replace(", ", ",")
    for w in ("byte", "word", "dword", "qword", "xmmword"):
        t = t.replace(w + " ptr", w.upper() + " PTR")
    return t


class Cpu64(object):
    """Unicorn-backed 64-bit CPU with the interface the 64-bit runner needs."""

    def __init__(self, mem, arch="x64"):
        self.mem = mem
        self.arch = arch
        if arch == "x64":
            self.REGS, self._uc_regs = X64_REGS, X64_UC
            self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        else:
            self.REGS, self._uc_regs = ARM64_REGS, ARM64_UC
            self.cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.cs.detail = True
        self.regs = [0] * len(self.REGS)
        self.pc = 0
        self.flags = 0x202 if arch == "x64" else 0
        self.teb = 0                 # gs base (x64) / x18 (arm64)
        self.tsc = 0x1D3A5F00000
        self.tsc_step = 30
        self.icount = 0
        self.cpuid_handler = None
        self.syscall_handler = None
        self._cache = {}
        self.uc = None
        self._fresh()

    # -- state -----------------------------------------------------------

    @property
    def sp(self):
        return self.regs[4] if self.arch == "x64" else self.regs[31]

    @sp.setter
    def sp(self, v):
        if self.arch == "x64":
            self.regs[4] = v & M64
        else:
            self.regs[31] = v & M64

    def snapshot(self):
        return (list(self.regs), self.pc, self.flags, self.teb, self.tsc, self.icount)

    def restore(self, s):
        self.regs, self.pc, self.flags, self.teb, self.tsc, self.icount = list(s[0]), s[1], s[2], s[3], s[4], s[5]

    def __getstate__(self):
        d = dict(self.__dict__)
        d["uc"] = None
        d["fold_uc"] = None
        d["_fold"] = None
        d["cs"] = None
        d["_cache"] = {}
        return d

    def __setstate__(self, d):
        self.__dict__.update(d)
        if self.arch == "x64":
            self.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        else:
            self.cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
        self.cs.detail = True
        self._fresh()

    # -- Unicorn mirror --------------------------------------------------

    def close(self):
        """Release the Unicorn instance(s) (native memory) deterministically."""
        try:
            self.uc = None
            self.fold_uc = None
        except Exception:
            pass

    def _fresh(self):
        if self.arch == "x64":
            self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
            self.uc.hook_add(UC_HOOK_INSN, self._on_cpuid, None, 1, 0, X.UC_X86_INS_CPUID)
            self.uc.hook_add(UC_HOOK_INSN, self._on_syscall, None, 1, 0, X.UC_X86_INS_SYSCALL)
        else:
            self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.synced = {}
        self.code_pages = set()
        self.last_gen = -1
        self.res = None
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)
        self._pending_reset = False
        # loop folding runs on its OWN Unicorn instance (below), never this one,
        # so folding never adds/removes hooks on the live single-stepping Uc
        self.fold_uc = None
        self.fold_synced = {}
        self.fold_code_pages = set()
        self.fold_last_gen = -1
        self._fold = None

    def _map_page(self, p):
        data = self.mem.pages.get(p)
        if data is None:
            return False
        try:
            self.uc.mem_map(p << 12, PAGE, UC_PROT_ALL)
        except UcError:
            pass
        self.uc.mem_write(p << 12, bytes(data))
        self.synced[p] = self.mem.page_gen.get(p, 0)
        return True

    def _sync(self):
        mem = self.mem
        if mem.gen == self.last_gen:
            return
        flush = False
        for p, g in list(self.synced.items()):
            cur = mem.page_gen.get(p)
            if cur is None:
                if p not in mem.pages:
                    self.uc.mem_unmap(p << 12, PAGE)
                    del self.synced[p]
            elif cur != g:
                self.uc.mem_write(p << 12, bytes(mem.pages[p]))
                self.synced[p] = cur
                if p in self.code_pages:
                    flush = True
        if flush:
            self.uc.ctl_flush_tb()
        self.last_gen = mem.gen

    def _on_unmapped(self, uc, access, addr, size, value, user):
        ok = True
        for p in range(addr >> 12, ((addr + max(size, 1) - 1) >> 12) + 1):
            if p not in self.synced and not self._map_page(p):
                ok = False
                if self.res is not None and self.res.get("fault") is None:
                    kind = "unmapped-write" if access == UC_MEM_WRITE_UNMAPPED else \
                        "unmapped-exec" if access == UC_MEM_FETCH_UNMAPPED else "unmapped-read"
                    self.res["fault"] = (kind, max(addr, p << 12))
        return ok

    def _on_write(self, uc, access, addr, size, value, user):
        if self.res is not None and size > 0:
            self.res["writes"].append((addr, size, value & ((1 << (size * 8)) - 1)))

    def _on_intr(self, uc, intno, user):
        if self.res is not None:
            self.res["intr"] = intno
        uc.emu_stop()

    def _on_cpuid(self, uc, user):
        leaf = uc.reg_read(X.UC_X86_REG_EAX) & 0xFFFFFFFF
        sub = uc.reg_read(X.UC_X86_REG_ECX) & 0xFFFFFFFF
        a, b, c, d = self.cpuid_handler(leaf, sub) if self.cpuid_handler else (0, 0, 0, 0)
        for r, v in ((X.UC_X86_REG_RAX, a), (X.UC_X86_REG_RBX, b), (X.UC_X86_REG_RCX, c), (X.UC_X86_REG_RDX, d)):
            uc.reg_write(r, v & 0xFFFFFFFF)
        if self.res is not None:
            self.res["events"].append(("cpuid", {"leaf": leaf, "result": [a, b, c, d]}))
        return 1     # skip the real instruction: answered by the fake machine

    def _on_syscall(self, uc, user):
        # answered by the environment after the step (dispatch needs our register state)
        if self.res is not None:
            self.res["events"].append(("syscall", {"number": uc.reg_read(X.UC_X86_REG_RAX), "via": "syscall"}))
        return 1

    def _load(self):
        uc = self.uc
        for r, v in zip(self._uc_regs, self.regs):
            uc.reg_write(r, v & M64)
        if self.arch == "x64":
            uc.reg_write(X.UC_X86_REG_RFLAGS, (self.flags | 2) & ~0x100)
            uc.reg_write(X.UC_X86_REG_GS_BASE, self.teb)
        else:
            uc.reg_write(A.UC_ARM64_REG_NZCV, self.flags)
            uc.reg_write(A.UC_ARM64_REG_X18, self.teb)

    def _store(self):
        uc = self.uc
        self.regs = [uc.reg_read(r) & M64 for r in self._uc_regs]
        if self.arch == "x64":
            self.flags = uc.reg_read(X.UC_X86_REG_RFLAGS) & 0xFFFFFFFF
            self.pc = uc.reg_read(X.UC_X86_REG_RIP)
        else:
            self.flags = uc.reg_read(A.UC_ARM64_REG_NZCV)
            self.pc = uc.reg_read(A.UC_ARM64_REG_PC)
            self.regs[18] = self.teb    # x18 is the platform (TEB) register on Windows ARM64

    # -- loop folding (dedicated Unicorn instance) -----------------------

    def _ensure_fold_uc(self):
        if self.fold_uc is not None:
            return
        if self.arch == "x64":
            uc = Uc(UC_ARCH_X86, UC_MODE_64)
        else:
            uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        # hooks added ONCE, for the life of this scratch Uc; they read self._fold
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._fold_on_unmapped)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._fold_on_write)
        uc.hook_add(UC_HOOK_CODE, self._fold_on_code)
        uc.hook_add(UC_HOOK_INTR, self._fold_on_intr)
        self.fold_uc = uc
        self.fold_synced = {}
        self.fold_code_pages = set()
        self.fold_last_gen = -1

    def _fold_map_page(self, p):
        data = self.mem.pages.get(p)
        if data is None:
            return False
        try:
            self.fold_uc.mem_map(p << 12, PAGE, UC_PROT_ALL)
        except UcError:
            pass
        self.fold_uc.mem_write(p << 12, bytes(data))
        self.fold_synced[p] = self.mem.page_gen.get(p, 0)
        return True

    def _fold_sync(self):
        """Reconcile the fold Uc with mem (the source of truth) before a fold."""
        mem = self.mem
        if mem.gen == self.fold_last_gen:
            return
        flush = False
        for p, g in list(self.fold_synced.items()):
            cur = mem.page_gen.get(p)
            if cur is None:
                if p not in mem.pages:
                    self.fold_uc.mem_unmap(p << 12, PAGE)
                    del self.fold_synced[p]
            elif cur != g:
                self.fold_uc.mem_write(p << 12, bytes(mem.pages[p]))
                self.fold_synced[p] = cur
                if p in self.fold_code_pages:
                    flush = True
        if flush:
            self.fold_uc.ctl_flush_tb()
        self.fold_last_gen = mem.gen

    def _fold_on_unmapped(self, uc, access, addr, size, value, user):
        f = self._fold
        ok = True
        for p in range(addr >> 12, ((addr + max(size, 1) - 1) >> 12) + 1):
            if p not in self.fold_synced and not self._fold_map_page(p):
                ok = False
                if f is not None and f.get("fault") is None:
                    kind = "unmapped-write" if access == UC_MEM_WRITE_UNMAPPED else \
                        "unmapped-exec" if access == UC_MEM_FETCH_UNMAPPED else "unmapped-read"
                    f["fault"] = (kind, max(addr, p << 12))
        return ok

    def _fold_on_write(self, uc, access, addr, size, value, user):
        f = self._fold
        if f is None or size <= 0:
            return
        if f["left"] is not None:
            f["late"].update(range(addr >> 12, ((addr + size - 1) >> 12) + 1))
            return
        f["writes"].append((addr, size, value & ((1 << (size * 8)) - 1)))

    def _fold_on_code(self, uc, addr, size, user):
        f = self._fold
        if f is None or f["left"] is not None:
            return
        if addr not in f["hot"]:
            f["left"] = addr
            f["regs"] = [uc.reg_read(rg) for rg in self._uc_regs]
            f["flags"] = uc.reg_read(self._flag_reg())
            uc.emu_stop()
            return
        f["n"] += 1
        f["hits"][addr] = f["hits"].get(addr, 0) + 1
        if f["n"] >= f["limit"]:
            uc.emu_stop()

    def _fold_on_intr(self, uc, intno, user):
        f = self._fold
        if f is not None and f.get("fault") is None:
            f["fault"] = ("intr", intno)
        uc.emu_stop()

    def _flag_reg(self):
        return X.UC_X86_REG_RFLAGS if self.arch == "x64" else A.UC_ARM64_REG_NZCV

    def fold_run(self, pc, hot, limit):
        """Run the hot loop on the dedicated fold Uc from the current register
        state. Returns the fold dict (n, left, regs, flags, writes, late, hits,
        fault, err). Commits nothing; the caller applies writes to mem."""
        self._ensure_fold_uc()
        self._fold_sync()
        for a in hot:
            self.fold_code_pages.add(a >> 12)
        uc = self.fold_uc
        for r, v in zip(self._uc_regs, self.regs):
            uc.reg_write(r, v & M64)
        if self.arch == "x64":
            uc.reg_write(X.UC_X86_REG_RFLAGS, (self.flags | 2) & ~0x100)
            uc.reg_write(X.UC_X86_REG_GS_BASE, self.teb)
        else:
            uc.reg_write(A.UC_ARM64_REG_NZCV, self.flags)
            uc.reg_write(A.UC_ARM64_REG_X18, self.teb)
        f = {"hot": hot, "n": 0, "left": None, "regs": None, "flags": None, "writes": [],
             "late": set(), "hits": {}, "limit": limit, "fault": None, "err": None}
        self._fold = f
        try:
            uc.emu_start(pc, M64)
        except UcError as e:
            f["err"] = str(e)
        finally:
            self._fold = None
        if f["left"] is None and f["err"] is None and f["fault"] is None:
            # stopped on the instruction budget (not by leaving the hot set):
            # capture the final register state so the caller can continue
            f["regs"] = [uc.reg_read(rg) for rg in self._uc_regs]
            f["flags"] = uc.reg_read(self._flag_reg())
            f["pc"] = uc.reg_read(X.UC_X86_REG_RIP if self.arch == "x64" else A.UC_ARM64_REG_PC)
        # pages the loop wrote past the fold boundary are speculative: force the
        # fold Uc to re-read them from mem next time (mem never saw those writes)
        for p in f["late"]:
            if p in self.fold_synced:
                self.fold_synced[p] = -1
        if f["late"]:
            self.fold_last_gen = -1
        return f

    # -- decoding --------------------------------------------------------

    def fetch(self, addr):
        code = self.mem.read_avail(addr, 16)
        c = self._cache.get(addr)
        if c is not None and c.raw == code[:c.length]:
            return c
        if not code:
            raise CpuFault("unmapped-exec", addr, "nothing mapped at 0x%X" % addr)
        ci = next(self.cs.disasm(code, addr, 1), None)
        if ci is None:
            raise CpuFault("decode", addr, "not decodable: %s" % code[:8].hex())
        ins = Insn64()
        ins.addr = addr
        ins.length = ci.size
        ins.raw = bytes(ci.bytes)
        ins.hexbytes = " ".join("%02X" % b for b in ins.raw)
        ins.mnemonic = ci.mnemonic
        ins.text = _norm_x86(ci.mnemonic, ci.op_str) if self.arch == "x64" else (ci.mnemonic + " " + ci.op_str).strip()
        self._classify(ins, ci)
        self._cache[addr] = ins
        return ins

    def _classify(self, ins, ci):
        groups = set(ci.groups)
        imm = None
        if ci.operands and ci.operands[-1].type in (csx.X86_OP_IMM if self.arch == "x64" else csa.ARM64_OP_IMM,):
            imm = ci.operands[-1].imm & M64
        if self.arch == "x64":
            if capstone.CS_GRP_RET in groups:
                ins.kind = "ret"
            elif capstone.CS_GRP_CALL in groups:
                ins.kind, ins.target = ("call", imm) if imm is not None else ("callind", None)
            elif capstone.CS_GRP_JUMP in groups:
                if ci.mnemonic == "jmp":
                    ins.kind, ins.target = ("jmp", imm) if imm is not None else ("jmpind", None)
                else:
                    ins.kind, ins.target, ins.cond = "jcc", imm, True
            elif ci.mnemonic in ("cpuid", "rdtsc", "syscall", "int3", "int"):
                ins.kind = "special"
        else:
            mn = ci.mnemonic
            if mn == "ret":
                ins.kind = "ret"
            elif mn in ("bl",):
                ins.kind, ins.target = "call", imm
            elif mn in ("blr",):
                ins.kind = "callind"
            elif mn == "b":
                ins.kind, ins.target = "jmp", imm
            elif mn == "br":
                ins.kind = "jmpind"
            elif mn.startswith("b.") or mn in ("cbz", "cbnz", "tbz", "tbnz"):
                ins.kind, ins.target, ins.cond = "jcc", imm, True
            elif mn in ("svc", "brk"):
                ins.kind = "special"

    # -- execution -------------------------------------------------------

    def step(self):
        addr = self.pc
        ins = self.fetch(addr)
        if self._pending_reset:
            self._fresh()
        self._sync()
        self._load()
        self.code_pages.add(addr >> 12)
        self.code_pages.add((addr + 15) >> 12)
        res = {"writes": [], "fault": None, "intr": None, "events": []}
        self.res = res
        try:
            self.uc.emu_start(addr, M64, count=1)
        except UcError as e:
            if res["fault"] is None:
                res["fault"] = ("uc-error", addr, str(e))
        finally:
            self.res = None
        info = Info64(ins)
        if self.arch == "arm64" and res["intr"] == 2 and res["fault"] is None and ins.mnemonic == "svc":
            # Windows ARM64: svc #n is the system call, number in the immediate
            res["intr"] = None
            num = (int.from_bytes(ins.raw[:4], "little") >> 5) & 0xFFFF
            res["events"].append(("syscall", {"number": num, "via": "svc"}))
        if res["fault"] is not None or res["intr"] is not None:
            self._pending_reset = True
            if res["intr"] is not None:
                kind = {0: "divide", 3: "int3", 6: "invalid-opcode", 13: "privileged"}.get(res["intr"], "int")
                if self.arch == "arm64" and res["intr"] == 2:
                    kind = "svc"
                raise CpuFault(kind, addr, "%s (exception %d)" % (ins.text, res["intr"]))
            f = res["fault"]
            if f[0] == "uc-error":
                raise CpuFault("invalid-opcode", addr, "%s: %s" % (ins.text, f[2]))
            raise CpuFault(f[0], f[1], "during %s at 0x%X" % (ins.text, addr))
        pages = set()
        for a, size, val in res["writes"]:
            self.mem.write(a, val.to_bytes(size, "little"))
            pages.update(range(a >> 12, ((a + size - 1) >> 12) + 1))
        for p in pages:
            if p in self.synced:
                self.synced[p] = self.mem.page_gen.get(p, 0)
        pre_flags = self.flags
        self._store()
        nxt = addr + ins.length
        if ins.kind == "jcc":
            info.branch = (self.pc == ins.target and ins.target != nxt or (ins.target == nxt), ins.target, nxt)
        elif ins.kind in ("call", "callind"):
            info.call_target = self.pc
        elif ins.kind in ("jmp", "jmpind"):
            info.jump_target = self.pc
        elif ins.kind == "ret":
            info.is_ret = True
        if ins.mnemonic == "rdtsc":
            # answered by the fake machine: deterministic, profile-controlled TSC
            self.tsc += self.tsc_step
            self.regs[0] = self.tsc & 0xFFFFFFFF
            self.regs[2] = (self.tsc >> 32) & 0xFFFFFFFF
            res["events"].append(("rdtsc", {"value": self.tsc}))
        info.events = res["events"]
        self.tsc += self.tsc_step
        self.icount += 1
        del pre_flags
        return info

    def read_ptr(self, addr):
        return int.from_bytes(self.mem.read(addr, 8), "little")

    def push(self, v):
        self.sp = self.sp - 8
        self.mem.write(self.sp, (v & M64).to_bytes(8, "little"))

    def pop(self):
        v = self.read_ptr(self.sp)
        self.sp = self.sp + 8
        return v
