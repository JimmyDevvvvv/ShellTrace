"""
Unicorn (QEMU) backend for the x86-32 engine.

Two ways to use it:

- UnicornCPU: Unicorn executes the instructions. The pure-Python decoder
  still names each instruction for the trace; instructions it cannot
  decode are named by Capstone and still run. Instructions the Windows
  model must answer itself (cpuid, rdtsc, int3/int, sysenter, in/out, the
  x87 GetPC bookkeeping) stay on the Python side on purpose.

- VerifyingCPU: the Python CPU executes, and every instruction is also run
  in Unicorn from the same state. Registers, the defined flags, memory
  writes and faults are compared. This is what the "trust ledger" counts.

Our Memory stays the single source of truth. Unicorn keeps a mirror that
is filled lazily (page faults map pages from our Memory) and refreshed
from Memory.page_gen, so API handlers, ghost-path rollbacks and the
Python CPU can all change memory without Unicorn going stale.
"""

import os
import struct

os.environ.setdefault("UC_IGNORE_REG_BREAK", "1")

try:
    from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_32, UC_HOOK_MEM_UNMAPPED, UC_HOOK_MEM_WRITE, \
        UC_HOOK_INTR, UC_MEM_WRITE_UNMAPPED, UC_MEM_FETCH_UNMAPPED, UC_PROT_ALL
    from unicorn import x86_const as X
    HAVE_UNICORN = True
except ImportError:          # pragma: no cover - optional dependency
    HAVE_UNICORN = False

try:
    import capstone
    HAVE_CAPSTONE = True
except ImportError:          # pragma: no cover
    HAVE_CAPSTONE = False

from .cpu import CPU, CpuFault, StepInfo, CF, PF, AF, ZF, SF, OF, DF, M32
from .decoder import Insn
from .memory import PAGE

GDT_ADDR = 0xC0000000
SEL_CS, SEL_DS, SEL_FS, SEL_SS, SEL_GS = (1 << 3) | 3, (2 << 3) | 3, (3 << 3) | 3, (4 << 3), (5 << 3) | 3

# Instructions answered by the Windows model or the GetPC bookkeeping,
# never by Unicorn (which would leak the host's CPUID/TSC/FPU state).
PY_ONLY = {"cpuid", "rdtsc", "int3", "int", "sysenter", "in", "out", "hlt", "cli", "sti", "ud2",
           "fnstenv", "fpu", "fwait"}

ALL_FLAGS = CF | PF | AF | ZF | SF | OF | DF
UC_REGS = None
if HAVE_UNICORN:
    UC_REGS = [X.UC_X86_REG_EAX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX, X.UC_X86_REG_EBX,
               X.UC_X86_REG_ESP, X.UC_X86_REG_EBP, X.UC_X86_REG_ESI, X.UC_X86_REG_EDI]


def defined_flags(insn, count=None):
    """Flags the SDM defines for this instruction (the rest may differ between CPUs)."""
    op = insn.op
    if op in ("and", "or", "xor", "test"):
        return ALL_FLAGS & ~AF
    if op in ("shl", "shr", "sar"):
        if count == 0:
            return ALL_FLAGS
        m = CF | PF | ZF | SF | DF
        return m | (OF if count == 1 else 0)
    if op in ("rol", "ror", "rcl", "rcr"):
        if count == 0:
            return ALL_FLAGS
        return (ALL_FLAGS & ~(CF | OF)) | CF | (OF if count == 1 else 0)
    if op in ("mul", "imul", "imul2", "imul3"):
        return CF | OF | DF
    if op in ("div", "idiv"):
        return DF
    if op in ("bsf", "bsr"):
        return ZF | DF
    if op in ("bt", "bts", "btr", "btc"):
        return CF | ZF | DF
    return ALL_FLAGS


def known_unicorn_bug(insn):
    """Encodings where QEMU/Unicorn 2 disagrees with real hardware. Each was
    settled by running it on the host CPU (tests/test_native_disputes.py):
    - ret imm16 >= 0x8000: QEMU sign-extends imm16; hardware treats it as unsigned
    - popfw (66 9D): QEMU drops the popped OF/DF bits; hardware loads them"""
    if insn.op == "ret" and insn.ops and insn.ops[0][2] >= 0x8000:
        return "QEMU sign-extends RET imm16 (hardware: unsigned)"
    if insn.op == "popf" and insn.size == 2:
        return "QEMU popfw drops OF/DF (hardware loads them)"
    return None


def _desc(base, limit, access, flags=0xC):
    return struct.pack("<HHBBBB", limit & 0xFFFF, base & 0xFFFF, (base >> 16) & 0xFF, access,
                       ((limit >> 16) & 0xF) | (flags << 4), (base >> 24) & 0xFF)


class UcResult(object):
    __slots__ = ("regs", "eip", "eflags", "writes", "fault", "intr", "ran")

    def __init__(self):
        self.writes = []
        self.fault = None
        self.intr = None
        self.ran = False


class UcMirror(object):
    """A Unicorn instance kept in step with our Memory."""

    def __init__(self, mem):
        if not HAVE_UNICORN:
            raise RuntimeError("Unicorn is not installed (pip install unicorn)")
        self.mem = mem
        self._fresh()

    def _fresh(self):
        """(Re)create the Unicorn instance. Used again after any fault, because
        QEMU's exception delivery (no IDT here) can leave the CPU reset."""
        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.synced = {}          # page -> page_gen we copied
        self.code_pages = set()   # pages Unicorn has executed from
        self.last_gen = -1
        self.fs_base = None
        self.gs_base = None
        self.uc.mem_map(GDT_ADDR, PAGE)
        self._write_gdt(0, 0)
        self.uc.reg_write(X.UC_X86_REG_GDTR, (0, GDT_ADDR, 6 * 8 - 1, 0))
        self.uc.reg_write(X.UC_X86_REG_CS, SEL_CS)
        self.uc.reg_write(X.UC_X86_REG_SS, SEL_SS)
        self.uc.reg_write(X.UC_X86_REG_DS, SEL_DS)
        self.uc.reg_write(X.UC_X86_REG_ES, SEL_DS)
        self.uc.reg_write(X.UC_X86_REG_FS, SEL_FS)
        self.uc.reg_write(X.UC_X86_REG_GS, SEL_GS)
        self.res = None
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)
        self.uc.hook_add(UC_HOOK_INTR, self._on_intr)

    def _write_gdt(self, fs, gs):
        g = (_desc(0, 0, 0) + _desc(0, 0xFFFFF, 0xFB) + _desc(0, 0xFFFFF, 0xF3) +
             _desc(fs, 0xFFF, 0xF3, 0x4) + _desc(0, 0xFFFFF, 0x93) + _desc(gs, 0xFFF, 0xF3, 0x4))
        self.uc.mem_write(GDT_ADDR, g)
        self.fs_base, self.gs_base = fs, gs

    # -- memory mirror -------------------------------------------------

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

    def sync(self):
        mem = self.mem
        if mem.gen == self.last_gen:
            return
        pg = mem.page_gen
        flush = False
        for p, g in list(self.synced.items()):
            cur = pg.get(p)
            if cur is None:
                if p not in mem.pages:
                    self.uc.mem_unmap(p << 12, PAGE)
                    del self.synced[p]
            elif cur != g:
                self.uc.mem_write(p << 12, bytes(mem.pages[p]))
                if p in self.code_pages:
                    flush = True
                self.synced[p] = cur
        if flush:
            # QEMU caches translated code by address; a rewritten (decoded /
            # self-modified) code page would otherwise run stale code
            self.uc.ctl_flush_tb()
        self.last_gen = mem.gen

    def mark_synced(self, pages):
        pg = self.mem.page_gen
        for p in pages:
            if p in self.synced:
                self.synced[p] = pg.get(p, 0)

    def _on_unmapped(self, uc, access, addr, size, value, user):
        res = self.res
        first = addr >> 12
        last = (addr + max(size, 1) - 1) >> 12
        ok = True
        for p in range(first, last + 1):
            if p not in self.synced and not self._map_page(p):
                ok = False
                bad = max(addr, p << 12)
                if res is not None and res.fault is None:
                    kind = "unmapped-write" if access == UC_MEM_WRITE_UNMAPPED else \
                        "unmapped-exec" if access == UC_MEM_FETCH_UNMAPPED else "unmapped-read"
                    res.fault = (kind, bad)
        return ok

    def _on_write(self, uc, access, addr, size, value, user):
        if self.res is not None and size > 0:
            if (addr >> 12) == (GDT_ADDR >> 12) and self.res.fault is None:
                self.res.fault = ("unmapped-write", addr)      # not mapped on our side
            self.res.writes.append((addr, size, value & ((1 << (size * 8)) - 1)))

    def _on_intr(self, uc, intno, user):
        if self.res is not None:
            self.res.intr = intno
        uc.emu_stop()

    # -- one instruction -----------------------------------------------

    def load_state(self, cpu):
        uc = self.uc
        # random stores can land on the GDT page (it only exists on the
        # Unicorn side): rewrite it every time so one bad store can't poison later runs
        self._write_gdt(cpu.fs_base, cpu.gs_base)
        uc.reg_write(X.UC_X86_REG_FS, SEL_FS)
        uc.reg_write(X.UC_X86_REG_GS, SEL_GS)
        for i, r in enumerate(UC_REGS):
            uc.reg_write(r, cpu.regs[i])
        uc.reg_write(X.UC_X86_REG_EFLAGS, (cpu.eflags | 2) & ~0x100)

    def run_one(self, cpu, insn):
        """Execute the instruction at cpu.eip in Unicorn from cpu's state."""
        self.reset_if_needed()
        self.sync()
        self.load_state(cpu)
        res = UcResult()
        self.res = res
        addr = cpu.eip
        self.code_pages.add(addr >> 12)
        self.code_pages.add((addr + 15) >> 12)
        uc = self.uc
        try:
            uc.emu_start(addr, 0xFFFFFFFF, count=1)
            # rep-prefixed string ops: QEMU stops after one iteration
            if insn is not None and insn.rep and res.intr is None and res.fault is None:
                n = 0
                limit = (cpu.regs[1] & (0xFFFF if insn.size == 2 and False else 0xFFFFFFFF)) + 2
                while uc.reg_read(X.UC_X86_REG_EIP) == addr and n < min(limit, 1 << 24) \
                        and res.intr is None and res.fault is None:
                    uc.emu_start(addr, 0xFFFFFFFF, count=1)
                    n += 1
            res.ran = True
        except UcError as e:
            if res.fault is None:
                res.fault = ("uc-error", addr, str(e))
        finally:
            self.res = None
        res.regs = [uc.reg_read(r) for r in UC_REGS]
        res.eip = uc.reg_read(X.UC_X86_REG_EIP)
        res.eflags = uc.reg_read(X.UC_X86_REG_EFLAGS)
        # Unicorn fetches ahead at the *next* EIP after the counted instruction;
        # an unmapped next instruction is not a fault of this one
        if res.fault is not None and res.fault[0] == "unmapped-exec" and res.eip != addr and \
                (res.fault[1] >> 12) == (res.eip >> 12):
            res.fault = None
            res.ran = True
        if res.fault is not None or res.intr is not None:
            self._pending_reset = True
        return res

    def reset_if_needed(self):
        if getattr(self, "_pending_reset", False):
            self._pending_reset = False
            self._fresh()


INTR_FAULT = {0: "divide", 1: "int", 3: "int3", 4: "int", 6: "invalid-opcode", 13: "privileged", 14: "unmapped-read"}


def _fault_from(res, addr, text):
    if res.intr is not None:
        return CpuFault(INTR_FAULT.get(res.intr, "int"), addr, "%s (interrupt %d)" % (text, res.intr))
    f = res.fault
    if f[0] == "uc-error":
        return CpuFault("invalid-opcode", addr, "%s: %s" % (text, f[2]))
    return CpuFault(f[0], f[1], "during %s at 0x%08X" % (text, addr))


class _UcMixin(object):
    def _mirror(self):
        m = self.__dict__.get("_uc")
        if m is None:
            m = UcMirror(self.mem)
            self.__dict__["_uc"] = m
        return m

    def __getstate__(self):
        d = dict(self.__dict__)
        d.pop("_uc", None)
        d.pop("_cs", None)
        d.pop("_dispatch", None)
        return d

    def __setstate__(self, d):
        self.__dict__.update(d)
        self._dispatch = self._build_dispatch()


class UnicornCPU(_UcMixin, CPU):
    """Unicorn executes; the Python decoder (or Capstone) names the instruction."""
    backend = "unicorn"

    def __init__(self, mem):
        CPU.__init__(self, mem)
        self.ledger = {"unicorn": 0, "python-model": 0, "capstone-only-decode": 0}

    def _capstone_insn(self, addr):
        if not HAVE_CAPSTONE:
            raise CpuFault("decode", addr, "not decodable and Capstone is not installed")
        cs = self.__dict__.get("_cs")
        if cs is None:
            cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            self.__dict__["_cs"] = cs
        code = self.mem.read_avail(addr, 16)
        for ci in cs.disasm(code, addr):
            ins = Insn()
            ins.addr = addr
            ins.length = ci.size
            ins.raw = bytes(ci.bytes)
            ins.op = "uc"
            ins.text = (ci.mnemonic + " " + ci.op_str).strip()
            return ins
        raise CpuFault("decode", addr, "neither the Python decoder nor Capstone can decode this")

    def step(self):
        addr = self.eip
        try:
            insn = self.fetch(addr)
        except CpuFault as e:
            if e.kind != "decode":
                raise
            insn = self._capstone_insn(addr)
            self.ledger["capstone-only-decode"] += 1
        if insn.op in PY_ONLY or known_unicorn_bug(insn):
            self.ledger["python-model"] += 1
            return CPU.step(self)
        self.next_eip = (addr + insn.length) & M32
        info = StepInfo(insn)
        pre_taken = self.cond(insn.cond) if insn.op == "jcc" else None
        m = self._mirror()
        res = m.run_one(self, insn)
        if insn.op != "uc" and VerifyingCPU._unverifiable(res, insn, addr):
            # QEMU restarts a block when an instruction stores into it; let the
            # Python CPU retire this one instead (and resync Unicorn after)
            self.ledger["python-model"] += 1
            m._pending_reset = True
            return CPU.step(self)
        if res.fault is not None or res.intr is not None:
            raise _fault_from(res, addr, insn.text)
        written = set()
        for a, size, val in res.writes:
            self.mem.write(a, val.to_bytes(size, "little"))
            written.update(range(a >> 12, ((a + size - 1) >> 12) + 1))
        m.mark_synced(written)
        self.regs = list(res.regs)
        self.eflags = res.eflags & 0xFFFFFFFF
        new = res.eip & M32
        op = insn.op
        if op == "jcc":
            info.branch = (pre_taken, insn.ops[0][1], self.next_eip)
        elif op in ("loop", "loope", "loopne", "jecxz"):
            info.branch = (new == insn.ops[0][1], insn.ops[0][1], self.next_eip)
        elif op in ("call", "callind"):
            info.call_target = new
        elif op in ("jmp", "jmpind"):
            info.jump_target = new
        elif op == "ret":
            info.is_ret = True
        self.eip = new
        self.tsc += self.tsc_step
        self.icount += 1
        self.ledger["unicorn"] += 1
        return info


class VerifyingCPU(_UcMixin, CPU):
    """The Python CPU executes; Unicorn re-runs every instruction and we compare."""
    backend = "python+verify"
    MAX_MISMATCHES = 50

    def __init__(self, mem):
        CPU.__init__(self, mem)
        self.ledger = {"verified": 0, "mismatch": 0, "python-model": 0, "unverifiable": 0}
        self.mismatches = []
        self.unverifiable = []
        self.last_verify = None

    verify_enabled = True

    def step(self):
        if not self.verify_enabled:
            self.last_verify = None
            return CPU.step(self)
        addr = self.eip
        insn = self.fetch(addr)
        if insn.op in PY_ONLY:
            self.ledger["python-model"] += 1
            self.last_verify = "model"
            return CPU.step(self)
        m = self._mirror()
        pre_regs = list(self.regs)
        pre_flags = self.eflags
        count = None
        if insn.op in ("shl", "shr", "sar", "rol", "ror", "rcl", "rcr") and len(insn.ops) > 1:
            src = insn.ops[1]
            count = (src[2] if src[0] == "i" else self.regs[1] & 0xFF) & 0x1F
        try:
            ures = m.run_one(self, insn)
        except Exception as e:      # Unicorn itself broke: count it, keep going
            self.ledger["unverifiable"] += 1
            self.last_verify = "unverifiable"
            self._note(addr, insn, ["unicorn error: %s" % e], pre_regs, pre_flags)
            return CPU.step(self)
        # Unicorn could not retire the instruction (self-modifying store into
        # the block QEMU is executing, or an encoding it rejects): not a verdict
        why = self._unverifiable(ures, insn, addr)
        if why:
            self.ledger["unverifiable"] += 1
            self.last_verify = "unverifiable"
            if len(self.unverifiable) < 20:
                self.unverifiable.append({"addr": "0x%08X" % addr, "insn": insn.text, "why": why})
            m.last_gen = -1
            m._pending_reset = True
            return CPU.step(self)
        py_fault = None
        log_start = len(self.mem.write_log)
        try:
            info = CPU.step(self)
        except CpuFault as e:
            py_fault = e
        diffs = []
        u_fault = ures.fault is not None or ures.intr is not None
        if py_fault is not None or u_fault:
            if (py_fault is None) != (not u_fault):
                diffs.append("fault: python=%s unicorn=%s" % (
                    py_fault.kind if py_fault else None,
                    (INTR_FAULT.get(ures.intr, ures.intr) if ures.intr is not None else ures.fault[0]) if u_fault else None))
        else:
            for i in range(8):
                if self.regs[i] != ures.regs[i]:
                    diffs.append("%s: python=0x%08X unicorn=0x%08X" % (
                        ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"][i], self.regs[i], ures.regs[i]))
            if self.eip != ures.eip & M32:
                diffs.append("EIP: python=0x%08X unicorn=0x%08X" % (self.eip, ures.eip))
            mask = defined_flags(insn, count)
            if (self.eflags ^ ures.eflags) & mask:
                diffs.append("EFLAGS(defined bits %03X): python=%03X unicorn=%03X" % (
                    mask, self.eflags & mask, ures.eflags & mask))
            for a, size, val in ures.writes:
                try:
                    mine = self.mem.read_int(a, size)
                except Exception:
                    mine = None
                if mine != val:
                    # a later write of the same instruction may overwrite: check final bytes in unicorn
                    final = int.from_bytes(m.uc.mem_read(a, size), "little")
                    if mine != final:
                        diffs.append("mem[0x%08X]/%d: python=%s unicorn=0x%X" % (
                            a, size, "unmapped" if mine is None else "0x%X" % mine, final))
            # writes Python made that Unicorn didn't
            for a, old, new in self.mem.write_log[log_start:log_start + 256]:
                try:
                    theirs = bytes(m.uc.mem_read(a, len(new)))
                except Exception:
                    theirs = None
                if theirs is not None and theirs != bytes(new):
                    diffs.append("mem[0x%08X]: python wrote %s, unicorn has %s" % (a, bytes(new).hex(), theirs.hex()))
        m.last_gen = -1         # our memory changed: resync touched pages next time
        if diffs:
            self.ledger["mismatch"] += 1
            self.last_verify = "mismatch"
            self._note(addr, insn, diffs, pre_regs, pre_flags)
        else:
            self.ledger["verified"] += 1
            self.last_verify = "verified"
        if py_fault is not None:
            raise py_fault
        return info

    @staticmethod
    def _unverifiable(ures, insn, addr):
        kb = known_unicorn_bug(insn)
        if kb:
            return "known Unicorn bug: " + kb
        if ures.fault is not None and ures.fault[0] == "uc-error" and "INSN_INVALID" in ures.fault[2].upper().replace(" ", "_"):
            return "Unicorn rejects this encoding (%s)" % insn.text
        if ures.fault is None and ures.intr is None and ures.eip == addr and not insn.rep and \
                not (insn.op in ("jmp", "jcc", "loop", "loope", "loopne", "jecxz") and insn.ops and insn.ops[0][1] == addr) \
                and insn.op not in ("jmpind", "callind", "ret", "call"):
            return "Unicorn did not retire the instruction (store into the code block being executed)"
        return None

    def _note(self, addr, insn, diffs, regs, flags):
        if len(self.mismatches) < self.MAX_MISMATCHES:
            self.mismatches.append({"addr": "0x%08X" % addr, "insn": insn.text, "bytes": insn.hexbytes,
                                    "diffs": diffs[:6], "icount": self.icount,
                                    "pre": {"regs": ["0x%08X" % r for r in regs], "eflags": "0x%X" % flags}})


def make_cpu(mem, backend="python"):
    if backend == "python":
        return CPU(mem)
    if backend == "verify":
        return VerifyingCPU(mem)
    if backend == "unicorn":
        return UnicornCPU(mem)
    raise ValueError("unknown backend %r (python | verify | unicorn)" % backend)
