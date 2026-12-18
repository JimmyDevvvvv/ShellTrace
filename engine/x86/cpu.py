"""
x86-32 interpreter (user mode, flat memory model).

One call to step() runs exactly one instruction (a rep-prefixed string op
counts as one instruction, like a debugger's step-over) and returns a
StepInfo describing what happened: the decoded instruction, branch
outcome, and any notable events (cpuid, rdtsc, FPU GetPC, syscalls...).

Flag behaviour follows the Intel SDM and is checked against the real CPU
in tests/test_flags_native.py. Flags the SDM calls "undefined" are left in
a deterministic state; the tests skip them.

Not modeled (raise CpuFault with a clear kind): 16-bit addressing, far
calls/jumps, segment register loads, privileged instructions, x87
arithmetic (only the instruction-pointer bookkeeping that GetPC tricks
need), SSE/MMX.
"""

from .decoder import Decoder, DecodeError, EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI, REG32
from .memory import MemFault

M32 = 0xFFFFFFFF

CF = 1 << 0
PF = 1 << 2
AF = 1 << 4
ZF = 1 << 6
SF = 1 << 7
TF = 1 << 8
IF = 1 << 9
DF = 1 << 10
OF = 1 << 11
ARITH_FLAGS = CF | PF | AF | ZF | SF | OF

PARITY = [1 if bin(i).count("1") % 2 == 0 else 0 for i in range(256)]

MAX_REP = 1 << 24


class CpuFault(Exception):
    """kind: unmapped-read | unmapped-write | unmapped-exec | decode | divide |
    int3 | int | privileged | invalid-opcode | halt | rep-limit"""

    def __init__(self, kind, addr, detail=""):
        self.kind = kind
        self.addr = addr & M32
        self.detail = detail
        Exception.__init__(self, "%s at 0x%08X%s" % (kind, self.addr, (": " + detail) if detail else ""))


class StepInfo(object):
    __slots__ = ("insn", "branch", "events", "call_target", "jump_target", "is_ret")

    def __init__(self, insn):
        self.insn = insn
        self.branch = None        # (taken, target, fallthrough) for conditional branches
        self.events = []          # [(kind, dict)]
        self.call_target = None
        self.jump_target = None
        self.is_ret = False


def _sext(v, size):
    sign = 1 << (size * 8 - 1)
    return v - (sign << 1) if v & sign else v


class CPU(object):
    def __init__(self, mem):
        self.mem = mem
        self.regs = [0] * 8
        self.eip = 0
        self.eflags = 0x202
        self.fs_base = 0
        self.gs_base = 0
        self.fpu_ip = 0
        self.fpu_dp = 0
        self.tsc = 0x0000001234500000
        self.tsc_step = 120
        self.icount = 0
        self.decoder = Decoder()
        self._cache = {}
        self.next_eip = 0
        # Hooks the environment plugs in (all optional):
        self.cpuid_handler = None      # f(leaf, subleaf) -> (eax, ebx, ecx, edx)
        self.io_handler = None         # f(cpu, port, size, is_in, value) -> value
        self.syscall_handler = None    # f(cpu, kind) -> None (sets eax itself)
        self._dispatch = self._build_dispatch()

    # -- state ---------------------------------------------------------

    def snapshot(self):
        return (list(self.regs), self.eip, self.eflags, self.fpu_ip, self.fpu_dp,
                self.tsc, self.icount)

    def restore(self, snap):
        regs, self.eip, self.eflags, self.fpu_ip, self.fpu_dp, self.tsc, self.icount = snap
        self.regs = list(regs)

    def regs_dict(self):
        d = {REG32[i].upper(): self.regs[i] for i in range(8)}
        d["EIP"] = self.eip
        d["EFLAGS"] = self.eflags
        return d

    # -- operand access ------------------------------------------------

    def ea(self, op):
        a = op[6]
        if op[3] is not None:
            a += self.regs[op[3]]
        if op[4] is not None:
            a += self.regs[op[4]] * op[5]
        seg = op[2]
        if seg == 4:
            a += self.fs_base
        elif seg == 5:
            a += self.gs_base
        return a & M32

    def get_reg(self, size, n):
        if size == 4:
            return self.regs[n]
        if size == 2:
            return self.regs[n] & 0xFFFF
        if n < 4:
            return self.regs[n] & 0xFF
        return (self.regs[n - 4] >> 8) & 0xFF

    def set_reg(self, size, n, v):
        r = self.regs
        if size == 4:
            r[n] = v & M32
        elif size == 2:
            r[n] = (r[n] & 0xFFFF0000) | (v & 0xFFFF)
        elif n < 4:
            r[n] = (r[n] & 0xFFFFFF00) | (v & 0xFF)
        else:
            r[n - 4] = (r[n - 4] & 0xFFFF00FF) | ((v & 0xFF) << 8)

    def read_op(self, op):
        k = op[0]
        if k == "r":
            return self.get_reg(op[1], op[2])
        if k == "i":
            return op[2]
        if k == "m":
            return self.mem.read_int(self.ea(op), op[1])
        raise CpuFault("decode", self.eip, "bad operand kind %r" % (k,))

    def write_op(self, op, v):
        k = op[0]
        if k == "r":
            self.set_reg(op[1], op[2], v)
        elif k == "m":
            self.mem.write_int(self.ea(op), v, op[1])
        else:
            raise CpuFault("decode", self.eip, "write to non-writable operand")

    def push(self, v, size=4):
        esp = (self.regs[ESP] - size) & M32
        self.mem.write_int(esp, v, size)
        self.regs[ESP] = esp

    def pop(self, size=4):
        esp = self.regs[ESP]
        v = self.mem.read_int(esp, size)
        self.regs[ESP] = (esp + size) & M32
        return v

    # -- flags ---------------------------------------------------------

    def flag(self, f):
        return 1 if self.eflags & f else 0

    def _set_szp(self, f, res, size):
        if res == 0:
            f |= ZF
        if res & (1 << (size * 8 - 1)):
            f |= SF
        if PARITY[res & 0xFF]:
            f |= PF
        return f

    def alu(self, name, a, b, size):
        mask = (1 << (size * 8)) - 1
        sign = 1 << (size * 8 - 1)
        f = self.eflags & ~ARITH_FLAGS
        if name == "add" or name == "adc":
            c = (self.eflags & CF) if name == "adc" else 0
            full = a + b + c
            res = full & mask
            if full > mask:
                f |= CF
            if (a ^ res) & (b ^ res) & sign:
                f |= OF
            if (a ^ b ^ res) & 0x10:
                f |= AF
        elif name == "sub" or name == "cmp" or name == "sbb":
            c = (self.eflags & CF) if name == "sbb" else 0
            full = a - b - c
            res = full & mask
            if full < 0:
                f |= CF
            if (a ^ b) & (a ^ res) & sign:
                f |= OF
            if (a ^ b ^ res) & 0x10:
                f |= AF
        elif name == "and" or name == "test":
            res = a & b
        elif name == "or":
            res = a | b
        elif name == "xor":
            res = a ^ b
        else:
            raise CpuFault("decode", self.eip, "unknown alu op " + name)
        self.eflags = self._set_szp(f, res, size)
        return res

    def shift(self, name, a, count, size):
        bits = size * 8
        mask = (1 << bits) - 1
        sign = 1 << (bits - 1)
        count &= 31
        if count == 0:
            return a
        f = self.eflags
        if name == "shl":
            res = (a << count) & mask
            cf = (a >> (bits - count)) & 1 if count <= bits else 0
            f &= ~ARITH_FLAGS
            f = self._set_szp(f, res, size)
            if cf:
                f |= CF
            if ((res & sign) != 0) ^ cf:
                f |= OF
        elif name == "shr":
            res = a >> count
            cf = (a >> (count - 1)) & 1 if count <= bits else 0
            f &= ~ARITH_FLAGS
            f = self._set_szp(f, res, size)
            if cf:
                f |= CF
            if a & sign:
                f |= OF
        elif name == "sar":
            sa = _sext(a, size)
            res = (sa >> count) & mask
            cf = (sa >> (count - 1)) & 1 if count <= bits else (1 if sa < 0 else 0)
            f &= ~ARITH_FLAGS
            f = self._set_szp(f, res, size)
            if cf:
                f |= CF
        elif name == "rol":
            c = count % bits
            res = ((a << c) | (a >> (bits - c))) & mask if c else a
            cf = res & 1
            f &= ~(CF | OF)
            if cf:
                f |= CF
            if ((res >> (bits - 1)) & 1) ^ cf:
                f |= OF
        elif name == "ror":
            c = count % bits
            res = ((a >> c) | (a << (bits - c))) & mask if c else a
            msb = (res >> (bits - 1)) & 1
            f &= ~(CF | OF)
            if msb:
                f |= CF
            if msb ^ ((res >> (bits - 2)) & 1):
                f |= OF
        elif name == "rcl":
            c = count % (bits + 1)
            cf = f & CF
            res = a
            for _ in range(c):
                newcf = (res >> (bits - 1)) & 1
                res = ((res << 1) | cf) & mask
                cf = newcf
            f &= ~(CF | OF)
            if cf:
                f |= CF
            if ((res >> (bits - 1)) & 1) ^ cf:
                f |= OF
        elif name == "rcr":
            c = count % (bits + 1)
            cf = f & CF
            of = ((a >> (bits - 1)) & 1) ^ cf
            res = a
            for _ in range(c):
                newcf = res & 1
                res = (res >> 1) | (cf << (bits - 1))
                cf = newcf
            f &= ~(CF | OF)
            if cf:
                f |= CF
            if of:
                f |= OF
        else:
            raise CpuFault("decode", self.eip, "unknown shift " + name)
        self.eflags = f
        return res

    def cond(self, cc):
        f = self.eflags
        c = f & CF
        z = f & ZF
        s = (f >> 7) & 1
        o = (f >> 11) & 1
        p = f & PF
        if cc == 0:
            r = o
        elif cc == 1:
            r = not o
        elif cc == 2:
            r = c
        elif cc == 3:
            r = not c
        elif cc == 4:
            r = z
        elif cc == 5:
            r = not z
        elif cc == 6:
            r = c or z
        elif cc == 7:
            r = not (c or z)
        elif cc == 8:
            r = s
        elif cc == 9:
            r = not s
        elif cc == 10:
            r = p
        elif cc == 11:
            r = not p
        elif cc == 12:
            r = s != o
        elif cc == 13:
            r = s == o
        elif cc == 14:
            r = z or (s != o)
        else:
            r = (not z) and (s == o)
        return bool(r)

    # -- fetch / step --------------------------------------------------

    def fetch(self, addr):
        cached = self._cache.get(addr)
        try:
            code = self.mem.read_avail(addr, 16)
        except MemFault:
            raise CpuFault("unmapped-exec", addr)
        if cached is not None and code[:cached.length] == cached.raw:
            return cached
        try:
            insn = self.decoder.decode(code, addr)
        except DecodeError as e:
            raise CpuFault("decode", addr, str(e))
        self._cache[addr] = insn
        return insn

    def step(self):
        addr = self.eip
        insn = self.fetch(addr)
        self.next_eip = (addr + insn.length) & M32
        info = StepInfo(insn)
        try:
            self._dispatch[insn.op](insn, info)
        except MemFault as e:
            raise CpuFault("unmapped-" + e.access, e.addr, "during %s at 0x%08X" % (insn.text, addr))
        if insn.fpu and insn.op != "fnstenv":
            self.fpu_ip = addr
        self.eip = self.next_eip
        self.tsc += self.tsc_step
        self.icount += 1
        return info

    # -- instruction handlers ------------------------------------------

    def _build_dispatch(self):
        d = {}
        for n in ("add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "test"):
            d[n] = self._x_alu
        for n in ("rol", "ror", "rcl", "rcr", "shl", "shr", "sar"):
            d[n] = self._x_shift
        for n in ("movs", "cmps", "stos", "lods", "scas"):
            d[n] = self._x_string
        for n in ("bt", "bts", "btr", "btc"):
            d[n] = self._x_bt
        for n in ("loop", "loope", "loopne", "jecxz"):
            d[n] = self._x_loop
        d.update({
            "inc": self._x_incdec, "dec": self._x_incdec,
            "mov": self._x_mov, "movzx": self._x_movzx, "movsx": self._x_movsx,
            "lea": self._x_lea, "xchg": self._x_xchg,
            "push": self._x_push, "pop": self._x_pop,
            "pusha": self._x_pusha, "popa": self._x_popa,
            "pushf": self._x_pushf, "popf": self._x_popf,
            "sahf": self._x_sahf, "lahf": self._x_lahf,
            "not": self._x_not, "neg": self._x_neg,
            "mul": self._x_mul, "imul": self._x_imul1,
            "imul2": self._x_imul2, "imul3": self._x_imul3,
            "div": self._x_div, "idiv": self._x_div,
            "cwde": self._x_cwde, "cdq": self._x_cdq,
            "jmp": self._x_jmp, "jmpind": self._x_jmpind,
            "call": self._x_call, "callind": self._x_callind,
            "ret": self._x_ret, "jcc": self._x_jcc,
            "setcc": self._x_setcc, "cmovcc": self._x_cmovcc,
            "enter": self._x_enter, "leave": self._x_leave,
            "nop": self._x_nop, "fwait": self._x_nop, "fpu": self._x_fpu,
            "fnstenv": self._x_fnstenv,
            "clc": self._x_flagop, "stc": self._x_flagop, "cmc": self._x_flagop,
            "cld": self._x_flagop, "std": self._x_flagop,
            "cli": self._x_priv, "sti": self._x_priv,
            "hlt": self._x_hlt, "int3": self._x_int3, "int": self._x_int,
            "ud2": self._x_ud2, "sysenter": self._x_sysenter,
            "cpuid": self._x_cpuid, "rdtsc": self._x_rdtsc,
            "in": self._x_in, "out": self._x_out,
            "bswap": self._x_bswap, "bsf": self._x_bsf, "bsr": self._x_bsf,
            "xadd": self._x_xadd, "cmpxchg": self._x_cmpxchg,
        })
        return d

    def _x_alu(self, ins, info):
        dst, src = ins.ops
        a = self.read_op(dst)
        b = self.read_op(src)
        res = self.alu(ins.op, a, b, dst[1])
        if ins.op not in ("cmp", "test"):
            self.write_op(dst, res)

    def _x_incdec(self, ins, info):
        dst = ins.ops[0]
        cf = self.eflags & CF
        res = self.alu("add" if ins.op == "inc" else "sub", self.read_op(dst), 1, dst[1])
        self.eflags = (self.eflags & ~CF) | cf
        self.write_op(dst, res)

    def _x_shift(self, ins, info):
        dst, cnt = ins.ops
        count = self.read_op(cnt)
        res = self.shift(ins.op, self.read_op(dst), count, dst[1])
        if count & 31:
            self.write_op(dst, res)

    def _x_mov(self, ins, info):
        dst, src = ins.ops
        self.write_op(dst, self.read_op(src))

    def _x_movzx(self, ins, info):
        dst, src = ins.ops
        self.write_op(dst, self.read_op(src))

    def _x_movsx(self, ins, info):
        dst, src = ins.ops
        self.write_op(dst, _sext(self.read_op(src), src[1]) & ((1 << (dst[1] * 8)) - 1))

    def _x_lea(self, ins, info):
        dst, src = ins.ops
        a = src[6]
        if src[3] is not None:
            a += self.regs[src[3]]
        if src[4] is not None:
            a += self.regs[src[4]] * src[5]
        self.write_op(dst, a & M32)

    def _x_xchg(self, ins, info):
        a, b = ins.ops
        va = self.read_op(a)
        vb = self.read_op(b)
        self.write_op(a, vb)
        self.write_op(b, va)

    def _x_push(self, ins, info):
        op = ins.ops[0]
        size = op[1] if op[0] != "i" else op[1]
        self.push(self.read_op(op), size)

    def _x_pop(self, ins, info):
        op = ins.ops[0]
        v = self.pop(op[1])
        self.write_op(op, v)

    def _x_pusha(self, ins, info):
        sz = ins.size
        m = 0xFFFFFFFF if sz == 4 else 0xFFFF
        esp = self.regs[ESP]
        for r in (EAX, ECX, EDX, EBX):
            self.push(self.regs[r] & m, sz)
        self.push(esp & m, sz)
        for r in (EBP, ESI, EDI):
            self.push(self.regs[r] & m, sz)

    def _x_popa(self, ins, info):
        sz = ins.size
        for r in (EDI, ESI, EBP):
            v = self.pop(sz)
            self.regs[r] = v if sz == 4 else (self.regs[r] & 0xFFFF0000) | v
        self.pop(sz)
        for r in (EBX, EDX, ECX, EAX):
            v = self.pop(sz)
            self.regs[r] = v if sz == 4 else (self.regs[r] & 0xFFFF0000) | v

    def _x_pushf(self, ins, info):
        self.push(self.eflags & 0x00FCFFFF, ins.size)

    def _x_popf(self, ins, info):
        v = self.pop(ins.size)
        keep = CF | PF | AF | ZF | SF | TF | DF | OF | (1 << 18) | (1 << 21)
        self.eflags = (self.eflags & ~keep) | (v & keep) | 2

    def _x_sahf(self, ins, info):
        ah = (self.regs[EAX] >> 8) & 0xFF
        m = CF | PF | AF | ZF | SF
        self.eflags = (self.eflags & ~m) | (ah & m)

    def _x_lahf(self, ins, info):
        self.set_reg(1, 4, (self.eflags & 0xFF) | 2)

    def _x_not(self, ins, info):
        dst = ins.ops[0]
        self.write_op(dst, ~self.read_op(dst) & ((1 << (dst[1] * 8)) - 1))

    def _x_neg(self, ins, info):
        dst = ins.ops[0]
        a = self.read_op(dst)
        res = self.alu("sub", 0, a, dst[1])
        self.write_op(dst, res)

    def _x_mul(self, ins, info):
        src = ins.ops[0]
        size = src[1]
        b = self.read_op(src)
        if size == 1:
            r = (self.regs[EAX] & 0xFF) * b
            self.set_reg(2, EAX, r)
            hi = r >> 8
        elif size == 2:
            r = (self.regs[EAX] & 0xFFFF) * b
            self.set_reg(2, EAX, r)
            self.set_reg(2, EDX, r >> 16)
            hi = r >> 16
        else:
            r = self.regs[EAX] * b
            self.regs[EAX] = r & M32
            self.regs[EDX] = (r >> 32) & M32
            hi = r >> 32
        f = self.eflags & ~(CF | OF)
        if hi:
            f |= CF | OF
        self.eflags = f

    def _x_imul1(self, ins, info):
        src = ins.ops[0]
        size = src[1]
        b = _sext(self.read_op(src), size)
        bits = size * 8
        if size == 1:
            r = _sext(self.regs[EAX] & 0xFF, 1) * b
            self.set_reg(2, EAX, r & 0xFFFF)
        elif size == 2:
            r = _sext(self.regs[EAX] & 0xFFFF, 2) * b
            self.set_reg(2, EAX, r & 0xFFFF)
            self.set_reg(2, EDX, (r >> 16) & 0xFFFF)
        else:
            r = _sext(self.regs[EAX], 4) * b
            self.regs[EAX] = r & M32
            self.regs[EDX] = (r >> 32) & M32
        low = r & ((1 << bits) - 1)
        f = self.eflags & ~(CF | OF)
        if _sext(low, size) != r:
            f |= CF | OF
        self.eflags = f

    def _imul_trunc(self, a, b, size):
        r = _sext(a, size) * _sext(b, size)
        mask = (1 << (size * 8)) - 1
        low = r & mask
        f = self.eflags & ~(CF | OF)
        if _sext(low, size) != r:
            f |= CF | OF
        self.eflags = f
        return low

    def _x_imul2(self, ins, info):
        dst, src = ins.ops
        self.write_op(dst, self._imul_trunc(self.read_op(dst), self.read_op(src), dst[1]))

    def _x_imul3(self, ins, info):
        dst, src, imm = ins.ops
        self.write_op(dst, self._imul_trunc(self.read_op(src), imm[2], dst[1]))

    def _x_div(self, ins, info):
        src = ins.ops[0]
        size = src[1]
        signed = ins.op == "idiv"
        b = self.read_op(src)
        if size == 1:
            a = self.regs[EAX] & 0xFFFF
        elif size == 2:
            a = ((self.regs[EDX] & 0xFFFF) << 16) | (self.regs[EAX] & 0xFFFF)
        else:
            a = (self.regs[EDX] << 32) | self.regs[EAX]
        if b == 0:
            raise CpuFault("divide", ins.addr, "divide by zero")
        bits = size * 8
        if signed:
            sa = _sext(a, size * 2)
            sb = _sext(b, size)
            q = abs(sa) // abs(sb)
            if (sa < 0) != (sb < 0):
                q = -q
            r = sa - q * sb
            if not (-(1 << (bits - 1)) <= q < (1 << (bits - 1))):
                raise CpuFault("divide", ins.addr, "quotient overflow")
        else:
            q, r = divmod(a, b)
            if q >> bits:
                raise CpuFault("divide", ins.addr, "quotient overflow")
        mask = (1 << bits) - 1
        if size == 1:
            self.set_reg(1, 0, q & mask)
            self.set_reg(1, 4, r & mask)
        elif size == 2:
            self.set_reg(2, EAX, q & mask)
            self.set_reg(2, EDX, r & mask)
        else:
            self.regs[EAX] = q & M32
            self.regs[EDX] = r & M32

    def _x_cwde(self, ins, info):
        if ins.size == 4:
            self.regs[EAX] = _sext(self.regs[EAX] & 0xFFFF, 2) & M32
        else:
            self.set_reg(2, EAX, _sext(self.regs[EAX] & 0xFF, 1) & 0xFFFF)

    def _x_cdq(self, ins, info):
        if ins.size == 4:
            self.regs[EDX] = M32 if self.regs[EAX] & 0x80000000 else 0
        else:
            self.set_reg(2, EDX, 0xFFFF if self.regs[EAX] & 0x8000 else 0)

    def _x_jmp(self, ins, info):
        self.next_eip = ins.ops[0][1]
        info.jump_target = self.next_eip

    def _x_jmpind(self, ins, info):
        self.next_eip = self.read_op(ins.ops[0]) & M32
        info.jump_target = self.next_eip

    def _x_call(self, ins, info):
        target = ins.ops[0][1]
        self.push(self.next_eip)
        self.next_eip = target
        info.call_target = target

    def _x_callind(self, ins, info):
        target = self.read_op(ins.ops[0]) & M32
        self.push(self.next_eip)
        self.next_eip = target
        info.call_target = target

    def _x_ret(self, ins, info):
        ret = self.pop()
        if ins.ops:
            self.regs[ESP] = (self.regs[ESP] + ins.ops[0][2]) & M32
        self.next_eip = ret
        info.is_ret = True

    def _x_jcc(self, ins, info):
        target = ins.ops[0][1]
        fall = self.next_eip
        taken = self.cond(ins.cond)
        if taken:
            self.next_eip = target
        info.branch = (taken, target, fall)

    def _x_loop(self, ins, info):
        target = ins.ops[0][1]
        fall = self.next_eip
        if ins.op == "jecxz":
            taken = self.regs[ECX] == 0
        else:
            self.regs[ECX] = (self.regs[ECX] - 1) & M32
            taken = self.regs[ECX] != 0
            if ins.op == "loope":
                taken = taken and bool(self.eflags & ZF)
            elif ins.op == "loopne":
                taken = taken and not (self.eflags & ZF)
        if taken:
            self.next_eip = target
        info.branch = (taken, target, fall)

    def _x_setcc(self, ins, info):
        self.write_op(ins.ops[0], 1 if self.cond(ins.cond) else 0)

    def _x_cmovcc(self, ins, info):
        dst, src = ins.ops
        v = self.read_op(src)
        if self.cond(ins.cond):
            self.write_op(dst, v)

    def _x_enter(self, ins, info):
        frame = ins.ops[0][2]
        if ins.ops[1][2] != 0:
            raise CpuFault("decode", ins.addr, "enter with nesting level not supported")
        self.push(self.regs[EBP])
        self.regs[EBP] = self.regs[ESP]
        self.regs[ESP] = (self.regs[ESP] - frame) & M32

    def _x_leave(self, ins, info):
        self.regs[ESP] = self.regs[EBP]
        self.regs[EBP] = self.pop()

    def _x_nop(self, ins, info):
        pass

    def _x_fpu(self, ins, info):
        if ins.ops and ins.ops[0][0] == "m":
            self.fpu_dp = self.ea(ins.ops[0])
        info.events.append(("fpu", {"text": ins.text}))

    def _x_fnstenv(self, ins, info):
        a = self.ea(ins.ops[0])
        env = bytearray(28)
        env[0:4] = (0xFFFF037F).to_bytes(4, "little")
        env[4:8] = (0xFFFF0000).to_bytes(4, "little")
        env[8:12] = (0xFFFFFFFF).to_bytes(4, "little")
        env[12:16] = self.fpu_ip.to_bytes(4, "little")
        env[16:20] = (0x0000001B).to_bytes(4, "little")
        env[20:24] = self.fpu_dp.to_bytes(4, "little")
        env[24:28] = (0xFFFF0023).to_bytes(4, "little")
        self.mem.write(a, bytes(env))
        info.events.append(("getpc", {"technique": "fnstenv", "leaked_eip": self.fpu_ip}))

    def _x_flagop(self, ins, info):
        n = ins.op
        if n == "clc":
            self.eflags &= ~CF
        elif n == "stc":
            self.eflags |= CF
        elif n == "cmc":
            self.eflags ^= CF
        elif n == "cld":
            self.eflags &= ~DF
        elif n == "std":
            self.eflags |= DF

    def _x_priv(self, ins, info):
        raise CpuFault("privileged", ins.addr, ins.text)

    def _x_hlt(self, ins, info):
        raise CpuFault("halt", ins.addr)

    def _x_int3(self, ins, info):
        raise CpuFault("int3", ins.addr)

    def _x_ud2(self, ins, info):
        raise CpuFault("invalid-opcode", ins.addr, "ud2")

    def _x_int(self, ins, info):
        n = ins.ops[0][2]
        if n == 0x2E and self.syscall_handler:
            info.events.append(("syscall", {"via": "int 0x2e", "number": self.regs[EAX]}))
            self.syscall_handler(self, "int2e")
            return
        raise CpuFault("int", ins.addr, "int 0x%x" % n)

    def _x_sysenter(self, ins, info):
        if not self.syscall_handler:
            raise CpuFault("privileged", ins.addr, "sysenter")
        info.events.append(("syscall", {"via": "sysenter", "number": self.regs[EAX]}))
        self.syscall_handler(self, "sysenter")
        # Windows returns from sysenter through the return address the
        # caller left at [edx] (KiFastSystemCall convention).
        edx = self.regs[EDX]
        self.next_eip = self.mem.u32(edx)
        self.regs[ESP] = (edx + 4) & M32

    def _x_cpuid(self, ins, info):
        leaf = self.regs[EAX]
        sub = self.regs[ECX]
        if self.cpuid_handler:
            a, b, c, d = self.cpuid_handler(leaf, sub)
        else:
            a = b = c = d = 0
        self.regs[EAX], self.regs[EBX], self.regs[ECX], self.regs[EDX] = a & M32, b & M32, c & M32, d & M32
        info.events.append(("cpuid", {"leaf": leaf, "subleaf": sub, "result": [a, b, c, d]}))

    def _x_rdtsc(self, ins, info):
        self.regs[EAX] = self.tsc & M32
        self.regs[EDX] = (self.tsc >> 32) & M32
        info.events.append(("rdtsc", {"value": self.tsc}))

    def _x_in(self, ins, info):
        dst, port = ins.ops
        p = self.read_op(port)
        if not self.io_handler:
            raise CpuFault("privileged", ins.addr, ins.text)
        v = self.io_handler(self, p, dst[1], True, None)
        self.write_op(dst, v)
        info.events.append(("io", {"port": p, "dir": "in"}))

    def _x_out(self, ins, info):
        port, src = ins.ops
        p = self.read_op(port)
        if not self.io_handler:
            raise CpuFault("privileged", ins.addr, ins.text)
        self.io_handler(self, p, src[1], False, self.read_op(src))
        info.events.append(("io", {"port": p, "dir": "out"}))

    def _x_bswap(self, ins, info):
        r = ins.ops[0][2]
        self.regs[r] = int.from_bytes(self.regs[r].to_bytes(4, "little"), "big")

    def _x_bsf(self, ins, info):
        dst, src = ins.ops
        v = self.read_op(src)
        if v == 0:
            self.eflags |= ZF
            return
        self.eflags &= ~ZF
        if ins.op == "bsf":
            idx = (v & -v).bit_length() - 1
        else:
            idx = v.bit_length() - 1
        self.write_op(dst, idx)

    def _x_bt(self, ins, info):
        dst, src = ins.ops
        size = dst[1]
        bits = size * 8
        off = self.read_op(src)
        if dst[0] == "m" and src[0] == "r":
            soff = _sext(off, size)
            addr = (self.ea(dst) + (soff >> 3)) & M32
            bit = soff & 7
            byte = self.mem.u8(addr)
            cf = (byte >> bit) & 1
            if ins.op == "bts":
                self.mem.write_int(addr, byte | (1 << bit), 1)
            elif ins.op == "btr":
                self.mem.write_int(addr, byte & ~(1 << bit), 1)
            elif ins.op == "btc":
                self.mem.write_int(addr, byte ^ (1 << bit), 1)
        else:
            bit = off % bits
            v = self.read_op(dst)
            cf = (v >> bit) & 1
            if ins.op == "bts":
                self.write_op(dst, v | (1 << bit))
            elif ins.op == "btr":
                self.write_op(dst, v & ~(1 << bit))
            elif ins.op == "btc":
                self.write_op(dst, v ^ (1 << bit))
        self.eflags = (self.eflags & ~CF) | (CF if cf else 0)

    def _x_xadd(self, ins, info):
        dst, src = ins.ops
        a = self.read_op(dst)
        b = self.read_op(src)
        res = self.alu("add", a, b, dst[1])
        if dst[0] == "m":
            # the address is fixed before the register is written: xadd [ebx],bl
            # must not store through the updated EBX (found by difffuzz vs Unicorn)
            addr = self.ea(dst)
            self.write_op(src, a)
            self.mem.write_int(addr, res, dst[1])
        else:
            self.write_op(src, a)
            self.write_op(dst, res)

    def _x_cmpxchg(self, ins, info):
        dst, src = ins.ops
        size = dst[1]
        acc = self.get_reg(size, EAX)
        d = self.read_op(dst)
        self.alu("cmp", acc, d, size)
        if acc == d:
            self.write_op(dst, self.read_op(src))
        else:
            self.set_reg(size, EAX, d)

    def _x_string(self, ins, info):
        size = ins.size
        step = -size if self.eflags & DF else size
        rep = ins.rep
        op = ins.op
        regs = self.regs
        mem = self.mem
        src_base = self.fs_base if ins.seg == 4 else (self.gs_base if ins.seg == 5 else 0)
        if rep is not None and regs[ECX] == 0:
            return
        # Fast paths for the bulk-copy/fill idioms.
        if rep == "rep" and step > 0 and op in ("stos", "movs"):
            n = regs[ECX]
            if n > MAX_REP:
                raise CpuFault("rep-limit", ins.addr, "rep count %d" % n)
            total = n * size
            if op == "stos":
                pattern = (regs[EAX] & ((1 << (size * 8)) - 1)).to_bytes(size, "little")
                mem.write(regs[EDI], pattern * n)
                regs[EDI] = (regs[EDI] + total) & M32
                regs[ECX] = 0
                return
            src = (regs[ESI] + src_base) & M32
            dst = regs[EDI]
            if abs(dst - src) >= total:
                mem.write(dst, mem.read(src, total))
                regs[ESI] = (regs[ESI] + total) & M32
                regs[EDI] = (regs[EDI] + total) & M32
                regs[ECX] = 0
                return
        iterations = 0
        while True:
            if op == "movs":
                mem.write_int(regs[EDI], mem.read_int((regs[ESI] + src_base) & M32, size), size)
                regs[ESI] = (regs[ESI] + step) & M32
                regs[EDI] = (regs[EDI] + step) & M32
            elif op == "stos":
                mem.write_int(regs[EDI], self.get_reg(size, EAX), size)
                regs[EDI] = (regs[EDI] + step) & M32
            elif op == "lods":
                self.set_reg(size, EAX, mem.read_int((regs[ESI] + src_base) & M32, size))
                regs[ESI] = (regs[ESI] + step) & M32
            elif op == "scas":
                self.alu("cmp", self.get_reg(size, EAX), mem.read_int(regs[EDI], size), size)
                regs[EDI] = (regs[EDI] + step) & M32
            elif op == "cmps":
                self.alu("cmp", mem.read_int((regs[ESI] + src_base) & M32, size),
                         mem.read_int(regs[EDI], size), size)
                regs[ESI] = (regs[ESI] + step) & M32
                regs[EDI] = (regs[EDI] + step) & M32
            if rep is None:
                break
            regs[ECX] = (regs[ECX] - 1) & M32
            if regs[ECX] == 0:
                break
            if op in ("cmps", "scas"):
                z = self.eflags & ZF
                if rep == "rep" and not z:
                    break
                if rep == "repne" and z:
                    break
            iterations += 1
            if iterations > MAX_REP:
                raise CpuFault("rep-limit", ins.addr, "more than %d iterations" % MAX_REP)
