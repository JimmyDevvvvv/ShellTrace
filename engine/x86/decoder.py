"""
x86-32 instruction decoder.

Turns bytes into an Insn: a canonical operation name, typed operands and
Intel-syntax text (formatted to match `objdump -M intel`, so the decoder
can be checked against objdump in the test suite).

Operand tuples (plain tuples, for speed):
    ('r', size, regnum)                       register
    ('i', size, value)                        immediate (already masked to size)
    ('m', size, seg, base, index, scale, disp, has_disp)   memory
    ('j', target)                             branch target (absolute)
    ('st', n)                                 x87 stack register st(n)

Coverage is what real-world 32-bit Windows shellcode leans on: integer
ALU, moves, stack ops, all branches, string ops with rep prefixes,
shifts/rotates, mul/div, setcc/cmovcc, bit tests, cpuid/rdtsc, in/out, int,
and the x87 subset used by GetPC tricks (fnstenv after any FPU op).
"""

REG32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"]
REG8 = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]
SEGS = ["es", "cs", "ss", "ds", "fs", "gs"]
CC = ["o", "no", "b", "ae", "e", "ne", "be", "a", "s", "ns", "p", "np", "l", "ge", "le", "g"]
ALU = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
SHIFTS = ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"]
GRP3 = ["test", "test", "not", "neg", "mul", "imul", "div", "idiv"]
SIZEWORD = {1: "BYTE", 2: "WORD", 4: "DWORD", 6: "FWORD", 8: "QWORD", 10: "TBYTE"}

SEG_PREFIX = {0x26: 0, 0x2E: 1, 0x36: 2, 0x3E: 3, 0x64: 4, 0x65: 5}

EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI = range(8)


class DecodeError(Exception):
    pass


class Insn(object):
    __slots__ = ("addr", "length", "raw", "op", "ops", "size", "cond", "rep",
                 "seg", "text", "fpu")

    def __init__(self):
        self.ops = ()
        self.size = 4
        self.cond = None
        self.rep = None
        self.seg = None
        self.fpu = False

    @property
    def mnemonic(self):
        return self.text.split(" ", 1)[0]

    @property
    def hexbytes(self):
        return " ".join("%02X" % b for b in self.raw)


def regname(size, n):
    if size == 4:
        return REG32[n]
    if size == 2:
        return REG16[n]
    return REG8[n]


def _s8(b):
    return b - 0x100 if b & 0x80 else b


def _mask(size):
    return (1 << (size * 8)) - 1


def fmt_operand(op, insn=None, no_size=False):
    kind = op[0]
    if kind == "r":
        return regname(op[1], op[2])
    if kind == "i":
        return "0x%x" % op[2]
    if kind == "j":
        return "0x%x" % op[1]
    if kind == "st":
        return "st" if op[1] == 0 else "st(%d)" % op[1]
    # memory
    _, size, seg, base, index, scale, disp, has_disp = op
    parts = ""
    if base is not None:
        parts = REG32[base]
    if index is not None:
        parts += ("+" if parts else "") + "%s*%d" % (REG32[index], scale)
    if base is None and index is None:
        inner = "0x%x" % (disp & 0xFFFFFFFF)
        bracket = False
    else:
        if has_disp or base is None:
            d = disp
            if d < 0:
                parts += "-0x%x" % (-d)
            else:
                parts += "+0x%x" % d
        inner = parts
        bracket = True
    if seg is not None:
        segtxt = SEGS[seg] + ":"
    elif not bracket:
        segtxt = "ds:"
    else:
        segtxt = ""
    body = segtxt + ("[" + inner + "]" if bracket else inner)
    if no_size or size not in SIZEWORD:
        return body
    return SIZEWORD[size] + " PTR " + body


class Decoder(object):
    def __init__(self):
        pass

    def decode(self, code, addr):
        """code: bytes starting at addr (up to 16). Returns Insn."""
        try:
            return self._decode(code, addr)
        except IndexError:
            raise DecodeError("truncated instruction at 0x%08X" % addr)

    # ------------------------------------------------------------------

    def _modrm(self, code, pos, size, seg):
        modrm = code[pos]
        pos += 1
        mod = modrm >> 6
        reg = (modrm >> 3) & 7
        rm = modrm & 7
        if mod == 3:
            return ("r", size, rm), reg, pos
        base = index = None
        scale = 1
        disp = 0
        has_disp = False
        if rm == 4:
            sib = code[pos]
            pos += 1
            scale = 1 << (sib >> 6)
            idx = (sib >> 3) & 7
            b = sib & 7
            if idx != 4:
                index = idx
            if b == 5 and mod == 0:
                disp = int.from_bytes(code[pos:pos + 4], "little", signed=True)
                if len(code[pos:pos + 4]) < 4:
                    raise IndexError
                pos += 4
                has_disp = True
            else:
                base = b
        elif rm == 5 and mod == 0:
            if len(code[pos:pos + 4]) < 4:
                raise IndexError
            disp = int.from_bytes(code[pos:pos + 4], "little")
            pos += 4
            has_disp = True
        else:
            base = rm
        if mod == 1:
            disp = _s8(code[pos])
            pos += 1
            has_disp = True
        elif mod == 2:
            if len(code[pos:pos + 4]) < 4:
                raise IndexError
            disp = int.from_bytes(code[pos:pos + 4], "little", signed=True)
            pos += 4
            has_disp = True
        return ("m", size, seg, base, index, scale, disp, has_disp), reg, pos

    def _imm(self, code, pos, size):
        if len(code) < pos + size:
            raise IndexError
        return int.from_bytes(code[pos:pos + size], "little"), pos + size

    def _decode(self, code, addr):
        ins = Insn()
        ins.addr = addr
        pos = 0
        opsize = 4
        seg = None
        rep = None
        while True:
            b = code[pos]
            if b == 0x66:
                opsize = 2
            elif b in SEG_PREFIX:
                seg = SEG_PREFIX[b]
            elif b == 0xF3:
                rep = "rep"
            elif b == 0xF2:
                rep = "repne"
            elif b == 0xF0:
                pass  # lock: no meaning for a single-threaded emulator
            elif b == 0x67:
                raise DecodeError("address-size prefix (16-bit addressing) not supported")
            else:
                break
            pos += 1
            if pos > 14:
                raise DecodeError("too many prefixes")
        ins.seg = seg
        ins.rep = rep
        ins.size = opsize
        op = code[pos]
        pos += 1
        text = None
        V = opsize

        if op < 0x40 and (op & 7) < 6:
            alu = ALU[op >> 3]
            form = op & 7
            if form == 0:
                rm, reg, pos = self._modrm(code, pos, 1, seg)
                ins.ops = (rm, ("r", 1, reg))
            elif form == 1:
                rm, reg, pos = self._modrm(code, pos, V, seg)
                ins.ops = (rm, ("r", V, reg))
            elif form == 2:
                rm, reg, pos = self._modrm(code, pos, 1, seg)
                ins.ops = (("r", 1, reg), rm)
            elif form == 3:
                rm, reg, pos = self._modrm(code, pos, V, seg)
                ins.ops = (("r", V, reg), rm)
            elif form == 4:
                imm, pos = self._imm(code, pos, 1)
                ins.ops = (("r", 1, 0), ("i", 1, imm))
            else:
                imm, pos = self._imm(code, pos, V)
                ins.ops = (("r", V, 0), ("i", V, imm))
            ins.op = alu
        elif 0x40 <= op <= 0x4F:
            ins.op = "inc" if op < 0x48 else "dec"
            ins.ops = (("r", V, op & 7),)
        elif 0x50 <= op <= 0x57:
            ins.op = "push"
            ins.ops = (("r", V, op & 7),)
        elif 0x58 <= op <= 0x5F:
            ins.op = "pop"
            ins.ops = (("r", V, op & 7),)
        elif op == 0x60:
            ins.op = "pusha"
            text = "pusha" if V == 4 else "pushaw"
        elif op == 0x61:
            ins.op = "popa"
            text = "popa" if V == 4 else "popaw"
        elif op == 0x68:
            imm, pos = self._imm(code, pos, V)
            ins.op = "push"
            ins.ops = (("i", V, imm),)
            if V == 2:
                text = "pushw 0x%x" % imm
        elif op == 0x6A:
            imm, pos = self._imm(code, pos, 1)
            ins.op = "push"
            ins.ops = (("i", V, _s8(imm) & _mask(V)),)
            if V == 2:
                text = "pushw 0x%x" % ins.ops[0][2]
        elif op == 0x69 or op == 0x6B:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            if op == 0x69:
                imm, pos = self._imm(code, pos, V)
            else:
                imm, pos = self._imm(code, pos, 1)
                imm = _s8(imm) & _mask(V)
            ins.op = "imul3"
            ins.ops = (("r", V, reg), rm, ("i", V, imm))
            text = "imul " + ",".join(fmt_operand(o) for o in ins.ops)
        elif 0x70 <= op <= 0x7F:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel = _s8(code[pos])
            pos += 1
            ins.op = "jcc"
            ins.cond = op & 0xF
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
            text = "j" + CC[ins.cond] + " " + fmt_operand(ins.ops[0])
        elif op in (0x80, 0x81, 0x82, 0x83):
            size = 1 if op in (0x80, 0x82) else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            if op == 0x81:
                imm, pos = self._imm(code, pos, V)
            else:
                imm, pos = self._imm(code, pos, 1)
                if op == 0x83:
                    imm = _s8(imm) & _mask(V)
            ins.op = ALU[reg]
            ins.ops = (rm, ("i", size, imm))
        elif op in (0x84, 0x85):
            size = 1 if op == 0x84 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = "test"
            ins.ops = (rm, ("r", size, reg))
        elif op in (0x86, 0x87):
            size = 1 if op == 0x86 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = "xchg"
            ins.ops = (rm, ("r", size, reg))
        elif 0x88 <= op <= 0x8B:
            size = 1 if op in (0x88, 0x8A) else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = "mov"
            ins.ops = (rm, ("r", size, reg)) if op <= 0x89 else (("r", size, reg), rm)
        elif op == 0x8D:
            rm, reg, pos = self._modrm(code, pos, V, None)
            if rm[0] != "m":
                raise DecodeError("lea with register operand")
            ins.op = "lea"
            ins.ops = (("r", V, reg), rm)
            text = "lea %s,%s" % (regname(V, reg), fmt_operand(rm, no_size=True))
        elif op == 0x8F:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            if reg != 0:
                raise DecodeError("bad 8F /%d" % reg)
            ins.op = "pop"
            ins.ops = (rm,)
        elif op == 0x90:
            ins.op = "nop"
            text = "nop" if rep is None else ("pause" if rep == "rep" else "nop")
        elif 0x91 <= op <= 0x97:
            ins.op = "xchg"
            ins.ops = (("r", V, op & 7), ("r", V, 0))
        elif op == 0x98:
            ins.op = "cwde"
            text = "cwde" if V == 4 else "cbw"
        elif op == 0x99:
            ins.op = "cdq"
            text = "cdq" if V == 4 else "cwd"
        elif op == 0x9B:
            ins.op = "fwait"
            text = "fwait"
        elif op == 0x9C:
            ins.op = "pushf"
            text = "pushf" if V == 4 else "pushfw"
        elif op == 0x9D:
            ins.op = "popf"
            text = "popf" if V == 4 else "popfw"
        elif op == 0x9E:
            ins.op = "sahf"
            text = "sahf"
        elif op == 0x9F:
            ins.op = "lahf"
            text = "lahf"
        elif 0xA0 <= op <= 0xA3:
            size = 1 if op in (0xA0, 0xA2) else V
            moff, pos = self._imm(code, pos, 4)
            mem = ("m", size, seg, None, None, 1, moff, True)
            reg = ("r", size, 0)
            ins.op = "mov"
            ins.ops = (reg, mem) if op <= 0xA1 else (mem, reg)
            memtxt = fmt_operand(mem, no_size=True)
            text = "mov " + (("%s,%s" % (regname(size, 0), memtxt)) if op <= 0xA1
                             else ("%s,%s" % (memtxt, regname(size, 0))))
        elif 0xA4 <= op <= 0xAF and op not in (0xA8, 0xA9):
            size = 1 if (op & 1) == 0 else V
            names = {0xA4: "movs", 0xA6: "cmps", 0xAA: "stos", 0xAC: "lods", 0xAE: "scas"}
            base = names[op & 0xFE]
            ins.op = base
            ins.size = size
            suffix = {1: "b", 2: "w", 4: "d"}[size]
            prefix = ""
            if rep == "rep":
                prefix = "repz " if base in ("cmps", "scas") else "rep "
            elif rep == "repne":
                prefix = "repnz "
            text = prefix + base + suffix
        elif op in (0xA8, 0xA9):
            size = 1 if op == 0xA8 else V
            imm, pos = self._imm(code, pos, size)
            ins.op = "test"
            ins.ops = (("r", size, 0), ("i", size, imm))
        elif 0xB0 <= op <= 0xB7:
            imm, pos = self._imm(code, pos, 1)
            ins.op = "mov"
            ins.ops = (("r", 1, op & 7), ("i", 1, imm))
        elif 0xB8 <= op <= 0xBF:
            imm, pos = self._imm(code, pos, V)
            ins.op = "mov"
            ins.ops = (("r", V, op & 7), ("i", V, imm))
        elif op in (0xC0, 0xC1, 0xD0, 0xD1, 0xD2, 0xD3):
            size = 1 if op in (0xC0, 0xD0, 0xD2) else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            if op in (0xC0, 0xC1):
                cnt, pos = self._imm(code, pos, 1)
                count = ("i", 1, cnt)
            elif op in (0xD0, 0xD1):
                count = ("i", 1, 1)
            else:
                count = ("r", 1, ECX)
            ins.op = SHIFTS[reg]
            ins.ops = (rm, count)
            if op in (0xD0, 0xD1):
                text = "%s %s,1" % (SHIFTS[reg], fmt_operand(rm))
        elif op == 0xC2:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            imm, pos = self._imm(code, pos, 2)
            ins.op = "ret"
            ins.ops = (("i", 2, imm),)
        elif op == 0xC3:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            ins.op = "ret"
            text = "repz ret" if rep == "rep" else "ret"
        elif op in (0xC6, 0xC7):
            size = 1 if op == 0xC6 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            if reg != 0:
                raise DecodeError("bad C6/C7 /%d" % reg)
            imm, pos = self._imm(code, pos, size)
            ins.op = "mov"
            ins.ops = (rm, ("i", size, imm))
        elif op == 0xC8:
            frame, pos = self._imm(code, pos, 2)
            level, pos = self._imm(code, pos, 1)
            ins.op = "enter"
            ins.ops = (("i", 2, frame), ("i", 1, level))
        elif op == 0xC9:
            if V == 2:
                raise DecodeError("16-bit leave not supported")
            ins.op = "leave"
            text = "leave"
        elif op == 0xCC:
            ins.op = "int3"
            text = "int3"
        elif op == 0xCD:
            imm, pos = self._imm(code, pos, 1)
            ins.op = "int"
            ins.ops = (("i", 1, imm),)
        elif 0xD8 <= op <= 0xDF:
            pos = self._fpu(ins, code, pos, op, seg)
            text = ins.text
        elif op in (0xE0, 0xE1, 0xE2, 0xE3):
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel = _s8(code[pos])
            pos += 1
            ins.op = ["loopne", "loope", "loop", "jecxz"][op - 0xE0]
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
        elif op in (0xE4, 0xE5, 0xEC, 0xED):
            size = 1 if op in (0xE4, 0xEC) else V
            if op in (0xE4, 0xE5):
                port, pos = self._imm(code, pos, 1)
                ins.ops = (("r", size, 0), ("i", 1, port))
            else:
                ins.ops = (("r", size, 0), ("r", 2, EDX))
            ins.op = "in"
        elif op in (0xE6, 0xE7, 0xEE, 0xEF):
            size = 1 if op in (0xE6, 0xEE) else V
            if op in (0xE6, 0xE7):
                port, pos = self._imm(code, pos, 1)
                ins.ops = (("i", 1, port), ("r", size, 0))
            else:
                ins.ops = (("r", 2, EDX), ("r", size, 0))
            ins.op = "out"
        elif op == 0xE8:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel, pos = self._imm(code, pos, 4)
            ins.op = "call"
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
        elif op == 0xE9:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel, pos = self._imm(code, pos, 4)
            ins.op = "jmp"
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
        elif op == 0xEB:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel = _s8(code[pos])
            pos += 1
            ins.op = "jmp"
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
        elif op == 0xF4:
            ins.op = "hlt"
            text = "hlt"
        elif op == 0xF5:
            ins.op = "cmc"
            text = "cmc"
        elif op in (0xF6, 0xF7):
            size = 1 if op == 0xF6 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = GRP3[reg]
            if reg in (0, 1):
                imm, pos = self._imm(code, pos, size)
                ins.ops = (rm, ("i", size, imm))
            else:
                ins.ops = (rm,)
        elif 0xF8 <= op <= 0xFD:
            ins.op = ["clc", "stc", "cli", "sti", "cld", "std"][op - 0xF8]
            text = ins.op
        elif op == 0xFE:
            rm, reg, pos = self._modrm(code, pos, 1, seg)
            if reg > 1:
                raise DecodeError("bad FE /%d" % reg)
            ins.op = "inc" if reg == 0 else "dec"
            ins.ops = (rm,)
        elif op == 0xFF:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            if reg == 0:
                ins.op = "inc"
            elif reg == 1:
                ins.op = "dec"
            elif reg in (2, 4) and V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            elif reg == 2:
                ins.op = "callind"
                text = "call " + fmt_operand(rm)
            elif reg == 4:
                ins.op = "jmpind"
                text = "jmp " + fmt_operand(rm)
            elif reg == 6:
                ins.op = "push"
            else:
                raise DecodeError("unsupported FF /%d (far call/jmp)" % reg)
            ins.ops = (rm,)
        elif op == 0x0F:
            pos = self._twobyte(ins, code, pos, V, seg, addr)
            text = ins.text if getattr(ins, "text", None) else None
        else:
            raise DecodeError("unsupported opcode 0x%02X at 0x%08X" % (op, addr))

        ins.length = pos
        ins.raw = bytes(code[:pos])
        if text is None:
            if ins.ops:
                text = ins.op + " " + ",".join(fmt_operand(o) for o in ins.ops)
            else:
                text = ins.op
        ins.text = text
        return ins

    # ------------------------------------------------------------------

    def _twobyte(self, ins, code, pos, V, seg, addr):
        op = code[pos]
        pos += 1
        ins.text = None
        if 0x80 <= op <= 0x8F:
            if V == 2:
                raise DecodeError("16-bit near branch (operand-size prefix) not supported")
            rel, pos = self._imm(code, pos, 4)
            ins.op = "jcc"
            ins.cond = op & 0xF
            ins.ops = (("j", (addr + pos + rel) & 0xFFFFFFFF),)
            ins.text = "j" + CC[ins.cond] + " " + fmt_operand(ins.ops[0])
        elif 0x90 <= op <= 0x9F:
            rm, reg, pos = self._modrm(code, pos, 1, seg)
            ins.op = "setcc"
            ins.cond = op & 0xF
            ins.ops = (rm,)
            ins.text = "set" + CC[ins.cond] + " " + fmt_operand(rm)
        elif 0x40 <= op <= 0x4F:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            ins.op = "cmovcc"
            ins.cond = op & 0xF
            ins.ops = (("r", V, reg), rm)
            ins.text = "cmov" + CC[ins.cond] + " " + ",".join(fmt_operand(o) for o in ins.ops)
        elif op == 0x31:
            ins.op = "rdtsc"
            ins.text = "rdtsc"
        elif op == 0xA2:
            ins.op = "cpuid"
            ins.text = "cpuid"
        elif op == 0x0B:
            ins.op = "ud2"
            ins.text = "ud2"
        elif op == 0x34:
            ins.op = "sysenter"
            ins.text = "sysenter"
        elif op == 0x1F:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            ins.op = "nop"
            ins.ops = (rm,)
            ins.text = "nop " + fmt_operand(rm)
        elif op in (0xA3, 0xAB, 0xB3, 0xBB):
            rm, reg, pos = self._modrm(code, pos, V, seg)
            ins.op = {0xA3: "bt", 0xAB: "bts", 0xB3: "btr", 0xBB: "btc"}[op]
            ins.ops = (rm, ("r", V, reg))
        elif op == 0xBA:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            if reg < 4:
                raise DecodeError("bad 0F BA /%d" % reg)
            imm, pos = self._imm(code, pos, 1)
            ins.op = ["bt", "bts", "btr", "btc"][reg - 4]
            ins.ops = (rm, ("i", 1, imm))
        elif op == 0xAF:
            rm, reg, pos = self._modrm(code, pos, V, seg)
            ins.op = "imul2"
            ins.ops = (("r", V, reg), rm)
            ins.text = "imul " + ",".join(fmt_operand(o) for o in ins.ops)
        elif op in (0xB6, 0xB7, 0xBE, 0xBF):
            srcsize = 1 if op in (0xB6, 0xBE) else 2
            rm, reg, pos = self._modrm(code, pos, srcsize, seg)
            ins.op = "movzx" if op in (0xB6, 0xB7) else "movsx"
            ins.ops = (("r", V, reg), rm)
        elif op in (0xBC, 0xBD):
            rm, reg, pos = self._modrm(code, pos, V, seg)
            ins.op = "bsf" if op == 0xBC else "bsr"
            ins.ops = (("r", V, reg), rm)
        elif op in (0xC0, 0xC1):
            size = 1 if op == 0xC0 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = "xadd"
            ins.ops = (rm, ("r", size, reg))
        elif op in (0xB0, 0xB1):
            size = 1 if op == 0xB0 else V
            rm, reg, pos = self._modrm(code, pos, size, seg)
            ins.op = "cmpxchg"
            ins.ops = (rm, ("r", size, reg))
        elif 0xC8 <= op <= 0xCF:
            ins.op = "bswap"
            ins.ops = (("r", 4, op & 7),)
        else:
            raise DecodeError("unsupported opcode 0F %02X at 0x%08X" % (op, addr))
        return pos

    # x87: enough to keep instruction lengths right, give readable names,
    # and support the fnstenv GetPC trick. Arithmetic is not modeled.
    _D9_REG = {0xD0: "fnop", 0xE0: "fchs", 0xE1: "fabs", 0xE4: "ftst", 0xE5: "fxam",
               0xE8: "fld1", 0xE9: "fldl2t", 0xEA: "fldl2e", 0xEB: "fldpi",
               0xEC: "fldlg2", 0xED: "fldln2", 0xEE: "fldz", 0xF6: "fdecstp",
               0xF7: "fincstp", 0xFA: "fsqrt", 0xFC: "frndint", 0xFE: "fsin", 0xFF: "fcos"}
    _D9_MEM = {0: ("fld", 4), 2: ("fst", 4), 3: ("fstp", 4), 4: ("fldenv", 0),
               5: ("fldcw", 2), 6: ("fnstenv", 0), 7: ("fnstcw", 2)}
    _ARITH = ["fadd", "fmul", "fcom", "fcomp", "fsub", "fsubr", "fdiv", "fdivr"]

    def _fpu(self, ins, code, pos, op, seg):
        modrm = code[pos]
        mod = modrm >> 6
        reg = (modrm >> 3) & 7
        rm = modrm & 7
        ins.fpu = True
        if mod == 3:
            pos += 1
            st = ("st", rm)
            name = None
            ops = ()
            if op == 0xD9:
                if modrm in self._D9_REG:
                    name = self._D9_REG[modrm]
                elif reg == 0:
                    name, ops = "fld", (st,)
                elif reg == 1:
                    name, ops = "fxch", (st,)
            elif op == 0xDA:
                name = ["fcmovb", "fcmove", "fcmovbe", "fcmovu"][reg] if reg < 4 else None
                ops = (("st", 0), st)
            elif op == 0xDB:
                if reg < 4:
                    name = ["fcmovnb", "fcmovne", "fcmovnbe", "fcmovnu"][reg]
                    ops = (("st", 0), st)
                elif modrm == 0xE2:
                    name = "fnclex"
                elif modrm == 0xE3:
                    name = "fninit"
            elif op == 0xDD:
                if reg == 3:
                    name, ops = "fstp", (st,)
                elif reg == 2:
                    name, ops = "fst", (st,)
                elif reg == 0:
                    name, ops = "ffree", (st,)
            elif op == 0xD8:
                name = self._ARITH[reg]
                ops = (st,) if reg in (2, 3) else (("st", 0), st)
            elif op == 0xDC:
                # DC register forms swap sub/subr and div/divr (Intel SDM);
                # DC D0-DF are undocumented aliases, treated as invalid.
                if reg in (2, 3):
                    raise DecodeError("undocumented DC %02X" % modrm)
                name = self._ARITH[{4: 5, 5: 4, 6: 7, 7: 6}.get(reg, reg)]
                ops = (st, ("st", 0))
            elif op == 0xDE:
                name = {0: "faddp", 1: "fmulp", 4: "fsubrp", 5: "fsubp", 6: "fdivrp", 7: "fdivp"}.get(reg)
                ops = (st, ("st", 0))
            elif op == 0xDF:
                if modrm == 0xE0:
                    name, ops = "fnstsw", (("r", 2, 0),)
            if name is None:
                name = "fpu_%02x_%02x" % (op, modrm)
                ops = ()
            ins.op = "fpu"
            ins.ops = ()
            ins.text = name + (" " + ",".join(fmt_operand(o) for o in ops) if ops else "")
            return pos
        mem, reg, pos = self._modrm(code, pos, 4, seg)
        if op == 0xD9 and reg in self._D9_MEM:
            name, size = self._D9_MEM[reg]
        elif op == 0xDD:
            name, size = {0: ("fld", 8), 2: ("fst", 8), 3: ("fstp", 8), 4: ("frstor", 0),
                          6: ("fnsave", 0), 7: ("fnstsw", 2)}.get(reg, ("fpu", 0))
        elif op == 0xDB:
            name, size = {0: ("fild", 4), 2: ("fist", 4), 3: ("fistp", 4), 5: ("fld", 10),
                          7: ("fstp", 10)}.get(reg, ("fpu", 0))
        elif op == 0xDF:
            name, size = {0: ("fild", 2), 2: ("fist", 2), 3: ("fistp", 2), 5: ("fild", 8),
                          7: ("fistp", 8)}.get(reg, ("fpu", 0))
        elif op in (0xD8, 0xDC):
            name, size = self._ARITH[reg], (4 if op == 0xD8 else 8)
        elif op in (0xDA, 0xDE):
            name, size = "fi" + self._ARITH[reg][1:], (4 if op == 0xDA else 2)
        else:
            name, size = "fpu", 0
        mem = mem[:1] + (size,) + mem[2:]
        ins.op = "fnstenv" if (op == 0xD9 and reg == 6) else "fpu"
        ins.ops = (mem,)
        ins.text = name + " " + fmt_operand(mem, no_size=(size == 0))
        return pos
