"""
A deliberately tiny pure-Python x86-32 interpreter.

It understands exactly the instruction encodings sample.py produces --
nothing more. It exists so ShellTrace has a zero-dependency backend that
runs anywhere Python runs, as a fallback/demo path when Unicorn + Capstone
aren't installed. For real, general-purpose shellcode, use
engine/unicorn_backend.py instead (see its module docstring).

Register numbering follows the standard x86 ModRM convention, which is
also what engine/asm.py uses when building instructions:
    0=EAX 1=ECX 2=EDX 3=EBX 4=ESP 5=EBP 6=ESI 7=EDI
"""

import struct

REG32_NAMES = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
REG8_NAMES = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"]


class EmuError(RuntimeError):
    pass


class Memory:
    def __init__(self):
        self.regions = []  # list of [base, size, bytearray]

    def map(self, base, size, data=None):
        buf = bytearray(size)
        if data is not None:
            buf[: len(data)] = data
        self.regions.append([base, size, buf])

    def _find(self, addr, length):
        for base, size, buf in self.regions:
            if base <= addr and addr + length <= base + size:
                return base, buf
        raise EmuError("unmapped memory access at 0x%08X (len %d)" % (addr, length))

    def read(self, addr, length):
        base, buf = self._find(addr, length)
        off = addr - base
        return bytes(buf[off: off + length])

    def write(self, addr, data):
        base, buf = self._find(addr, len(data))
        off = addr - base
        buf[off: off + len(data)] = data

    def clone(self):
        m = Memory()
        m.regions = [[b, s, bytearray(buf)] for b, s, buf in self.regions]
        return m


class CPU:
    def __init__(self):
        self.r = [0] * 8  # eax ecx edx ebx esp ebp esi edi
        self.flags = {"ZF": 0}

    def get32(self, i):
        return self.r[i]

    def set32(self, i, v):
        self.r[i] = v & 0xFFFFFFFF

    def get8(self, i):
        return self.r[i] & 0xFF if i < 4 else (self.r[i - 4] >> 8) & 0xFF

    def set8(self, i, v):
        v &= 0xFF
        if i < 4:
            self.r[i] = (self.r[i] & 0xFFFFFF00) | v
        else:
            self.r[i - 4] = (self.r[i - 4] & 0xFFFF00FF) | (v << 8)

    def clone(self):
        c = CPU()
        c.r = list(self.r)
        c.flags = dict(self.flags)
        return c


def _s8(b):
    return b - 256 if b >= 128 else b


def _s32(v):
    return v - 0x100000000 if v >= 0x80000000 else v


def step(cpu, mem, pc):
    """Decode + execute exactly one instruction at pc.

    Returns a dict: new_pc, mnemonic, hexbytes, size, is_jnz, mem_write
    (optional (addr, old_byte, new_byte)), is_halt.
    """
    b0 = mem.read(pc, 1)[0]

    if b0 == 0x31:  # xor r/m32, r32  (register-register only)
        modrm = mem.read(pc + 1, 1)[0]
        reg, rm = (modrm >> 3) & 7, modrm & 7
        val = cpu.get32(rm) ^ cpu.get32(reg)
        cpu.set32(rm, val)
        cpu.flags["ZF"] = 1 if val == 0 else 0
        return {
            "new_pc": pc + 2, "size": 2,
            "mnemonic": "xor %s, %s" % (REG32_NAMES[rm], REG32_NAMES[reg]),
            "hexbytes": "%02X %02X" % (b0, modrm),
        }

    if 0xB0 <= b0 <= 0xB7:  # mov r8, imm8
        reg8 = b0 - 0xB0
        imm = mem.read(pc + 1, 1)[0]
        cpu.set8(reg8, imm)
        return {
            "new_pc": pc + 2, "size": 2,
            "mnemonic": "mov %s, 0x%02X" % (REG8_NAMES[reg8], imm),
            "hexbytes": "%02X %02X" % (b0, imm),
        }

    if 0xB8 <= b0 <= 0xBF:  # mov r32, imm32
        reg32 = b0 - 0xB8
        raw = mem.read(pc + 1, 4)
        imm = struct.unpack("<I", raw)[0]
        cpu.set32(reg32, imm)
        return {
            "new_pc": pc + 5, "size": 5,
            "mnemonic": "mov %s, 0x%08X" % (REG32_NAMES[reg32], imm),
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0xA0:  # mov AL, moffs32
        raw = mem.read(pc + 1, 4)
        addr = struct.unpack("<I", raw)[0]
        val = mem.read(addr, 1)[0]
        cpu.set8(0, val)
        return {
            "new_pc": pc + 5, "size": 5,
            "mnemonic": "mov al, [0x%08X]" % addr,
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0x84:  # test r/m8, r8  (register-register only)
        modrm = mem.read(pc + 1, 1)[0]
        reg, rm = (modrm >> 3) & 7, modrm & 7
        cpu.flags["ZF"] = 1 if (cpu.get8(rm) & cpu.get8(reg)) == 0 else 0
        return {
            "new_pc": pc + 2, "size": 2,
            "mnemonic": "test %s, %s" % (REG8_NAMES[rm], REG8_NAMES[reg]),
            "hexbytes": "%02X %02X" % (b0, modrm),
        }

    if b0 == 0x75:  # jnz rel8
        disp = _s8(mem.read(pc + 1, 1)[0])
        target = pc + 2 + disp
        taken = cpu.flags["ZF"] == 0
        fallthrough = pc + 2
        new_pc = target if taken else fallthrough
        return {
            "new_pc": new_pc, "size": 2, "is_jnz": True,
            "branch_taken": taken, "branch_target": target, "branch_fallthrough": fallthrough,
            "mnemonic": "jnz 0x%08X" % target,
            "hexbytes": "%02X %02X" % (b0, disp & 0xFF),
        }

    if b0 == 0x80:  # xor byte [esi], imm8  (ModRM 0x36 only)
        modrm = mem.read(pc + 1, 1)[0]
        imm = mem.read(pc + 2, 1)[0]
        if modrm != 0x36:
            raise EmuError("unsupported ModRM %02X for opcode 80 at 0x%08X" % (modrm, pc))
        esi = cpu.get32(6)
        old = mem.read(esi, 1)[0]
        new = old ^ imm
        mem.write(esi, bytes([new]))
        return {
            "new_pc": pc + 3, "size": 3,
            "mnemonic": "xor byte [esi], 0x%02X" % imm,
            "hexbytes": "%02X %02X %02X" % (b0, modrm, imm),
            "mem_write": (esi, old, new),
        }

    if 0x40 <= b0 <= 0x47:  # inc r32
        reg32 = b0 - 0x40
        cpu.set32(reg32, cpu.get32(reg32) + 1)
        return {
            "new_pc": pc + 1, "size": 1,
            "mnemonic": "inc %s" % REG32_NAMES[reg32],
            "hexbytes": "%02X" % b0,
        }

    if b0 == 0xE2:  # loop rel8
        disp = _s8(mem.read(pc + 1, 1)[0])
        target = pc + 2 + disp
        ecx = (cpu.get32(1) - 1) & 0xFFFFFFFF
        cpu.set32(1, ecx)
        new_pc = target if ecx != 0 else pc + 2
        return {
            "new_pc": new_pc, "size": 2,
            "mnemonic": "loop 0x%08X" % target,
            "hexbytes": "%02X %02X" % (b0, disp & 0xFF),
        }

    if b0 == 0xE9:  # jmp rel32
        raw = mem.read(pc + 1, 4)
        disp = _s32(struct.unpack("<I", raw)[0])
        target = pc + 5 + disp
        return {
            "new_pc": target, "size": 5,
            "mnemonic": "jmp 0x%08X" % target,
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0x68:  # push imm32
        raw = mem.read(pc + 1, 4)
        imm = struct.unpack("<I", raw)[0]
        esp = cpu.get32(4) - 4
        cpu.set32(4, esp)
        mem.write(esp, struct.pack("<I", imm))
        return {
            "new_pc": pc + 5, "size": 5,
            "mnemonic": "push 0x%08X" % imm,
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0xE8:  # call rel32
        raw = mem.read(pc + 1, 4)
        disp = _s32(struct.unpack("<I", raw)[0])
        target = pc + 5 + disp
        esp = cpu.get32(4) - 4
        cpu.set32(4, esp)
        mem.write(esp, struct.pack("<I", pc + 5))
        return {
            "new_pc": target, "size": 5,
            "mnemonic": "call 0x%08X" % target,
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0xFF:  # call r/m32 (call eax only -> ModRM 0xD0)
        modrm = mem.read(pc + 1, 1)[0]
        if modrm != 0xD0:
            raise EmuError("unsupported ModRM %02X for opcode FF at 0x%08X" % (modrm, pc))
        target = cpu.get32(0)
        esp = cpu.get32(4) - 4
        cpu.set32(4, esp)
        mem.write(esp, struct.pack("<I", pc + 2))
        return {
            "new_pc": target, "size": 2,
            "mnemonic": "call eax",
            "hexbytes": "%02X %02X" % (b0, modrm),
        }

    if b0 == 0xC3:  # ret
        esp = cpu.get32(4)
        ret_addr = struct.unpack("<I", mem.read(esp, 4))[0]
        cpu.set32(4, esp + 4)
        return {"new_pc": ret_addr, "size": 1, "mnemonic": "ret", "hexbytes": "%02X" % b0}

    if b0 == 0xC2:  # ret imm16
        raw = mem.read(pc + 1, 2)
        n = struct.unpack("<H", raw)[0]
        esp = cpu.get32(4)
        ret_addr = struct.unpack("<I", mem.read(esp, 4))[0]
        cpu.set32(4, esp + 4 + n)
        return {
            "new_pc": ret_addr, "size": 3,
            "mnemonic": "ret 0x%X" % n,
            "hexbytes": "%02X " % b0 + " ".join("%02X" % x for x in raw),
        }

    if b0 == 0xF4:  # hlt
        return {"new_pc": pc, "size": 1, "mnemonic": "hlt", "hexbytes": "%02X" % b0, "is_halt": True}

    raise EmuError("unsupported opcode 0x%02X at 0x%08X" % (b0, pc))


def regs_snapshot(cpu, eip):
    names = REG32_NAMES
    d = {names[i].upper(): "0x%08X" % cpu.r[i] for i in range(8)}
    d["EIP"] = "0x%08X" % eip
    d["EFLAGS"] = "0x%08X" % (0x202 | (0x40 if cpu.flags.get("ZF") else 0))
    return d
