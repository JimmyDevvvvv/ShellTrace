"""
A tiny, purpose-built x86-32 "assembler": just enough hand-rolled encoding
to build the ShellTrace demo sample without needing keystone installed.

It is NOT a general assembler. It only knows the handful of instruction
forms the demo shellcode in sample.py actually uses. Labels are resolved
in two passes:

  pass 1: walk every chunk in order, accumulate addresses, record where
          each label landed (every chunk has a statically-known size,
          even before we know the operand of a rel8/rel32 jump).
  pass 2: now that every label has an address, go back and fill in the
          real rel8 / rel32 displacement bytes.
"""

import struct


class Chunk:
    __slots__ = ("kind", "data", "opcode", "target", "size")

    def __init__(self, kind, data=None, opcode=None, target=None, size=0):
        self.kind = kind          # 'bytes' | 'label' | 'rel8' | 'rel32'
        self.data = data          # raw bytes, for kind == 'bytes'
        self.opcode = opcode      # leading opcode byte(s), for rel8/rel32
        self.target = target      # label name, for rel8/rel32
        self.size = size          # total encoded size of this chunk


class Assembler:
    def __init__(self, base_addr):
        self.base_addr = base_addr
        self.chunks = []
        self.labels = {}

    # ---- raw bytes -------------------------------------------------
    def emit(self, *byte_values):
        self.chunks.append(Chunk("bytes", data=bytes(byte_values)))

    def emit_bytes(self, b):
        self.chunks.append(Chunk("bytes", data=bytes(b)))

    def imm32(self, value):
        self.chunks.append(Chunk("bytes", data=struct.pack("<I", value & 0xFFFFFFFF)))

    # ---- labels ------------------------------------------------------
    def label(self, name):
        self.chunks.append(Chunk("label", data=name))

    # ---- relative branches -------------------------------------------
    def jcc_rel8(self, opcode, target_label):
        # e.g. opcode=0x75 for JNZ, opcode=0xE2 for LOOP -> 2 bytes total
        self.chunks.append(Chunk("rel8", opcode=opcode, target=target_label, size=2))

    def jmp_rel32(self, target_label):
        # E9 <imm32> -> 5 bytes total
        self.chunks.append(Chunk("rel32", opcode=0xE9, target=target_label, size=5))

    def call_rel32(self, target_label):
        # E8 <imm32> -> 5 bytes total
        self.chunks.append(Chunk("rel32", opcode=0xE8, target=target_label, size=5))

    # ---- convenience instruction helpers ------------------------------
    def xor_r32_r32(self, dst, src):
        # 31 /r  (xor r/m32, r32), dst=r/m, src=reg -> ModRM = 11 src dst
        modrm = 0xC0 | (src << 3) | dst
        self.emit(0x31, modrm)

    def mov_r8_imm8(self, reg8, value):
        # B0+reg ib
        self.emit(0xB0 + reg8, value & 0xFF)

    def mov_r32_imm32(self, reg32, value):
        self.emit(0xB8 + reg32)
        self.imm32(value)

    def mov_al_moffs32(self, address):
        # A0 <imm32>  (mov AL, moffs8 -- absolute, no segment override needed
        # since we map the fake PEB byte at its real flat address)
        self.emit(0xA0)
        self.imm32(address)

    def test_r8_r8(self, a, b):
        # 84 /r
        modrm = 0xC0 | (b << 3) | a
        self.emit(0x84, modrm)

    def xor_byte_ptr_esi_imm8(self, value):
        # 80 /6 ib with ModRM for [esi] (mod=00 reg=110 rm=110 -> 0x36)
        self.emit(0x80, 0x36, value & 0xFF)

    def inc_r32(self, reg32):
        self.emit(0x40 + reg32)

    def loop_rel8(self, target_label):
        self.jcc_rel8(0xE2, target_label)

    def jnz_rel8(self, target_label):
        self.jcc_rel8(0x75, target_label)

    def push_imm32(self, value):
        self.emit(0x68)
        self.imm32(value)

    def call_eax(self):
        self.emit(0xFF, 0xD0)

    def ret(self):
        self.emit(0xC3)

    def ret_imm16(self, n):
        self.emit(0xC2)
        self.emit_bytes(struct.pack("<H", n))

    def hlt(self):
        self.emit(0xF4)

    # ---- assembly ------------------------------------------------------
    def assemble(self):
        # pass 1: fixed sizes are known up front for every chunk kind
        addr = self.base_addr
        for c in self.chunks:
            if c.kind == "label":
                self.labels[c.data] = addr
            elif c.kind == "bytes":
                c.size = len(c.data)
                addr += c.size
            else:  # rel8 / rel32 -- size already set at construction time
                addr += c.size

        # pass 2: resolve rel8/rel32 targets now that labels are known
        out = bytearray()
        addr = self.base_addr
        for c in self.chunks:
            if c.kind == "label":
                continue
            elif c.kind == "bytes":
                out += c.data
                addr += len(c.data)
            elif c.kind == "rel8":
                next_addr = addr + c.size
                target = self.labels[c.target]
                disp = target - next_addr
                if not (-128 <= disp <= 127):
                    raise ValueError(f"rel8 out of range to {c.target}: {disp}")
                out += bytes([c.opcode, disp & 0xFF])
                addr += c.size
            elif c.kind == "rel32":
                next_addr = addr + c.size
                target = self.labels[c.target]
                disp = (target - next_addr) & 0xFFFFFFFF
                out += bytes([c.opcode]) + struct.pack("<I", disp)
                addr += c.size

        return bytes(out), dict(self.labels)


# x86-32 register encodings used above
EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI = range(8)
AL, CL, DL, BL, AH, CH, DH, BH = range(8)
