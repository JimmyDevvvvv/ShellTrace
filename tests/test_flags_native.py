"""
Ground-truth check for ALU semantics: run the same instruction on the real
CPU (x86-64 host, 8/16/32-bit operand forms behave identically to 32-bit
mode for these ops) and through the emulator, on thousands of random
operands and input flags, and compare results plus every flag the Intel
SDM defines for that instruction.

The native side is a tiny C program with inline asm, compiled at test time
with -mno-red-zone (the asm pushes/pops flags). Skipped when there's no
gcc or the host isn't x86-64.
"""

import os
import platform
import random
import shutil
import subprocess
import tempfile
import unittest

from engine.x86 import Memory, CPU
from engine.x86.cpu import CF, PF, AF, ZF, SF, OF

HAVE_NATIVE = shutil.which("gcc") is not None and platform.machine() in ("x86_64", "AMD64")

ALU8 = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"]
SHIFT_MODRM = {"rol": 0xC0, "ror": 0xC8, "rcl": 0xD0, "rcr": 0xD8, "shl": 0xE0, "shr": 0xE8, "sar": 0xF8}

C_SRC = r"""
#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define FL_IN  "push %[fin]\n\tpopfq\n\t"
#define FL_OUT "\n\tpushfq\n\tpop %[fout]"

#define BIN3(nm) \
  if (sz==1) asm volatile(FL_IN nm "b %b[b], %b[a]" FL_OUT : [a]"+q"(a),[fout]"=&r"(fout) : [b]"q"(b),[fin]"r"(fin) : "cc"); \
  else if (sz==2) asm volatile(FL_IN nm "w %w[b], %w[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc"); \
  else asm volatile(FL_IN nm "l %k[b], %k[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc");

#define UN3(nm) \
  if (sz==1) asm volatile(FL_IN nm "b %b[a]" FL_OUT : [a]"+q"(a),[fout]"=&r"(fout) : [fin]"r"(fin) : "cc"); \
  else if (sz==2) asm volatile(FL_IN nm "w %w[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [fin]"r"(fin) : "cc"); \
  else asm volatile(FL_IN nm "l %k[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [fin]"r"(fin) : "cc");

#define SH3(nm) \
  if (sz==1) asm volatile(FL_IN nm "b %%cl, %b[a]" FL_OUT : [a]"+q"(a),[fout]"=&r"(fout) : [c]"c"(b),[fin]"r"(fin) : "cc"); \
  else if (sz==2) asm volatile(FL_IN nm "w %%cl, %w[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [c]"c"(b),[fin]"r"(fin) : "cc"); \
  else asm volatile(FL_IN nm "l %%cl, %k[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [c]"c"(b),[fin]"r"(fin) : "cc");

int main(void) {
  char op[16]; int sz; unsigned long long a, b, fin;
  while (scanf("%15s %d %llx %llx %llx", op, &sz, &a, &b, &fin) == 5) {
    unsigned long long fout = 0, d = 0;
    if (!strcmp(op,"add")) { BIN3("add") }
    else if (!strcmp(op,"or")) { BIN3("or") }
    else if (!strcmp(op,"adc")) { BIN3("adc") }
    else if (!strcmp(op,"sbb")) { BIN3("sbb") }
    else if (!strcmp(op,"and")) { BIN3("and") }
    else if (!strcmp(op,"sub")) { BIN3("sub") }
    else if (!strcmp(op,"xor")) { BIN3("xor") }
    else if (!strcmp(op,"cmp")) { BIN3("cmp") }
    else if (!strcmp(op,"test")) { BIN3("test") }
    else if (!strcmp(op,"inc")) { UN3("inc") }
    else if (!strcmp(op,"dec")) { UN3("dec") }
    else if (!strcmp(op,"neg")) { UN3("neg") }
    else if (!strcmp(op,"shl")) { SH3("shl") }
    else if (!strcmp(op,"shr")) { SH3("shr") }
    else if (!strcmp(op,"sar")) { SH3("sar") }
    else if (!strcmp(op,"rol")) { SH3("rol") }
    else if (!strcmp(op,"ror")) { SH3("ror") }
    else if (!strcmp(op,"rcl")) { SH3("rcl") }
    else if (!strcmp(op,"rcr")) { SH3("rcr") }
    else if (!strcmp(op,"mul")) { asm volatile(FL_IN "mull %k[b]" FL_OUT : "+a"(a),"=d"(d),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc"); }
    else if (!strcmp(op,"imul1")) { asm volatile(FL_IN "imull %k[b]" FL_OUT : "+a"(a),"=d"(d),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc"); }
    else if (!strcmp(op,"imul2")) { asm volatile(FL_IN "imull %k[b], %k[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc"); }
    else if (!strcmp(op,"bt")) { asm volatile(FL_IN "btl %k[b], %k[a]" FL_OUT : [a]"+r"(a),[fout]"=&r"(fout) : [b]"r"(b),[fin]"r"(fin) : "cc"); }
    printf("%llx %llx %llx\n", a, d, fout);
  }
  return 0;
}
"""


def encode(op, size):
    pre = b"\x66" if size == 2 else b""
    if op in ALU8:
        base = ALU8.index(op) * 8
        return pre + bytes([base + (0 if size == 1 else 1), 0xC8])
    if op == "test":
        return pre + bytes([0x84 if size == 1 else 0x85, 0xC8])
    if op in ("inc", "dec"):
        return pre + bytes([0xFE if size == 1 else 0xFF, 0xC0 if op == "inc" else 0xC8])
    if op == "neg":
        return pre + bytes([0xF6 if size == 1 else 0xF7, 0xD8])
    if op in SHIFT_MODRM:
        return pre + bytes([0xD2 if size == 1 else 0xD3, SHIFT_MODRM[op]])
    if op == "mul":
        return b"\xF7\xE1"
    if op == "imul1":
        return b"\xF7\xE9"
    if op == "imul2":
        return b"\x0F\xAF\xC1"
    if op == "bt":
        return b"\x0F\xA3\xC8"
    raise ValueError(op)


ALL = CF | PF | AF | ZF | SF | OF


def defined_mask(op, size, count):
    if op in ALU8 or op in ("inc", "dec", "neg"):
        return ALL
    if op == "test" or op in ("and", "or", "xor"):
        return ALL & ~AF
    if op in ("shl", "shr", "sar"):
        c = count & 31
        if c == 0:
            return ALL
        m = CF | PF | ZF | SF
        if c == 1:
            m |= OF
        return m
    if op in ("rol", "ror", "rcl", "rcr"):
        c = count & 31
        if c == 0:
            return ALL
        return CF | OF if c == 1 else CF
    if op in ("mul", "imul1", "imul2"):
        return CF | OF
    if op == "bt":
        return CF
    return ALL


def emulate(op, size, a, b, fin):
    mem = Memory()
    mem.map(0x1000, 0x1000, "code")
    code = encode(op, size)
    mem.write(0x1000, code)
    cpu = CPU(mem)
    cpu.eip = 0x1000
    cpu.regs[0] = a
    cpu.regs[1] = b
    cpu.eflags = fin
    cpu.step()
    return cpu.regs[0], cpu.regs[2], cpu.eflags


class FlagsVsNative(unittest.TestCase):

    @unittest.skipUnless(HAVE_NATIVE, "needs gcc on an x86-64 host")
    def test_alu_against_real_cpu(self):
        rng = random.Random(4242)
        cases = []
        ops = ALU8 + ["test", "inc", "dec", "neg"] + list(SHIFT_MODRM) + ["mul", "imul1", "imul2", "bt"]
        interesting = [0, 1, 2, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]
        for op in ops:
            sizes = (4,) if op in ("mul", "imul1", "imul2", "bt") else (1, 2, 4)
            for size in sizes:
                mask = (1 << (size * 8)) - 1
                for _ in range(400):
                    a = rng.choice(interesting) if rng.random() < 0.3 else rng.getrandbits(32)
                    b = rng.choice(interesting) if rng.random() < 0.3 else rng.getrandbits(32)
                    if op in SHIFT_MODRM:
                        b = rng.choice([0, 1, 1, 2, 3, 7, 8, 9, 13, 15, 16, 17, 31, 32, 33, rng.randrange(256)])
                        if op in ("shl", "shr", "sar") and size < 4:
                            b = b % (size * 8)
                    fin = 0x202 | (rng.getrandbits(12) & (CF | PF | AF | ZF | SF | OF))
                    a &= 0xFFFFFFFF
                    cases.append((op, size, a & mask if size < 4 else a, b, fin))
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "h.c")
            exe = os.path.join(d, "h")
            with open(src, "w") as f:
                f.write(C_SRC)
            subprocess.run(["gcc", "-O1", "-mno-red-zone", "-o", exe, src], check=True)
            inp = "".join("%s %d %x %x %x\n" % c for c in cases)
            out = subprocess.run([exe], input=inp, capture_output=True, text=True, check=True).stdout.split("\n")
        failures = []
        for case, line in zip(cases, out):
            op, size, a, b, fin = case
            na, nd, nf = (int(x, 16) for x in line.split())
            ea, ed, ef = emulate(op, size, a, b, fin)
            mask = (1 << (size * 8)) - 1
            if op == "cmp" or op == "test" or op == "bt":
                exp_res = a & mask
            else:
                exp_res = na & mask
            dm = defined_mask(op, size, b)
            ok = (ea & mask) == exp_res and (nf & dm) == (ef & dm)
            if op in ("mul", "imul1"):
                ok = ok and (nd & 0xFFFFFFFF) == ed
            if not ok:
                failures.append("%s/%d a=%x b=%x fin=%x: native res=%x d=%x fl=%x | emu res=%x d=%x fl=%x (mask %x)"
                                % (op, size, a, b, fin, na & mask, nd, nf & dm, ea & mask, ed, ef & dm, dm))
        self.assertEqual(failures, [], "\n".join(failures[:25]))
        self.assertGreater(len(cases), 10000)


if __name__ == "__main__":
    unittest.main()
