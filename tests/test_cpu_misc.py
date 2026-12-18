"""
Semantics checks for instructions the native-flag test doesn't cover:
div/idiv, string ops with rep prefixes, bit tests on memory, xadd,
cmpxchg, bswap, setcc/cmovcc, pusha/popa, enter/leave, movsx/movzx,
x87 fnstenv GetPC, and self-modifying code invalidating the decode cache.
Snippets are assembled with nasm (skipped if it's missing).
"""

import os
import shutil
import subprocess
import tempfile
import unittest

from engine.x86 import Memory, CPU, CpuFault
from engine.x86.decoder import EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI

HAVE_NASM = shutil.which("nasm") is not None
BASE = 0x1000
DATA = 0x8000
STACK = 0x20000


def asm(src):
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "a.asm")
        o = os.path.join(d, "a.bin")
        with open(p, "w") as f:
            f.write("bits 32\norg 0x%x\n" % BASE + src + "\nhlt\n")
        subprocess.run(["nasm", "-f", "bin", "-o", o, p], check=True)
        with open(o, "rb") as f:
            return f.read()


def execute(src, regs=None, data=b""):
    code = asm(src)
    mem = Memory()
    mem.map(BASE, 0x2000, "code", data=code)
    mem.map(DATA, 0x2000, "data", data=data)
    mem.map(STACK - 0x4000, 0x4000, "stack")
    cpu = CPU(mem)
    cpu.eip = BASE
    cpu.regs[ESP] = STACK - 0x100
    for k, v in (regs or {}).items():
        cpu.regs[k] = v
    for _ in range(100000):
        try:
            cpu.step()
        except CpuFault as f:
            if f.kind == "halt":
                return cpu, mem
            raise
    raise AssertionError("did not halt")


@unittest.skipUnless(HAVE_NASM, "nasm not installed")
class CpuMisc(unittest.TestCase):
    def test_div_idiv(self):
        cpu, _ = execute("mov eax, 100\nxor edx, edx\nmov ecx, 7\ndiv ecx")
        self.assertEqual((cpu.regs[EAX], cpu.regs[EDX]), (14, 2))
        cpu, _ = execute("mov eax, -100\ncdq\nmov ecx, 7\nidiv ecx")
        self.assertEqual(cpu.regs[EAX], (-14) & 0xFFFFFFFF)
        self.assertEqual(cpu.regs[EDX], (-2) & 0xFFFFFFFF)
        cpu, _ = execute("mov ax, 1000\nmov cl, 9\ndiv cl")
        self.assertEqual(cpu.regs[EAX] & 0xFFFF, (1000 % 9) << 8 | (1000 // 9))

    def test_divide_by_zero_faults(self):
        with self.assertRaises(CpuFault) as cm:
            execute("xor ecx, ecx\ndiv ecx")
        self.assertEqual(cm.exception.kind, "divide")

    def test_strlen_and_copy(self):
        src = """
        mov edi, 0x%x
        xor eax, eax
        mov ecx, -1
        repne scasb
        not ecx
        dec ecx
        mov ebx, ecx
        mov esi, 0x%x
        mov edi, 0x%x
        mov ecx, ebx
        rep movsb
        """ % (DATA, DATA, DATA + 0x100)
        cpu, mem = execute(src, data=b"hello, world\x00")
        self.assertEqual(cpu.regs[EBX], 12)
        self.assertEqual(mem.read(DATA + 0x100, 12), b"hello, world")

    def test_overlapping_movsb_replicates(self):
        src = "mov esi, 0x%x\nmov edi, 0x%x\nmov ecx, 8\nrep movsb" % (DATA, DATA + 1)
        _, mem = execute(src, data=b"A" + b"\x00" * 16)
        self.assertEqual(mem.read(DATA, 9), b"A" * 9)

    def test_std_lodsd_and_stos(self):
        src = """
        std
        mov esi, 0x%x
        lodsd
        cld
        mov edi, 0x%x
        mov ecx, 3
        rep stosd
        """ % (DATA + 4, DATA + 0x20)
        cpu, mem = execute(src, data=b"\x00" * 4 + b"\x11\x22\x33\x44")
        self.assertEqual(cpu.regs[EAX], 0x44332211)
        self.assertEqual(cpu.regs[ESI], DATA)
        self.assertEqual(mem.read(DATA + 0x20, 12), b"\x11\x22\x33\x44" * 3)

    def test_repe_cmpsb(self):
        src = "mov esi, 0x%x\nmov edi, 0x%x\nmov ecx, 8\nrepe cmpsb\nsetne al" % (DATA, DATA + 0x10)
        cpu, _ = execute(src, data=b"WinExec\x00" + b"\x00" * 8 + b"WinExec\x00")
        self.assertEqual(cpu.regs[EAX] & 0xFF, 0)
        cpu, _ = execute(src, data=b"WinExec\x00" + b"\x00" * 8 + b"WinExeX\x00")
        self.assertEqual(cpu.regs[EAX] & 0xFF, 1)

    def test_bit_ops_on_memory(self):
        src = "mov ecx, 35\nbts dword [0x%x], ecx\nsetc al\nbt dword [0x%x], ecx\nsetc bl" % (DATA, DATA)
        cpu, mem = execute(src, data=b"\x00" * 8)
        self.assertEqual(mem.read(DATA, 8), b"\x00\x00\x00\x00\x08\x00\x00\x00")
        self.assertEqual((cpu.regs[EAX] & 0xFF, cpu.regs[EBX] & 0xFF), (0, 1))

    def test_xadd_cmpxchg_bswap(self):
        src = """
        mov dword [0x%x], 10
        mov eax, 5
        xadd [0x%x], eax
        mov ebx, [0x%x]
        mov eax, 15
        mov ecx, 99
        cmpxchg [0x%x], ecx
        mov edx, [0x%x]
        mov esi, 0x11223344
        bswap esi
        """ % ((DATA,) * 5)
        cpu, _ = execute(src)
        self.assertEqual(cpu.regs[EBX], 15)
        self.assertEqual(cpu.regs[EDX], 99)
        self.assertEqual(cpu.regs[ESI], 0x44332211)

    def test_setcc_cmovcc_movsx(self):
        src = """
        mov eax, -5
        cmp eax, 3
        setl bl
        setb bh
        mov ecx, 1
        mov edx, 2
        cmovg ecx, edx
        movsx esi, byte [0x%x]
        movzx edi, byte [0x%x]
        """ % (DATA, DATA)
        cpu, _ = execute(src, data=b"\xF0")
        self.assertEqual(cpu.regs[EBX] & 0xFFFF, 0x0001)
        self.assertEqual(cpu.regs[ECX], 1)
        self.assertEqual(cpu.regs[ESI], 0xFFFFFFF0)
        self.assertEqual(cpu.regs[EDI], 0xF0)

    def test_pusha_popa_enter_leave(self):
        src = """
        mov eax, 1
        mov ebx, 2
        pushad
        mov eax, 0
        mov ebx, 0
        popad
        enter 0x20, 0
        mov ecx, esp
        leave
        """
        cpu, _ = execute(src)
        self.assertEqual((cpu.regs[EAX], cpu.regs[EBX]), (1, 2))
        self.assertEqual(cpu.regs[ESP], STACK - 0x100)
        self.assertEqual(cpu.regs[ECX], STACK - 0x100 - 4 - 0x20)

    def test_fnstenv_getpc(self):
        src = "nop\nnop\nfldz\nfnstenv [esp-0xc]\npop eax"
        cpu, _ = execute(src)
        self.assertEqual(cpu.regs[EAX], BASE + 2)

    def test_call_pop_getpc(self):
        cpu, _ = execute("call next\nnext:\npop eax")
        self.assertEqual(cpu.regs[EAX], BASE + 5)

    def test_self_modifying_code(self):
        # patch the next instruction's immediate, then execute it
        src = """
        mov byte [target+1], 0x42
        target:
        mov al, 0x00
        """
        cpu, _ = execute(src)
        self.assertEqual(cpu.regs[EAX] & 0xFF, 0x42)

    def test_decoded_loop_rewrites_cached_code(self):
        # run a block once, rewrite it, run again: the decode cache must notice
        src = """
        mov ecx, 2
        again:
        mov eax, 0x11111111
        mov dword [again+1], 0x22222222
        loop again
        """
        cpu, _ = execute(src)
        self.assertEqual(cpu.regs[EAX], 0x22222222)


if __name__ == "__main__":
    unittest.main()
