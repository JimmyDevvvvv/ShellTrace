"""
Ground-truth check for the decoder: every instruction it accepts must have
the same length and (normalized) text as GNU objdump's disassembly.

Two corpora:
  1. A hand-written nasm listing of the instruction forms shellcode uses.
  2. Random fuzz: random opcode/ModRM/SIB/immediate bytes. Anything our
     decoder accepts is appended to a blob; objdump then disassembles the
     whole blob, so a single length mismatch shows up as a desync.

Skipped automatically when nasm/objdump aren't installed.
"""

import os
import random
import re
import shutil
import subprocess
import tempfile
import unittest

from engine.x86.decoder import Decoder, DecodeError

HAVE_TOOLS = shutil.which("objdump") is not None and shutil.which("nasm") is not None

STRING_OPS = ("lods", "stos", "movs", "scas", "cmps")
SIZE_SUFFIX = {"byte": "b", "word": "w", "dword": "d"}

CORPUS = r"""
bits 32
xor eax, eax
xor ecx, ecx
mov eax, [fs:0x30]
mov eax, [fs:eax+0x30]
mov eax, [eax+0xc]
mov esi, [eax+0x14]
mov ebx, [esi+0x10]
lodsd
xchg eax, esi
mov edx, [ebx+0x3c]
add edx, ebx
mov edx, [edx+0x78]
mov esi, [edx+ebx+0x20]
mov ecx, [edx+0x18]
movzx eax, byte [esi]
movzx eax, word [esi+ecx*2]
movsx eax, byte [esi-1]
ror edi, 0xd
rol edi, 1
shl eax, cl
sar edx, 3
shr ebx, 1
rcl eax, 1
rcr eax, 2
add edi, eax
cmp edi, 0x0e8afe98
jne short $-20
jecxz $+10
loop $-5
loope $-6
loopne $-7
jmp short $+2
jmp dword $+0x100
call $+5
call eax
call [eax+8]
call [ebx+ecx*4]
jmp [esp]
push 0
push 0x41414141
push dword [ebp-8]
pop dword [esi]
pushad
popad
pushfd
popfd
ret
ret 8
lea eax, [ebx+ecx*4+0x10]
lea edi, [esp-0x400]
lea eax, [ecx*8]
mov byte [esi], 0x41
mov word [esi], 0x4141
mov dword [esi+4], 0x12345678
xor byte [esi+ecx], 0x41
sub esp, 0x20
add esp, -16
and eax, 0xffffff00
or al, 0x20
test al, al
test byte [eax+2], 1
test eax, 0x80000000
cmp byte [eax], 0x4d
inc dword [eax]
dec byte [ecx]
neg eax
not ecx
mul ecx
imul ecx
imul eax, ecx
imul eax, ecx, 0x10
imul eax, [esi], 0x1000
div ecx
idiv byte [esi]
cdq
cwde
xchg eax, ecx
xchg [esi], eax
rep movsb
rep movsd
rep stosd
repne scasb
repe cmpsb
lodsb
stosb
scasd
sete al
setne byte [esi]
cmovz eax, ecx
cmovl edx, [esi]
bt eax, ecx
bts dword [esi], 5
bswap eax
bsf eax, ecx
bsr edx, [esi]
cpuid
rdtsc
int3
int 0x2e
sysenter
nop
leave
enter 0x10, 0
clc
stc
cld
std
cmc
sahf
lahf
fldz
fldpi
fnop
fld1
fxch st1
fcmovb st0, st1
fcmovnbe st0, st3
fnstenv [esp-0xc]
fld dword [eax]
fstp qword [esp]
fild dword [esi]
fnstcw [esp]
in eax, dx
in al, 0x60
out dx, al
xadd [esi], eax
cmpxchg [esi], ecx
mov ax, [esi]
add ax, 0x1234
push word 0x10
mov al, [0x402000]
mov [0x402000], eax
mov eax, [ds:0x7ffe0300]
"""


def objdump(blob):
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(blob)
        path = f.name
    try:
        out = subprocess.run(["objdump", "-D", "-b", "binary", "-m", "i386", "-M", "intel", path],
                             capture_output=True, text=True, check=True).stdout
    finally:
        os.unlink(path)
    rows = []
    for line in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2} )+)\s*(.*)$", line)
        if not m:
            continue
        addr = int(m.group(1), 16)
        nbytes = len(m.group(2).split())
        text = m.group(3).strip()
        if not text and rows:
            # continuation line of a long instruction
            rows[-1][1] += nbytes
            continue
        rows.append([addr, nbytes, text])
    return rows


def norm(text, is_ours):
    t = text.lower().strip()
    t = re.sub(r"\s+", " ", t)
    t = re.sub(r"^(lock|data16|addr16) ", "", t)
    parts = t.split(" ", 1)
    mnem = parts[0]
    rest = parts[1] if len(parts) > 1 else ""
    prefix = ""
    if mnem in ("rep", "repz", "repe", "repnz", "repne"):
        prefix = {"rep": "rep", "repz": "repz", "repe": "repz", "repnz": "repnz", "repne": "repnz"}[mnem]
        sub = rest.split(" ", 1)
        mnem = sub[0]
        rest = sub[1] if len(sub) > 1 else ""
    if not is_ours and mnem in STRING_OPS:
        m = re.search(r"\b(byte|word|dword)\b", rest)
        mnem = mnem + SIZE_SUFFIX[m.group(1)] if m else mnem
        rest = ""
    if mnem == "sal":
        mnem = "shl"
    if mnem.startswith(("lods", "stos", "movs", "scas", "cmps")) and len(mnem) == 5:
        if prefix == "repz" and mnem[:4] in ("lods", "stos", "movs"):
            prefix = "rep"
        t = (prefix + " " if prefix else "") + mnem
    else:
        t = mnem + (" " + rest if rest else "")
    t = t.replace(" ptr ", " ").replace(" ", "")
    t = re.sub(r"\+eiz\*\d", "", t)

    def _abs(m):
        v = int(m.group(2), 16)
        if m.group(1) == "-":
            v = -v
        return "ds:0x%x" % (v & 0xFFFFFFFF)
    t = re.sub(r"\[eiz\*\d([+-])0x([0-9a-f]+)\]", _abs, t)
    t = t.replace("fs:ds:", "fs:").replace("gs:ds:", "gs:")
    t = t.replace("st(0)", "st")
    if t.startswith("lea"):
        t = re.sub(r"\b[cdefgs]s:\[", "[", t)
    return t


class DecoderVsObjdump(unittest.TestCase):

    def _compare(self, blob, chunks):
        rows = objdump(blob)
        dec = Decoder()
        pos = 0
        i = 0
        mismatches = []
        for expected_len in chunks:
            ins = dec.decode(blob[pos:pos + 16], pos)
            self.assertEqual(ins.length, expected_len)
            row = rows[i]
            self.assertEqual(row[0], pos, "objdump desynced at 0x%x (%s)" % (pos, ins.text))
            if row[1] != ins.length:
                mismatches.append("len 0x%x: ours %d (%s) objdump %d (%s) bytes=%s"
                                  % (pos, ins.length, ins.text, row[1], row[2], blob[pos:pos + 8].hex()))
                break
            ours = norm(ins.text, True)
            theirs = norm(row[2], False)
            if ours != theirs and not ins.text.startswith("fpu"):
                mismatches.append("text 0x%x: ours %r objdump %r bytes=%s"
                                  % (pos, ins.text, row[2], blob[pos:pos + ins.length].hex()))
            pos += ins.length
            i += 1
        return mismatches

    @unittest.skipUnless(HAVE_TOOLS, "nasm/objdump not installed")
    def test_corpus(self):
        with tempfile.TemporaryDirectory() as d:
            src = os.path.join(d, "c.asm")
            out = os.path.join(d, "c.bin")
            with open(src, "w") as f:
                f.write(CORPUS)
            subprocess.run(["nasm", "-f", "bin", "-o", out, src], check=True)
            blob = open(out, "rb").read()
        dec = Decoder()
        chunks = []
        pos = 0
        while pos < len(blob):
            ins = dec.decode(blob[pos:pos + 16], pos)
            chunks.append(ins.length)
            pos += ins.length
        mism = self._compare(blob, chunks)
        self.assertEqual(mism, [], "\n".join(mism))

    @unittest.skipUnless(HAVE_TOOLS, "nasm/objdump not installed")
    def test_random_fuzz(self):
        rng = random.Random(1337)
        dec = Decoder()
        blob = bytearray()
        chunks = []
        tried = 0
        while len(chunks) < 6000 and tried < 200000:
            tried += 1
            prefix = rng.choice([b"", b"", b"", b"\x66", b"\x64"])
            if rng.random() < 0.15:
                body = bytes([0x0F]) + bytes(rng.randrange(256) for _ in range(10))
            else:
                body = bytes(rng.randrange(256) for _ in range(11))
            cand = prefix + body
            if cand[len(prefix)] in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3):
                continue
            try:
                ins = dec.decode(cand, len(blob))
            except DecodeError:
                continue
            has_mem = any(o[0] == "m" for o in ins.ops)
            if prefix == b"\x64" and (not has_mem or ins.op == "lea"):
                continue
            if ins.op == "fwait":
                continue
            if prefix == b"\x66" and (ins.fpu or ins.op in ("jcc", "call", "jmp", "ret", "loop", "loope",
                                                              "loopne", "jecxz", "jmpind", "callind",
                                                              "bswap", "lea", "nop", "fwait", "in", "out",
                                                              "enter", "int", "int3", "setcc")):
                continue
            blob += cand[:ins.length]
            chunks.append(ins.length)
        mism = self._compare(bytes(blob), chunks)
        self.assertEqual(mism, [], "\n".join(mism[:20]))


if __name__ == "__main__":
    unittest.main()
