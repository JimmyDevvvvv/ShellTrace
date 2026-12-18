"""
Differential fuzzing: the pure-Python CPU against Unicorn (QEMU).

Random instruction bytes, decoded by our decoder, run from random register
and memory states in both engines. Any difference in registers, defined
flags, memory writes or faults is a bug in one of the two.

    python3 -m engine.difffuzz --cases 20000 --seed 1
    python3 -m engine.difffuzz --cases 5000 --json out.json
"""

import argparse
import collections
import json
import random
import time

from .x86 import Memory
from .x86.cpu import CpuFault
from .x86.decoder import Decoder, DecodeError
from .x86.uc_backend import VerifyingCPU, PY_ONLY

CODE = 0x00010000
DATA = 0x00200000
DATA_SIZE = 0x10000
STACK = 0x00300000

SKIP = PY_ONLY | {"enter"}       # enter with huge frames just walks off the stack


def gen_insn(rng, dec):
    while True:
        prefix = rng.choice([b"", b"", b"", b"", b"\x66", b"\x64", b"\xf3", b"\xf2"])
        if rng.random() < 0.18:
            body = bytes([0x0F]) + bytes(rng.randrange(256) for _ in range(10))
        else:
            body = bytes(rng.randrange(256) for _ in range(11))
        cand = prefix + body
        if cand[len(prefix)] in (0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3):
            continue
        try:
            ins = dec.decode(cand, CODE)
        except DecodeError:
            continue
        if ins.op in SKIP or ins.fpu:
            continue
        if prefix in (b"\xf3", b"\xf2") and ins.op not in ("movs", "cmps", "stos", "lods", "scas"):
            continue                       # REP on non-string ops: reserved / CPU-specific
        if ins.op == "bswap" and ins.size == 2:
            continue                       # BSWAP r16 is undefined in the SDM
        if ins.op in ("bsf", "bsr") and prefix == b"\xf3":
            continue                       # F3 0F BC/BD is TZCNT/LZCNT on newer CPUs
        return cand[:ins.length], ins


def rand_state(rng):
    regs = []
    for i in range(8):
        r = rng.random()
        if i == 4:
            regs.append(STACK + 0x800 + rng.randrange(0, 0x100, 4))
        elif r < 0.45:
            regs.append(DATA + rng.randrange(0x400, DATA_SIZE - 0x400))
        elif r < 0.7:
            regs.append(rng.randrange(0, 64))
        elif r < 0.85:
            regs.append(rng.choice([0, 1, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF]))
        else:
            regs.append(rng.getrandbits(32))
    flags = 0x202 | (rng.getrandbits(12) & 0x8D5) | (0x400 if rng.random() < 0.1 else 0)
    return regs, flags


def run(cases=20000, seed=1, verbose=False):
    rng = random.Random(seed)
    dec = Decoder()
    mem = Memory()
    mem.log_writes = True
    mem.map(CODE, 0x1000, "code")
    mem.map(DATA, DATA_SIZE, "data", data=bytes(rng.getrandbits(8) for _ in range(DATA_SIZE)))
    mem.map(STACK, 0x1000, "stack", data=bytes(rng.getrandbits(8) for _ in range(0x1000)))
    mem.take_write_log()
    cpu = VerifyingCPU(mem)
    cpu.MAX_MISMATCHES = 10 ** 6
    by_op = collections.Counter()
    bad_by_op = collections.Counter()
    examples = {}
    t0 = time.time()
    for k in range(cases):
        raw, ins = gen_insn(rng, dec)
        regs, flags = rand_state(rng)
        if ins.rep:
            regs[1] = rng.randrange(0, 40)     # keep rep counts small
        mem.begin_journal()
        mem._raw_write(CODE, raw + b"\x90" * 16)
        cpu.regs = regs
        cpu.eflags = flags
        cpu.eip = CODE
        cpu.fs_base = DATA
        cpu.gs_base = DATA
        cpu._cache.clear()
        before = cpu.ledger["mismatch"]
        try:
            cpu.step()
        except CpuFault:
            pass
        mem.rollback()
        mem.take_write_log()
        by_op[ins.op] += 1
        if cpu.ledger["mismatch"] > before:
            bad_by_op[ins.op] += 1
            m = cpu.mismatches[-1]
            examples.setdefault(ins.op, []).append(m) if len(examples.get(ins.op, [])) < 3 else None
            if verbose:
                print(m["bytes"], m["insn"], m["diffs"])
    dt = time.time() - t0
    return {
        "cases": cases, "seed": seed, "seconds": round(dt, 1),
        "verified": cpu.ledger["verified"], "mismatches": cpu.ledger["mismatch"],
        "unverifiable": cpu.ledger["unverifiable"],
        "ops_covered": len(by_op), "per_op": dict(by_op),
        "bad_per_op": dict(bad_by_op), "examples": examples,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description="Differential fuzzing: Python CPU vs Unicorn")
    ap.add_argument("--cases", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--json", default=None)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)
    r = run(a.cases, a.seed, a.verbose)
    print("%d random instructions (%d mnemonics) in %.1fs: %d agree, %d disagree, %d unverifiable"
          % (r["cases"], r["ops_covered"], r["seconds"], r["verified"], r["mismatches"], r["unverifiable"]))
    for op, n in sorted(r["bad_per_op"].items(), key=lambda x: -x[1]):
        print("  %-10s %4d / %d" % (op, n, r["per_op"][op]))
        for ex in r["examples"][op][:2]:
            print("      %s  %-32s %s" % (ex["bytes"], ex["insn"], "; ".join(ex["diffs"][:3])))
    if a.json:
        with open(a.json, "w") as f:
            json.dump(r, f, indent=1)
    return r


if __name__ == "__main__":
    main()
