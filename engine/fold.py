"""
Loop folding: run hot loops in Unicorn without recording every iteration.

Hash-walking API resolvers, decoders and loaders spend most of their time in
a few small loops (Metasploit's block_api walks every export of every DLL;
Donut hashes thousands of names). Recording each iteration makes traces of
millions of rows that nobody reads. When an address has executed more than
`threshold` times, the folder hands the loop to Unicorn and lets it run
until control leaves the hot code (or a guard trips), then records ONE step:

    [folded] 184,233 instructions in the hot loop 0x00A0001E-0x00A00052 (Unicorn)

Registers, memory writes, self-written-code tracking and the trust ledger
are all kept exact; only the per-iteration rows (and branch ghosts inside
the loop) are dropped. Disable with --no-fold.
"""

import struct

from .x86.uc_backend import HAVE_UNICORN, PY_ONLY, UcMirror, known_unicorn_bug
from .x86.cpu import M32

if HAVE_UNICORN:
    from unicorn import UcError, UC_HOOK_CODE


class Folder(object):
    def __init__(self, runner, threshold=2000, max_insns=50_000_000):
        self.r = runner
        self.threshold = threshold
        self.max_insns = max_insns
        self.counts = {}
        self.cool = {}            # addr -> step index before which we don't try again
        self.mirror = None
        self.total = 0
        self.folds = 0

    def __deepcopy__(self, memo):
        # clones (ghost previews, explorer forks) just don't fold
        return None

    def tick(self, eip):
        c = self.counts.get(eip, 0) + 1
        self.counts[eip] = c
        return c >= self.threshold and self.cool.get(eip, -1) < len(self.r.steps)

    def _hot_set(self, eip):
        lim = max(self.threshold // 16, 8)
        hot = {a for a, n in self.counts.items() if n >= lim}
        hot.add(eip)
        return hot

    def try_fold(self, step, eip):
        r = self.r
        cpu = r.cpu
        hot = self._hot_set(eip)
        # never fold over instructions the fake machine must answer itself
        for a in hot:
            try:
                ins = cpu.fetch(a)
            except Exception:
                self.cool[eip] = len(r.steps) + 5000
                return False
            if ins.op in PY_ONLY or known_unicorn_bug(ins) or r.env.is_stub(a):
                self.cool[eip] = len(r.steps) + 5000
                return False
        if self.mirror is None:
            self.mirror = UcMirror(r.mem)
        m = self.mirror
        m.reset_if_needed()
        m.sync()
        m.load_state(cpu)
        uc = m.uc
        state = {"n": 0, "left": None}
        hits = {}
        writes = []
        limit = self.max_insns
        lo, hi = min(hot), max(hot)

        from unicorn import x86_const as X
        REGS = (X.UC_X86_REG_EAX, X.UC_X86_REG_ECX, X.UC_X86_REG_EDX, X.UC_X86_REG_EBX,
                X.UC_X86_REG_ESP, X.UC_X86_REG_EBP, X.UC_X86_REG_ESI, X.UC_X86_REG_EDI)
        late = set()

        def on_code(uc_, addr, size, _):
            if state["left"] is not None:
                return
            if addr not in hot:
                # the hook runs before the instruction: keep this state; QEMU may
                # still run the instruction after emu_stop, so its effects are dropped
                state["left"] = addr
                state["regs"] = [uc_.reg_read(rg) for rg in REGS]
                state["eflags"] = uc_.reg_read(X.UC_X86_REG_EFLAGS)
                uc_.emu_stop()
                return
            state["n"] += 1
            hits[addr] = hits.get(addr, 0) + 1
            if state["n"] >= limit:
                uc_.emu_stop()

        def on_write(uc_, access, addr, size, value, _):
            if size <= 0:            # Unicorn sometimes reports 0-byte probes; nothing is written
                return
            if state["left"] is not None:
                late.update(range(addr >> 12, ((addr + size - 1) >> 12) + 1))
                return
            writes.append((addr, size, value & ((1 << (size * 8)) - 1)))

        from unicorn import UC_HOOK_MEM_WRITE
        h1 = uc.hook_add(UC_HOOK_CODE, on_code)
        h2 = uc.hook_add(UC_HOOK_MEM_WRITE, on_write)
        m.res = None
        err = None
        try:
            uc.emu_start(eip, 0xFFFFFFFF)
        except UcError as e:
            err = str(e)
        finally:
            uc.hook_del(h1)
            uc.hook_del(h2)
        n = state["n"]
        for p in late:                       # Unicorn's copy of these pages is now ahead of ours
            if p in m.synced:
                m.synced[p] = -1
        m.last_gen = -1
        if err is not None and state["left"] is None:
            # a fault inside the loop: drop the partial run, let the normal
            # (recording) path reproduce it with full detail
            m._pending_reset = True
            self.cool[eip] = len(r.steps) + 10 ** 9
            return False
        if n == 0:
            self.cool[eip] = len(r.steps) + 5000
            return False
        # commit Unicorn's state to ours
        if state["left"] is not None:
            # emu_stop in a code hook stops before the instruction at addr
            new_eip = state["left"]
        else:
            new_eip = uc.reg_read(_EIP)
        if state["left"] is not None:
            regs = state["regs"]
            eflags = state["eflags"]
        else:
            regs = [uc.reg_read(rg) for rg in REGS]
            eflags = uc.reg_read(X.UC_X86_REG_EFLAGS)
        if err is not None:
            m._pending_reset = True
        pages = set()
        for a, size, val in writes:
            r.mem.write(a, val.to_bytes(size, "little"))
            pages.update(range(a >> 12, ((a + size - 1) >> 12) + 1))
        m.mark_synced(pages)
        log = r.mem.take_write_log()
        r._track_writes(log)
        cpu.regs = regs
        cpu.eflags = eflags & 0xFFFFFFFF
        cpu.eip = new_eip & M32
        cpu.icount += n
        cpu.tsc += cpu.tsc_step * n
        self.total += n
        self.folds += 1
        self.cool[eip] = len(r.steps) + 1
        for a in hot:
            self.counts[a] = 0
        step["bytes"] = ""
        step["text"] = "[folded] %d instructions in the hot loop 0x%08X-0x%08X (run in Unicorn)" % (n, lo, hi)
        step["fold"] = {"count": n, "from": "0x%08X" % lo, "to": "0x%08X" % hi, "writes": len(writes),
                        "exit": "0x%08X" % (new_eip & M32), "hot": len(hot),
                        "hits": {"0x%08X" % a: c for a, c in sorted(hits.items(), key=lambda x: -x[1])[:96]},
                        "body": [["0x%08X" % a, cpu.fetch(a).text] for a in sorted(hot)[:96]]}
        step["note"] = "%d instructions folded; %d bytes written" % (n, sum(w[1] for w in writes))
        r.trust["cpu-folded"] = r.trust.get("cpu-folded", 0) + n
        r._regs_field(step)
        r.steps.append(step)
        r.last_esp = None
        return True


if HAVE_UNICORN:
    from unicorn import x86_const as _X
    _EIP = _X.UC_X86_REG_EIP
