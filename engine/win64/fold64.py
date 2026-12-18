"""
Loop folding for 64-bit runs (x64 and ARM64): the 64-bit counterpart of
engine/fold.py. When an address has run `threshold` times, the hot code is
run freely until control leaves it, and ONE step is recorded:

    [folded] 412,880 instructions in the hot loop 0x00A0001E-0x00A00052 (Unicorn)

Registers and memory writes are committed exactly; the code never folds over
an API stub or an instruction the fake machine answers itself (cpuid,
rdtsc, syscall, int, svc, brk).

Folding runs on a DEDICATED Unicorn instance owned by the CPU (Cpu64.fold_uc),
never the one that single-steps. That isolation matters: the stepping Uc keeps
its own long-lived hooks (CPUID/SYSCALL/INTR/mem), and adding and removing a
code hook on it for every fold -- thousands of times across a long batch or
REST run -- was the source of an intermittent native crash. The fold Uc adds
its hooks once and is only ever driven by fold_run(); the stepping Uc
reconciles from mem (the source of truth) through its normal _sync path.
"""

M64 = (1 << 64) - 1


class Folder64(object):
    def __init__(self, runner, threshold=2000, max_insns=50_000_000):
        self.r = runner
        self.threshold = threshold
        self.max_insns = max_insns
        self.counts = {}
        self.cool = {}
        self.total = 0
        self.folds = 0

    def __deepcopy__(self, memo):
        return None                 # forks and ghost previews do not fold

    def tick(self, pc):
        c = self.counts.get(pc, 0) + 1
        self.counts[pc] = c
        return c >= self.threshold and self.cool.get(pc, -1) < len(self.r.steps)

    def try_fold(self, step, pc):
        r = self.r
        cpu = r.cpu
        lim = max(self.threshold // 16, 8)
        hot = {a for a, n in self.counts.items() if n >= lim}
        hot.add(pc)
        for a in hot:
            try:
                ins = cpu.fetch(a)
            except Exception:
                self.cool[pc] = len(r.steps) + 5000
                return False
            if ins.kind == "special" or r.env.is_stub(a) or ins.mnemonic in ("syscall", "sysenter", "int", "svc"):
                self.cool[pc] = len(r.steps) + 5000
                return False
        if cpu._pending_reset:
            cpu._fresh()
            cpu._sync()

        f = cpu.fold_run(pc, hot, self.max_insns)   # runs on the dedicated fold Uc
        n = f["n"]
        writes = f["writes"]

        if (f["err"] is not None or f["fault"] is not None) and f["left"] is None:
            # a fault inside the loop: let the recording path reproduce it in detail
            cpu._pending_reset = True
            self.cool[pc] = len(r.steps) + 10 ** 9
            return False
        if n == 0:
            self.cool[pc] = len(r.steps) + 5000
            return False

        pages = set()
        for a, size, val in writes:
            r.mem.write(a, val.to_bytes(size, "little"))
            pages.update(range(a >> 12, ((a + size - 1) >> 12) + 1))
        # the stepping Uc must re-read every page the fold changed; a changed
        # code page also needs its translation cache flushed, which _sync does
        for p in pages:
            if p in cpu.synced:
                cpu.synced[p] = -1
        cpu.last_gen = -1

        if f["left"] is not None:
            cpu.regs = [v & M64 for v in f["regs"]]
            cpu.flags = f["flags"] & 0xFFFFFFFF
            cpu.pc = f["left"]
        else:
            # ran to the instruction budget without leaving the hot set: take the
            # fold Uc's final register state and continue from where it stopped
            if f["regs"]:
                cpu.regs = [v & M64 for v in f["regs"]]
                cpu.flags = f["flags"] & 0xFFFFFFFF
                cpu.pc = f.get("pc", pc)
            cpu._pending_reset = True
        if cpu.arch == "arm64":
            cpu.regs[18] = cpu.teb

        writes_log = r.mem.take_write_log()
        r._track_writes(writes_log)           # keeps self-written-code tracking exact
        cpu.icount += n
        cpu.tsc += cpu.tsc_step * n
        self.total += n
        self.folds += 1
        self.cool[pc] = len(r.steps) + 1
        for a in hot:
            self.counts[a] = 0
        lo, hi = min(hot), max(hot)
        hx = "0x%08X" if hi <= 0xFFFFFFFF else "0x%016X"
        hits = f["hits"]
        step["bytes"] = ""
        step["text"] = "[folded] %d instructions in the hot loop %s-%s (run in Unicorn)" % (n, hx % lo, hx % hi)
        step["fold"] = {"count": n, "from": hx % lo, "to": hx % hi, "writes": len(writes), "exit": hx % cpu.pc,
                        "hot": len(hot),
                        "hits": {hx % a: c for a, c in sorted(hits.items(), key=lambda x: -x[1])[:96]},
                        "body": [[hx % a, cpu.fetch(a).text] for a in sorted(hot)[:96]]}
        step["note"] = "%d instructions folded; %d bytes written" % (n, sum(w[1] for w in writes))
        r.trust["cpu-folded"] = r.trust.get("cpu-folded", 0) + n
        r._regs_field(step)
        r.steps.append(step)
        return True
