"""
Recorder for 64-bit runs (x64, ARM64). Produces the same trace schema as
engine/runner.py, with meta.arch and meta.regs naming the register set:
steps, ghost paths for conditional branches, API calls, stack, memory
writes, stages, events, trust ledger.

Same features as the 32-bit recorder except taint/confidence tracking:
exception dispatch (x64: VEH, .pdata SEH, __C_specific_handler, unhandled
filter), patches and forced branches (so the path explorer works), and loop
folding (hot loops run free in Unicorn and are recorded as one step).
"""

import copy
import hashlib
import time

from ..runner import OffsetList

from ..winenv.profiles import build_profile
from ..winenv.env import EmulationStop
from ..x86.memory import Memory, MemFault
from ..x86.cpu import CpuFault
from .cpu64 import Cpu64
from .env64 import Env64

DEFAULT_BASE = 0x00A00000
FULL_REGS_EVERY = 64


def hx(v):
    return "0x%08X" % v if v <= 0xFFFFFFFF else "0x%016X" % v


class Runner64(object):
    def __init__(self, code=b"", base=DEFAULT_BASE, entry=None, os_name="win10", preset="workstation",
                 overrides=None, max_steps=1000000, ghost_depth=8, sample_name="sample.bin", image=None,
                 arch="x64", fold=2000, **_ignored):
        self.arch = arch
        self.code = code
        self.sample_name = sample_name
        self.max_steps = max_steps
        self.ghost_depth = ghost_depth
        self.image = image
        self.mem = Memory()
        self.mem.log_writes = True
        self.cpu = Cpu64(self.mem, arch)
        self.profile = build_profile(os_name, preset, overrides)
        self.env = self._make_env()
        self.env._sample_bytes = code if not image else b"".join(d for _, d, _ in image["maps"])
        self.import_notes = ["64-bit run (%s): Unicorn executes, Capstone disassembles. No taint tracking on "
                             "64-bit%s." % (arch, "; exception dispatch is x64-only" if arch == "arm64" else "")]
        self.patches_applied = []
        self.folder = None
        if fold:
            from .fold64 import Folder64
            self.folder = Folder64(self, threshold=int(fold))
        self.api_hashes = []
        self.trust = {"cpu-unicorn": 0, "cpu-model": 0, "api-modeled": 0, "api-synth": 0, "api-unmodeled": 0,
                      "syscall-faked": 0, "internal": 0}
        data = code if not image else b"".join(d for _, d, _ in image["maps"])
        self._scan_hashes(data, "sample")
        args = None
        if image:
            for addr, d, name in image["maps"]:
                self.mem.map(addr, max(len(d), 1), name, kind="shellcode", data=d)
            self.base = image["base"]
            self.entry = image["entry"] if entry is None else entry
            args = [image["base"], 1, 0] if image.get("is_dll") else None
            self.env.setup(self.entry, host_image=(image["base"], image["size"], image.get("name", sample_name)),
                           args=args)
            bound = 0
            for slot, (dll, fn) in image.get("imports", {}).items():
                b = self.env.load_library(dll, quiet=True)
                name = int(fn[1:]) if isinstance(fn, str) and fn.startswith("#") else fn
                addr = self.env.get_proc_address(b, name) or 0
                self.mem._raw_write(slot, addr.to_bytes(8, "little"))
                bound += 1
            if bound:
                self.import_notes.append("%d imports bound to the fake DLLs" % bound)
        else:
            self.base = base
            self.entry = base if entry is None else entry
            self.mem.map(base, (max(len(code), 1) + 0xFFF) & ~0xFFF, "shellcode", kind="shellcode", data=code)
            self.env.setup(self.entry)
        self.mem.take_write_log()
        self.steps = []
        self.stages = [{"n": 0, "step": 0, "address": hx(self.entry), "region": "shellcode", "kind": "original",
                        "base": hx(self.base), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                        "_data": data}]
        self.written = set()
        self.stage_regions = set()
        self.ghost_seen = {}
        self.last_regs = None
        self.depth = 0
        self.shadow = []
        self.stop = None
        self.done = False
        self.elapsed = 0.0
        self.regnames = self.cpu.REGS + (["RIP", "RFLAGS"] if arch == "x64" else ["PC", "NZCV"])

    def _make_env(self):
        return Env64(self.mem, self.cpu, self.profile, machine=self.arch)

    def _scan_hashes(self, data, where):
        try:
            from ..apihash import scan
            hits = scan(data)
        except Exception:
            return
        by = {}
        for h in hits:
            h["where"] = where
            by.setdefault(h["dll"], []).append(h["name"])
            self.api_hashes.append(h)
        self._pending_exports = by

    # -- helpers ----------------------------------------------------------

    def regs_now(self):
        c = self.cpu
        return list(c.regs) + [c.pc, c.flags]

    def _regs_field(self, step):
        now = self.regs_now()
        if self.last_regs is None or len(self.steps) % FULL_REGS_EVERY == 0:
            step["regs"] = {n: hx(v) for n, v in zip(self.regnames, now)}
        else:
            rd = {n: hx(v) for n, v, o in zip(self.regnames, now, self.last_regs) if v != o}
            step["rd"] = rd
        self.last_regs = now

    def _stack(self):
        sp = self.cpu.sp
        out = []
        for i in range(8):
            try:
                out.append([hx(sp + 8 * i), hx(self.cpu.read_ptr(sp + 8 * i))])
            except MemFault:
                break
        return out

    def _unwind(self):
        sp = self.cpu.sp
        while self.shadow and sp > self.shadow[-1]:
            self.shadow.pop()
        self.depth = len(self.shadow)

    def _track_writes(self, writes):
        for addr, old, new in writes:
            r = self.mem.region_at(addr)
            if r is None:
                continue
            if r.kind in ("shellcode", "alloc") and len(self.written) < 4000000:
                self.written.update(range(addr, addr + len(new)))
            elif r.kind == "image" and bytes(old) != bytes(new):
                self.env.note_dll_write(addr, new)

    def _mem_field(self, step, writes):
        out = []
        for addr, old, new in writes[:16]:
            out.append({"addr": hx(addr), "old": bytes(old).hex(), "new": bytes(new).hex(), "len": len(new),
                        "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in new[:64])})
        self._track_writes(writes)
        if out:
            step["mem"] = out

    def _reg_value(self, name):
        name = name.upper()
        cpu = self.cpu
        if self.arch == "x64":
            if name in ("RIP", "EIP"):
                return None
            full = {"E" + n[1:]: n for n in ("RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI")}
            full.update({"R%dD" % i: "R%d" % i for i in range(8, 16)})
            if name in full:
                return cpu.regs[cpu.REGS.index(full[name])] & 0xFFFFFFFF
            if name in cpu.REGS:
                return cpu.regs[cpu.REGS.index(name)]
            return None
        if name in ("XZR", "WZR"):
            return 0
        if name.startswith("W") and name[1:].isdigit():
            return cpu.regs[int(name[1:])] & 0xFFFFFFFF
        if name.startswith("X") and name[1:].isdigit():
            return cpu.regs[int(name[1:])]
        alias = {"FP": 29, "LR": 30, "SP": 31, "X29": 29, "X30": 30}
        return cpu.regs[alias[name]] if name in alias else None

    def _mem_operands(self, pc):
        """Notes naming the Windows structures an instruction reads (PEB.Ldr, export tables...)."""
        cpu = self.cpu
        notes, addrs = [], []
        try:
            code = self.mem.read_avail(pc, 16)
            ci = next(cpu.cs.disasm(code, pc, 1), None)
        except Exception:
            ci = None
        if ci is None or ci.mnemonic in ("lea", "nop"):
            return notes, addrs
        for op in ci.operands:
            if self.arch == "x64":
                from capstone import x86 as csx
                if op.type != csx.X86_OP_MEM:
                    continue
                m = op.mem
                a = m.disp
                if m.base:
                    bn = ci.reg_name(m.base)
                    a += (ci.address + ci.size) if bn == "rip" else (self._reg_value(bn) or 0)
                if m.index:
                    a += (self._reg_value(ci.reg_name(m.index)) or 0) * m.scale
                if m.segment and ci.reg_name(m.segment) == "gs":
                    a += cpu.teb
            else:
                from capstone import arm64 as csa
                if op.type != csa.ARM64_OP_MEM:
                    continue
                m = op.mem
                a = m.disp + (self._reg_value(ci.reg_name(m.base)) or 0 if m.base else 0)
                if m.index:
                    a += self._reg_value(ci.reg_name(m.index)) or 0
            a &= (1 << 64) - 1
            addrs.append(a)
            d = self.env.describe_address(a) if a <= 0xFFFFFFFF else None
            if d:
                notes.append(d)
        return notes, addrs

    # -- ghost paths ------------------------------------------------------

    def ghost(self, start):
        cpu, mem = self.cpu, self.mem
        snap = cpu.snapshot()
        mem.begin_journal()
        rows, end = [], None
        try:
            cpu.pc = start
            for _ in range(self.ghost_depth):
                if self.env.is_stub(cpu.pc):
                    mod, name = self.env.stubs[cpu.pc]
                    rows.append({"addr": hx(cpu.pc), "bytes": "", "api": True,
                                 "text": "call %s!%s" % (mod.display, name) if mod else "call <internal>"})
                    end = "reaches an API call"
                    break
                try:
                    info = cpu.step()
                except CpuFault as f:
                    rows.append({"addr": hx(cpu.pc), "bytes": "", "text": "<%s>" % f.kind})
                    end = "faults (%s)" % f.kind
                    break
                rows.append({"addr": hx(info.insn.addr), "bytes": info.insn.hexbytes, "text": info.insn.text})
        finally:
            mem.rollback()
            mem.take_write_log()
            cpu.restore(snap)
            cpu._pending_reset = True     # Unicorn ran ahead; resync it from our state
        return rows, end

    # -- stepping ---------------------------------------------------------

    def step_once(self):
        if self.done:
            return False
        pend = getattr(self, "_pending_exports", None)
        if pend:
            for dll, names in pend.items():
                self.env.add_exports(dll, names)
            self._pending_exports = None
        env, cpu, mem = self.env, self.cpu, self.mem
        env.step_index = len(self.steps)
        pc = cpu.pc
        step = {"addr": hx(pc)}
        if self.depth:
            step["d"] = self.depth
        if env.is_stub(pc):
            return self._api(step, pc)
        if pc in self.written:
            r = mem.region_at(pc)
            key = r.base if r else pc >> 12
            if key not in self.stage_regions:
                self.stage_regions.add(key)
                try:
                    data = mem.read(r.base, min(r.size, 0x100000)) if r else b""
                except MemFault:
                    data = b""
                n = len(self.stages)
                self.stages.append({"n": n, "step": len(self.steps), "address": hx(pc), "region": r.name if r else "?",
                                    "kind": "self-written", "base": hx(r.base if r else pc), "size": len(data),
                                    "sha256": hashlib.sha256(data).hexdigest(), "_data": data})
                step["stage"] = n
                self._scan_hashes(data, "stage %d" % n)
                pend = getattr(self, "_pending_exports", None)
                if pend:
                    for dll, names in pend.items():
                        env.add_exports(dll, names)
                    self._pending_exports = None
        if self.folder is not None and self.folder.tick(pc) and self.folder.try_fold(step, pc):
            return True
        ins = None
        try:
            ins = cpu.fetch(pc)
            mnotes, accessed = self._mem_operands(pc)
            info = cpu.step()
        except CpuFault as f:
            mem.take_write_log()
            if ins is not None:
                step["bytes"] = ins.hexbytes
                step["text"] = ins.text
            return self._fault(step, f, pc)
        writes = mem.take_write_log()
        step["bytes"] = ins.hexbytes
        step["text"] = ins.text
        notes = list(mnotes)
        if accessed and env._ntdll_sys is not None:
            for a in accessed:
                env.syswatch.note(env, a, len(self.steps))
        if accessed:
            step["ma"] = [hx(a) for a in accessed[:4]]
        if ins.kind == "special":
            self.trust["cpu-model"] += 1
        else:
            self.trust["cpu-unicorn"] += 1
        sys_stop = None
        for kind, data in info.events:
            if kind == "syscall":
                sys_stop = self._syscall(step, notes, data, ins.addr)
                continue
            ev = env.record(kind, **data)
            step.setdefault("events", []).append(ev)
            if kind == "cpuid":
                notes.append("CPUID leaf 0x%X answered by the fake machine" % data["leaf"])
        if info.call_target is not None:
            self.shadow.append(cpu.sp)
        self._unwind()
        if info.branch is not None:
            taken, target, fall = info.branch
            alt = fall if taken else target
            key = (pc, taken)
            cnt = self.ghost_seen.get(key, (0, None))
            br = {"taken": taken, "target": hx(target), "fallthrough": hx(fall), "alt": hx(alt)}
            if cnt[0] < 2:
                rows, end = self.ghost(alt)
                br["ghost"] = rows
                if end:
                    br["ghostEnd"] = end
                self.ghost_seen[key] = (cnt[0] + 1, cnt[1] if cnt[1] is not None else len(self.steps))
            else:
                br["ghostRef"] = cnt[1]
            step["branch"] = br
            notes.append("branch %s" % ("taken" if taken else "not taken"))
        if notes:
            step["note"] = "; ".join(notes)
        self._mem_field(step, writes)
        self._regs_field(step)
        if writes or len(self.steps) % 16 == 0:
            step["stack"] = self._stack()
        if sys_stop is not None:
            return self._finish(step, sys_stop.reason, sys_stop.detail)
        self.steps.append(step)
        return True

    def _syscall(self, step, notes, data, insn_addr):
        """A syscall / svc instruction the sample executed: run it through the Nt handler."""
        env, cpu = self.env, self.cpu
        if self.arch == "x64":
            cpu.regs[1] = cpu.pc                  # the CPU puts the return RIP in RCX
            cpu.regs[11] = cpu.flags              # and RFLAGS in R11
            r10, sp = cpu.regs[10], cpu.sp
            regs_at_entry = {1: cpu.regs[2], 2: cpu.regs[8], 3: cpu.regs[9]}
            arg = (lambda i: r10 if i == 0 else regs_at_entry[i] if i < 4 else cpu.read_ptr(sp + 0x28 + 8 * (i - 4)))
        else:
            x = list(cpu.regs)
            arg = (lambda i: x[i] if i < 8 else cpu.read_ptr(cpu.sp + 8 * (i - 8)))
        api_ev, sys_ev, stop = env.dispatch_syscall(data["number"], arg, data["via"], insn_addr)
        if api_ev is not None:
            step["api"] = api_ev
            self.trust["api-modeled" if api_ev.get("modeled") else "syscall-faked"] += 1
            notes.append("SYSCALL -> %s" % api_ev["name"])
        else:
            self.trust["syscall-faked"] += 1
        step.setdefault("events", []).append(sys_ev)
        if not getattr(env, "_sys_redirect", False):
            cpu.regs[0] = (api_ev["ret"] if api_ev else 0xC000001C) & 0xFFFFFFFF
        cpu._pending_reset = True
        return stop

    def _api(self, step, pc):
        env, mem = self.env, self.mem
        n_ev = len(env.events)
        pre_stack = self._stack()
        try:
            ev = env.call_stub(pc)
        except EmulationStop as s:
            ev = env.events[-1] if len(env.events) > n_ev else None
            self._api_step(step, ev)
            step["stack"] = pre_stack
            return self._finish(step, s.reason, s.detail)
        self._api_step(step, ev)
        step["stack"] = pre_stack
        if ev is not None and ev.get("kind") == "thread":
            self.shadow = []
        self._unwind()
        self._mem_field(step, mem.take_write_log())
        self._regs_field(step)
        self.steps.append(step)
        return True

    def _api_step(self, step, ev):
        if ev is not None and ev.get("kind") == "api":
            bucket = "api-synth" if ev.get("synth") else "api-modeled" if ev.get("modeled", True) else "api-unmodeled"
            self.trust[bucket] += 1
            args = ", ".join(a.get("text") or a.get("value") for a in ev.get("args", []))
            step["text"] = "%s(%s)" % (ev["api"], args)
            step["api"] = ev
            if ev.get("detail"):
                step["note"] = ev["detail"]
        else:
            self.trust["internal"] += 1
            step["text"] = ev.get("detail", ev.get("kind")) if ev else "loader"
            if ev:
                step.setdefault("events", []).append(ev)
        step["bytes"] = ""

    def _fault(self, step, f, pc):
        env = self.env
        step.setdefault("bytes", "")
        step.setdefault("text", "<%s>" % f.kind)
        n = len(env.events)
        try:
            handled = env.dispatch_exception(f, pc)
        except EmulationStop as s:
            step["events"] = env.events[n:]
            return self._finish(step, s.reason, s.detail)
        evs = env.events[n:]
        if evs:
            step["events"] = evs
        self.mem.take_write_log()
        if handled:
            self._unwind()
            step["note"] = "%s at %s -> exception handler %s" % (f.kind, hx(pc), hx(self.cpu.pc))
            step["exception"] = True
            self._regs_field(step)
            step["stack"] = self._stack()
            self.steps.append(step)
            return True
        if not evs:
            step["events"] = [env.record("exception", name=f.kind, fault=f.kind, address=pc, detail=str(f))]
        step["note"] = "unhandled %s: %s" % (f.kind, f.detail or ("address %s" % hx(f.addr)))
        return self._finish(step, "fault", str(f))

    # -- patches / forks (used by --patch and the path explorer) ------------

    FLAG_BITS = {"CF": 0x1, "PF": 0x4, "AF": 0x10, "ZF": 0x40, "SF": 0x80, "DF": 0x400, "OF": 0x800}
    NZCV_BITS = {"V": 1 << 28, "C": 1 << 29, "Z": 1 << 30, "N": 1 << 31}

    def apply_patch(self, p):
        cpu = self.cpu
        if "reg" in p:
            name = p["reg"].upper()
            v = int(p["value"]) & ((1 << 64) - 1)
            if name in ("RIP", "EIP", "PC"):
                cpu.pc = v
            elif name in ("RFLAGS", "EFLAGS", "NZCV"):
                cpu.flags = v
            else:
                alias = {"E" + n[1:]: n for n in ("RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI")}
                alias.update({"FP": "FP", "LR": "LR", "X29": "FP", "X30": "LR"})
                name = alias.get(name, name)
                if name not in cpu.REGS:
                    raise ValueError("unknown register %r" % p["reg"])
                cpu.regs[cpu.REGS.index(name)] = v
        elif "flag" in p:
            bits = self.FLAG_BITS if self.arch == "x64" else self.NZCV_BITS
            bit = bits[p["flag"].upper() if self.arch == "x64" else p["flag"].upper()[0]]
            cpu.flags = (cpu.flags | bit) if p["value"] else (cpu.flags & ~bit)
        elif "mem" in p:
            self.mem.write(int(p["mem"]), bytes.fromhex(p["hex"].replace(" ", "")))
            self.mem.take_write_log()
            cpu._cache.clear()
        elif "eip" in p:
            cpu.pc = int(p["eip"])
        elif "profile" in p:
            self.env.p.update(p["profile"])
        else:
            raise ValueError("unknown patch %r" % (p,))
        cpu._pending_reset = True
        self.patches_applied.append(dict(p, step=len(self.steps)))
        self.last_regs = None

    def force_other_branch(self):
        try:
            ins = self.cpu.fetch(self.cpu.pc)
        except CpuFault:
            return False
        if ins.kind != "jcc":
            return False
        self.step_once()
        step = self.steps[-1]
        br = step.get("branch")
        if not br:
            return False
        self.cpu.pc = int(br["alt"], 16)
        self.cpu._pending_reset = True
        step["forced"] = True
        step["note"] = (step.get("note", "") + "; " if step.get("note") else "") + \
            "FORKED: execution forced down the %s side (%s)" % ("fall-through" if br["taken"] else "taken", br["alt"])
        self.patches_applied.append({"force_branch": br["alt"], "step": len(self.steps) - 1})
        self.last_regs = None
        return True

    def _finish(self, step, reason, detail=""):
        self.stop = {"reason": reason, "detail": detail}
        step["final"] = True
        self._regs_field(step)
        self.steps.append(step)
        self.done = True
        return False

    def run(self):
        t0 = time.time()
        while not self.done:
            if len(self.steps) >= self.max_steps:
                self.stop = {"reason": "step limit", "detail": "stopped after %d steps" % self.max_steps}
                if self.steps:
                    self.steps[-1]["final"] = True
                self.done = True
                break
            self.step_once()
        self.elapsed += time.time() - t0
        return self.trace()

    def seek(self, n):
        while len(self.steps) < n and not self.done and len(self.steps) < self.max_steps:
            self.step_once()

    def close(self):
        try:
            self.cpu.close()
        except Exception:
            pass

    def clone(self, light=False):
        if not light:
            return copy.deepcopy(self)
        steps, events = self.steps, self.env.events
        self.steps = OffsetList(len(steps))
        self.env.events = list(events)
        try:
            c = copy.deepcopy(self)
        finally:
            self.steps, self.env.events = steps, events
        return c

    def artifacts(self):
        out = []
        for st in self.stages[1:]:
            out.append(("stage_%d_%s.bin" % (st["n"], st["base"]), st["_data"], "stage %d" % st["n"]))
        return out

    def final_memory_strings(self, min_len=5):
        import re
        orig = set(m.group().decode("latin-1") for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, self.stages[0]["_data"]))
        seen = set()
        uniq = []
        for r in self.mem.regions:
            if r.kind not in ("shellcode", "alloc", "heap", "stack"):
                continue
            try:
                data = self.mem.read(r.base, min(r.size, 0x200000))
            except MemFault:
                continue
            for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
                sstr = m.group().decode("latin-1")
                if sstr not in orig and sstr not in seen:
                    seen.add(sstr)
                    uniq.append({"region": r.name, "string": sstr})
        return {"original": sorted(orig), "decoded": uniq[:500]}

    def trust_ledger(self):
        t = dict(self.trust)
        total = max(sum(v for k, v in t.items() if k != "cpu-folded"), 1)
        pct = lambda n: round(100.0 * n / total, 1)
        folded = t.pop("cpu-folded", 0)
        lines = ["%.1f%% of steps executed by Unicorn (QEMU) %s" % (pct(t["cpu-unicorn"]), self.arch),
                 "%.1f%% were modelled instructions (cpuid/rdtsc/syscall answered by the fake machine)" % pct(t["cpu-model"]),
                 "%.1f%% hand-written handlers, %.1f%% synthesized handlers, %.1f%% unmodelled stubs"
                 % (pct(t["api-modeled"]), pct(t.get("api-synth", 0)), pct(t["api-unmodeled"])),
                 "no taint tracking on 64-bit: stubbed values are not followed"]
        if folded:
            lines.append("%d further instructions ran free in Unicorn inside folded hot loops" % folded)
            t["cpu-folded"] = folded
        real = t["cpu-unicorn"] / float(total)
        stub = (t["api-unmodeled"] + t["syscall-faked"]) / float(total)
        t.setdefault("api-synth", 0)
        grade = "high" if real > 0.9 and stub < 0.02 else "medium" if real > 0.6 and stub < 0.2 else "low"
        return {"backend": "unicorn-" + self.arch, "counts": t, "total_steps": total, "instructions": total,
                "real_cpu_share": round(real, 4), "stub_share": round(stub, 4), "grade": grade, "lines": lines,
                "mismatches": []}

    def trace(self):
        env = self.env
        data = self.stages[0]["_data"]
        branches = sum(1 for s in self.steps if s.get("branch"))
        apis = [s for s in self.steps if s.get("api")]
        excs = sum(1 for e in env.events if e["kind"] == "exception")
        return {
            "schema": 2,
            "meta": {"title": "ShellTrace", "sample": self.sample_name, "sha256": hashlib.sha256(data).hexdigest(),
                     "size": len(data), "base": hx(self.base), "entry": hx(self.entry), "arch": self.arch,
                     "regs": self.regnames, "backend": "Unicorn (QEMU) %s + Capstone + fake 64-bit Windows" % self.arch,
                     "cpu_backend": "unicorn", "profile": self.profile["os_name"],
                     "preset": self.profile.get("preset"), "os_label": self.profile["os"]["label"].replace(" (WOW64)", "") + " (native %s)" % self.arch,
                     "options": {}, "ghost_depth": self.ghost_depth, "patches": self.patches_applied, "max_steps": self.max_steps,
                     "elapsed_s": round(self.elapsed, 2), "import_notes": self.import_notes},
            "stop": self.stop,
            "stats": {"steps": len(self.steps), "instructions": len(self.steps) - len(apis), "api_calls": len(apis),
                      "unmodeled_api_calls": sum(1 for s in apis if not s["api"].get("modeled", True)),
                      "branches": branches, "exceptions": excs, "low_confidence_steps": 0},
            "stages": [{k: v for k, v in st.items() if k != "_data"} for st in self.stages],
            "trust": self.trust_ledger(),
            "api_hashes": self.api_hashes,
            "env": env.summary(),
            "events": env.events,
            "regions": [{"base": hx(r.base), "size": r.size, "name": r.name, "perms": r.perms, "kind": r.kind}
                        for r in sorted(self.mem.regions, key=lambda r: r.base)][:200],
            "steps": self.steps,
        }
