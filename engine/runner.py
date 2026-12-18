"""
Runner: drives the CPU inside the fake Windows process one step at a time
and records the trace.

Besides the instruction/API timeline it tracks:
  - ghost paths at every conditional branch (state is restored after)
  - memory accessed by each instruction ("ma") and written ("mem")
  - a confidence value per step: values that came out of an unmodeled API
    or a faked syscall are tainted; instructions that use them, and
    branches decided by them, are marked less certain ("cf", "cfr").
    After an API with an unknown argument count the stack itself is
    uncertain, so every later step is capped.
  - stages: execution entering self-written or runtime-allocated code
  - call depth ("d") for the graph builder

It can stop and resume (step_once / seek), be deep-copied (clone) and be
patched (registers, flags, memory, EIP, or "take the other side of this
branch") so a session can fork the timeline.
"""

import copy
import hashlib
import re
import time

from .x86 import Memory, CPU, CpuFault, MemFault
from .x86.decoder import REG32, EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
from .x86.cpu import CF, PF, AF, ZF, SF, DF, OF
from .winenv import build_profile, WinEnv, EmulationStop

DEFAULT_BASE = 0x00A00000
REG_NAMES = [r.upper() for r in REG32] + ["EIP", "EFLAGS"]
FLAG_BITS = {"CF": CF, "PF": PF, "AF": AF, "ZF": ZF, "SF": SF, "DF": DF, "OF": OF}
FULL_REGS_EVERY = 256

SEG_NOTES = {0x30: "reads the PEB pointer from the TEB (fs:[0x30])",
             0x18: "reads the TEB's own address (fs:[0x18])",
             0x00: "touches the SEH chain head (fs:[0])",
             0xC0: "reads the WOW64 syscall gate (fs:[0xC0])"}

ALU_ALL = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "test", "xchg", "xadd", "cmpxchg",
           "bt", "bts", "btr", "btc", "imul2", "bsf", "bsr"}
UNARY = {"inc", "dec", "neg", "not", "rol", "ror", "rcl", "rcr", "shl", "shr", "sar", "bswap"}
FLAG_SETTERS = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "test", "inc", "dec", "neg",
                "rol", "ror", "rcl", "rcr", "shl", "shr", "sar", "bt", "bts", "btr", "btc", "mul",
                "imul", "imul2", "imul3", "bsf", "bsr", "xadd", "cmpxchg", "scas", "cmps", "popf", "sahf"}
FLAG_READERS = {"jcc", "setcc", "cmovcc", "adc", "sbb", "rcl", "rcr", "loope", "loopne", "pushf", "lahf"}
NO_DEST = {"cmp", "test", "bt", "push", "jcc", "jmp", "jmpind", "call", "callind", "ret", "nop", "loop",
           "loope", "loopne", "jecxz", "fpu", "fnstenv", "fwait", "cpuid", "rdtsc", "int3", "int", "hlt",
           "stos", "movs", "cmps", "scas", "pushf", "pusha", "clc", "stc", "cmc", "cld", "std"}


class OffsetList(list):
    """Step list that only stores new steps but reports the full count, so a
    forked clone keeps correct step numbers without copying the history."""

    def __init__(self, offset):
        list.__init__(self)
        self.offset = offset

    def __len__(self):
        return self.offset + list.__len__(self)

    def __bool__(self):
        return list.__len__(self) > 0

    def stored(self):
        return list(self)


class Runner(object):
    def __init__(self, code=b"", base=DEFAULT_BASE, entry=None, os_name="win10", preset="workstation",
                 overrides=None, max_steps=300000, ghost_depth=8, symbols=None, sample_name="shellcode.bin",
                 image=None, backend="python", fold=2000):
        self.code = code
        self.backend = backend
        self.folder = None
        if fold:
            try:
                from .x86.uc_backend import HAVE_UNICORN
                if HAVE_UNICORN:
                    from .fold import Folder
                    self.folder = Folder(self, threshold=int(fold))
            except Exception:
                self.folder = None
        self.base = base
        self.max_steps = max_steps
        self.ghost_depth = ghost_depth
        self.symbols = symbols or {}
        self.sample_name = sample_name
        self.options = {"os": os_name, "preset": preset, "overrides": overrides or {}}
        self.image = image
        self.mem = Memory()
        if backend == "python":
            self.cpu = CPU(self.mem)
        else:
            from .x86.uc_backend import make_cpu
            self.cpu = make_cpu(self.mem, backend)
        self.profile = build_profile(os_name, preset, overrides)
        self.env = WinEnv(self.mem, self.cpu, self.profile)
        self.env._sample_bytes = code if not image else b"".join(d for _, d, _ in image["maps"])
        args = None
        self.api_hashes = []
        self.import_notes = []
        self._prepare_hashes(code if not image else b"".join(d for _, d, _ in image["maps"]), "sample")
        if image:
            for addr, data, name in image["maps"]:
                self.mem.map(addr, max(len(data), 1), name, kind="shellcode", data=data)
            self.base = image["base"]
            self.entry = image["entry"] if entry is None else entry
            args = [image["base"], 1, 0] if image.get("is_dll") else None
            self.env.setup(self.entry, host_image=(image["base"], image["size"], image.get("name", sample_name)),
                           args=args)
        else:
            self.entry = base if entry is None else entry
            size = max(len(code), 1)
            self.mem.map(base, (size + 0xFFF) & ~0xFFF, "shellcode", kind="shellcode", data=code)
            self.env.setup(self.entry)
        self.mem.take_write_log()
        self.steps = []
        self.ghost_seen = {}
        self.page_seen = set()
        self.written = set()
        self.smc_reported = set()
        self.last_regs = None
        self.last_esp = None
        self.stop = None
        self.done = False
        self.depth = 0
        self.shadow = []          # ESP values right after each call's push
        self.elapsed = 0.0
        self.label_names = {int(k, 16): v for k, v in self.symbols.get("names", {}).items()}
        self.comments = {int(k, 16): v for k, v in self.symbols.get("comments", {}).items()}
        self.import_notes = getattr(self, "import_notes", [])
        if image and image.get("imports"):
            self._apply_pe_imports(image["imports"])
        self.import_notes += self._apply_ida_imports()
        # taint / confidence
        self.t_regs = set()
        self.t_mem = set()
        self.t_flags = False
        self.degraded = None
        # stages
        sample_bytes = code if not image else b"".join(d for _, d, _ in image["maps"])
        self.stages = [{"n": 0, "step": 0, "address": "0x%08X" % self.entry, "region": "sample",
                        "kind": "original", "size": len(sample_bytes),
                        "sha256": hashlib.sha256(sample_bytes).hexdigest(), "_data": sample_bytes}]
        self.patches_applied = []
        # trust ledger: how each recorded step was produced
        self.trust = {"cpu-verified": 0, "cpu-mismatch": 0, "cpu-unicorn": 0, "cpu-python": 0,
                      "cpu-model": 0, "cpu-unverified": 0, "api-modeled": 0, "api-synth": 0, "api-unmodeled": 0, "syscall-faked": 0,
                      "internal": 0, "tainted": 0}

    # ------------------------------------------------------------------
    # imports (IDA exports and PE files)
    # ------------------------------------------------------------------

    @staticmethod
    def _clean_import_name(name):
        n = name
        for pre in ("__imp__", "__imp_", "_imp__", "imp_", "j_", "ds:"):
            if n.startswith(pre):
                n = n[len(pre):]
        n = re.sub(r"@\d+$", "", n)
        n = re.sub(r"_\d+$", "", n)
        if n.startswith("_") and not n.startswith("__"):
            n = n[1:]
        return n

    def _find_export(self, name, dll=None):
        from .winenv.dlls import DLLS, normalize_dll_name
        if dll:
            base = self.env.load_library(dll, quiet=True)
            addr = self.env.get_proc_address(base, name)
            return self.env.module_by_base(base), addr
        order = ["kernel32.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "ws2_32.dll", "wininet.dll",
                 "urlmon.dll", "shell32.dll", "msvcrt.dll", "kernelbase.dll"] + sorted(DLLS)
        for d in order:
            if name in DLLS.get(d, {}):
                base = self.env.load_library(d, quiet=True)
                mod = self.env.module_by_base(base)
                return mod, mod.exports[name]
        return None, None

    def _apply_pe_imports(self, imports):
        for slot, (dll, name) in imports.items():
            if name.startswith("#"):
                name = int(name[1:])
            mod, addr = self._find_export(name, dll)
            if not addr:
                self.import_notes.append("import %s!%s could not be resolved" % (dll, name))
                continue
            self.mem._raw_write(slot, addr.to_bytes(4, "little"))
            self.label_names.setdefault(slot, "%s!%s" % (mod.display, name))

    def _apply_ida_imports(self):
        notes = []
        slots = dict(self.symbols.get("import_slots", {}))
        calls = dict(self.symbols.get("external_calls", {}))
        for k, v in self.symbols.get("external_names", {}).items():
            slots.setdefault(k, v)
        for kind, table in (("slot", slots), ("call", calls)):
            for k, raw in table.items():
                addr = int(k, 16)
                name = self._clean_import_name(raw)
                mod, fn_addr = self._find_export(name)
                if mod is None:
                    notes.append("%s at 0x%08X: %s not in the emulator's export lists" % (kind, addr, raw))
                    continue
                if not self.mem.is_mapped(addr):
                    self.mem.map(addr & ~0xFFF, 0x1000, "IDA imports", kind="iat")
                if kind == "slot":
                    self.mem._raw_write(addr, fn_addr.to_bytes(4, "little"))
                else:
                    self.env.stubs[addr] = (mod, name)
                self.label_names.setdefault(addr, "%s!%s" % (mod.display, name))
        return notes

    # ------------------------------------------------------------------
    # small helpers
    # ------------------------------------------------------------------

    def regs_now(self):
        c = self.cpu
        return list(c.regs) + [c.eip, c.eflags]

    def _regs_field(self, step):
        now = self.regs_now()
        idx = len(self.steps)
        if self.last_regs is None or idx % FULL_REGS_EVERY == 0:
            step["regs"] = {REG_NAMES[i]: "0x%08X" % now[i] for i in range(10)}
        else:
            rd = {}
            for i in range(10):
                if now[i] != self.last_regs[i]:
                    rd[REG_NAMES[i]] = "0x%08X" % now[i]
            step["rd"] = rd
        self.last_regs = now

    def _stack_field(self, step, writes):
        esp = self.cpu.regs[ESP]
        if esp != self.last_esp or any(esp - 4 <= w[0] < esp + 16 for w in (writes or ())):
            step["stack"] = self._stack()
            self.last_esp = esp

    def _stack(self):
        esp = self.cpu.regs[ESP]
        out = []
        for i in range(4):
            try:
                v = self.mem.u32(esp + 4 * i)
            except MemFault:
                break
            out.append(["0x%08X" % (esp + 4 * i), "0x%08X" % v])
        return out

    def _symbolize(self, addr):
        if addr in self.label_names:
            return self.label_names[addr]
        if addr in self.env.stubs:
            mod, name = self.env.stubs[addr]
            return "%s!%s" % (mod.display, name) if mod else "ntdll!<%s>" % name
        return None

    def _text(self, insn):
        t = insn.text
        if insn.ops and insn.ops[0][0] == "j":
            sym = self._symbolize(insn.ops[0][1])
            if sym:
                t += "  ; " + sym
        return t

    def _mem_operands(self, insn):
        """(notes, accessed addresses) for an instruction about to run."""
        notes = []
        addrs = []
        for op in insn.ops:
            if op[0] != "m" or insn.op == "lea":
                continue
            try:
                a = self.cpu.ea(op)
            except Exception:
                continue
            addrs.append(a)
            if op[2] == 4 and op[3] is None and op[4] is None:
                n = SEG_NOTES.get(op[6])
                if n:
                    notes.append(n)
                    continue
            d = self.env.describe_address(a)
            if d:
                notes.append(d)
        if insn.op in ("lods", "movs", "cmps", "scas", "stos"):
            regs = {"lods": (ESI,), "stos": (EDI,), "scas": (EDI,)}.get(insn.op, (ESI, EDI))
            for r in regs:
                a = self.cpu.regs[r]
                addrs.append(a)
                d = self.env.describe_address(a)
                if d and insn.op != "stos":
                    notes.append(d)
        return notes, addrs

    def _fmt_write(self, w):
        addr, old, new = w
        return {"addr": "0x%08X" % addr, "old": old[:64].hex(), "new": new[:64].hex(), "len": len(new),
                "ascii": "".join(chr(b) if 32 <= b < 127 else "." for b in new[:64])}

    # ------------------------------------------------------------------
    # taint (confidence)
    # ------------------------------------------------------------------

    @staticmethod
    def _ridx(op):
        n = op[2]
        return n - 4 if op[1] == 1 and n >= 4 else n

    def _op_tainted(self, op):
        k = op[0]
        if k == "r":
            return self._ridx(op) in self.t_regs
        if k == "m":
            if not self.t_mem:
                return False
            a = self.cpu.ea(op)
            return any((a + i) in self.t_mem for i in range(op[1] or 4))
        return False

    def _taint_pre(self, insn):
        if not (self.t_regs or self.t_mem or self.t_flags):
            return False, False
        op = insn.op
        ops = insn.ops
        reads = []
        if op in ALU_ALL or op in UNARY:
            reads = list(ops)
        elif op in ("mov", "movzx", "movsx", "cmovcc", "push", "jmpind", "callind", "out"):
            reads = [ops[-1]] if op not in ("push", "jmpind", "callind") else [ops[0]]
        elif op == "lea":
            m = ops[1]
            reads = [("r", 4, r) for r in (m[3], m[4]) if r is not None]
        elif op == "imul3":
            reads = [ops[1]]
        elif op in ("mul", "imul", "div", "idiv"):
            reads = [ops[0], ("r", 4, EAX)] + ([("r", 4, EDX)] if op in ("div", "idiv") else [])
        elif op == "pop":
            reads = [("m", 4, None, ESP, None, 1, 0, False)]
        elif op in ("lods", "movs", "cmps"):
            reads = [("m", insn.size, None, ESI, None, 1, 0, False)]
            if op == "cmps":
                reads.append(("m", insn.size, None, EDI, None, 1, 0, False))
        elif op in ("stos", "scas"):
            reads = [("r", 4, EAX)]
            if op == "scas":
                reads.append(("m", insn.size, None, EDI, None, 1, 0, False))
        t = False
        for o in reads:
            try:
                if self._op_tainted(o):
                    t = True
                    break
            except Exception:
                pass
        flag_dep = (op in FLAG_READERS and self.t_flags) or \
                   (op in ("loop", "loope", "loopne", "jecxz") and ECX in self.t_regs)
        if op in ("adc", "sbb", "rcl", "rcr") and self.t_flags:
            t = True
        return t, flag_dep

    def _taint_post(self, insn, t, writes):
        if not (t or self.t_regs or self.t_mem or self.t_flags):
            return
        op = insn.op
        ops = insn.ops
        # register destinations
        dests = []
        if op in ("mul", "imul", "div", "idiv", "cdq"):
            dests = [EAX, EDX]
        elif op in ("lods", "cwde"):
            dests = [EAX]
        elif op == "xchg":
            dests = [self._ridx(o) for o in ops if o[0] == "r"]
        elif op in ("cpuid", "rdtsc"):
            for r in (EAX, EBX, ECX, EDX):
                self.t_regs.discard(r)
        elif op == "popa":
            for r in range(8):
                self.t_regs.discard(r)
        elif op not in NO_DEST and ops and ops[0][0] == "r":
            dests = [self._ridx(ops[0])]
        if op == "xor" and len(ops) == 2 and ops[0] == ops[1]:
            t = False
        for r in dests:
            if t:
                self.t_regs.add(r)
            else:
                self.t_regs.discard(r)
        for addr, _old, new in writes:
            rng = range(addr, addr + len(new))
            if t:
                if len(self.t_mem) < 1000000:
                    self.t_mem.update(rng)
            elif self.t_mem:
                self.t_mem.difference_update(rng)
        if op in FLAG_SETTERS:
            self.t_flags = t

    def _confidence(self, step, t, flag_dep):
        cf = 1.0
        reason = None
        if flag_dep:
            cf, reason = 0.4, "branch decided by a value an unmodeled API or faked syscall returned"
        elif t:
            cf, reason = 0.7, "uses a value an unmodeled API or faked syscall returned"
        if self.degraded and cf > 0.5:
            cf, reason = 0.5, self.degraded
        if cf < 1.0:
            step["cf"] = cf
            step["cfr"] = reason

    # ------------------------------------------------------------------
    # ghost paths
    # ------------------------------------------------------------------

    def ghost(self, start):
        cpu = self.cpu
        mem = self.mem
        snap = cpu.snapshot()
        mem.begin_journal()
        rows = []
        end = None
        was_verifying = getattr(cpu, "verify_enabled", None)
        if was_verifying:
            cpu.verify_enabled = False
        try:
            cpu.eip = start
            for _ in range(self.ghost_depth):
                if self.env.is_stub(cpu.eip):
                    rows.append({"addr": "0x%08X" % cpu.eip, "bytes": "",
                                 "text": "call " + (self._symbolize(cpu.eip) or "?"), "api": True})
                    end = "reaches an API call"
                    break
                try:
                    info = cpu.step()
                except CpuFault as f:
                    rows.append({"addr": "0x%08X" % cpu.eip, "bytes": "", "text": "<%s>" % f.kind})
                    end = "faults (%s)" % f.kind
                    break
                ins = info.insn
                rows.append({"addr": "0x%08X" % ins.addr, "bytes": ins.hexbytes, "text": self._text(ins)})
                if ins.op == "hlt":
                    break
        finally:
            mem.rollback()
            mem.take_write_log()
            cpu.restore(snap)
            if was_verifying:
                cpu.verify_enabled = True
        return rows, end

    # ------------------------------------------------------------------
    # stepping
    # ------------------------------------------------------------------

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
        """Advance until n steps are recorded (state is then 'before step n')."""
        while len(self.steps) < n and not self.done and len(self.steps) < self.max_steps:
            self.step_once()

    def clone(self, light=False):
        """Deep copy. light=True shares nothing but drops the recorded steps
        (the copy stores only steps made after the fork, numbered on)."""
        if not light:
            return copy.deepcopy(self)
        steps = self.steps
        events = self.env.events
        self.steps = OffsetList(len(steps))
        self.env.events = list(events)
        try:
            c = copy.deepcopy(self)
        finally:
            self.steps = steps
            self.env.events = events
        return c

    def _finish(self, step, reason, detail):
        step["final"] = True
        self.steps.append(step)
        self.stop = {"reason": reason, "detail": detail}
        self.done = True
        return False

    def step_once(self):
        if self.done:
            return False
        cpu = self.cpu
        env = self.env
        mem = self.mem
        env.step_index = len(self.steps)
        eip = cpu.eip
        step = {"addr": "0x%08X" % eip}
        if self.depth:
            step["d"] = self.depth
        label = self.label_names.get(eip)
        if label:
            step["label"] = label

        if env.is_stub(eip):
            return self._api(step, eip)

        self._check_region(step, eip)
        if self.folder is not None and self.folder.tick(eip) and self.folder.try_fold(step, eip):
            return True
        try:
            insn = cpu.fetch(eip)
        except CpuFault as f:
            if f.kind != "decode" or not hasattr(cpu, "_capstone_insn"):
                return self._fault(step, f, eip)
            try:
                insn = cpu._capstone_insn(eip)     # Unicorn backend runs what we can't decode
            except CpuFault as f2:
                return self._fault(step, f2, eip)
        notes_r, accessed = self._mem_operands(insn)
        if accessed and env._ntdll_sys is not None:
            for a in accessed:
                env.syswatch.note(env, a, len(self.steps))
        mval = None
        if accessed and insn.op in ("cmp", "test", "bt", "and", "or", "sub") and insn.ops and insn.ops[0][0] == "m":
            try:
                mval = self.mem.read_int(accessed[0], insn.ops[0][1] or 4)
            except MemFault:
                mval = None
        t, flag_dep = self._taint_pre(insn)
        try:
            info = cpu.step()
        except CpuFault as f:
            step["bytes"] = insn.hexbytes
            step["text"] = self._text(insn)
            if f.kind == "halt":
                step["note"] = "hlt: end of shellcode"
                self._regs_field(step)
                return self._finish(step, "hlt", "reached hlt at 0x%08X" % eip)
            return self._fault(step, f, eip)

        step["bytes"] = insn.hexbytes
        step["text"] = self._text(insn)
        self._tally_cpu(step, insn)
        if accessed:
            step["ma"] = ["0x%08X" % a for a in accessed[:3]]
            if mval is not None:
                step["mv"] = "0x%X" % mval
        notes = []
        writes = mem.take_write_log()
        self._taint_post(insn, t, writes)
        self._confidence(step, t, flag_dep)
        if writes:
            self._track_writes(writes)
            step["mem"] = [self._fmt_write(w) for w in writes[:4]]
            for w in writes[:2]:
                d = env.describe_address(w[0])
                if d:
                    notes.append("writes " + d)
        for r in notes_r:
            if not any(r in n for n in notes):
                notes.append(r if r.startswith(("reads", "touches")) else "reads " + r)
        if info.call_target is not None:
            if info.call_target == eip + insn.length:
                notes.append("GetPC: call to the next instruction pushes EIP")
            self.shadow.append(self.cpu.regs[ESP])
        self._unwind()
        sys_stop = None
        for kind, data in info.events:
            if kind == "fpu":
                continue
            if kind == "syscall":
                evs, sys_stop = env.take_syscall()
                for ev in evs:
                    if ev["kind"] == "api":
                        step["api"] = ev
                        self.trust["api-modeled" if ev.get("modeled") else "syscall-faked"] += 1
                        self.trust["cpu-model"] = max(0, self.trust["cpu-model"] - 1)
                        notes.append("SYSCALL -> %s" % ev["name"])
                    else:
                        step.setdefault("events", []).append(ev)
                        if not ev.get("name"):
                            self.trust["syscall-faked"] += 1
                            self.trust["cpu-model"] = max(0, self.trust["cpu-model"] - 1)
                self.t_regs.add(EAX)
                continue
            data = dict(data)
            if kind == "getpc":
                data["detail"] = "fnstenv writes the FPU instruction pointer (0x%08X) to memory: GetPC" % data["leaked_eip"]
                notes.append("GetPC: fnstenv stores the FPU instruction pointer (0x%08X)" % data["leaked_eip"])
            elif kind == "cpuid":
                r = data["result"]
                data["detail"] = "cpuid leaf 0x%X -> eax=%08X ebx=%08X ecx=%08X edx=%08X" % (data["leaf"], r[0], r[1], r[2], r[3])
                if data["leaf"] == 1:
                    data["detail"] += " (hypervisor bit %s)" % ("SET" if r[2] & (1 << 31) else "clear")
                notes.append("cpuid leaf 0x%X" % data["leaf"])
            elif kind == "rdtsc":
                data["detail"] = "rdtsc -> 0x%X" % data["value"]
                notes.append("reads the timestamp counter")
            elif kind == "syscall":
                self.t_regs.add(EAX)
                self.trust["syscall-faked"] += 1
                self.trust["cpu-model"] = max(0, self.trust["cpu-model"] - 1)
            ev = env.record(kind, **data)
            step.setdefault("events", []).append(ev)
        if info.branch is not None:
            self._branch(step, eip, info.branch, notes)
        cm = self.comments.get(eip)
        if cm:
            notes.append("IDA: " + cm)
        if notes:
            step["note"] = "; ".join(notes)
        self._regs_field(step)
        self._stack_field(step, writes)
        if sys_stop is not None:
            return self._finish(step, sys_stop.reason, sys_stop.detail)
        self.steps.append(step)
        return True

    def _branch(self, step, eip, branch, notes):
        taken, target, fall = branch
        alt = fall if taken else target
        key = (eip, taken)
        count = self.ghost_seen.get(key, (0, None))
        br = {"taken": taken, "target": "0x%08X" % target, "fallthrough": "0x%08X" % fall,
              "alt": "0x%08X" % alt}
        if count[0] < 2:
            rows, end = self.ghost(alt)
            br["ghost"] = rows
            if end:
                br["ghostEnd"] = end
            self.ghost_seen[key] = (count[0] + 1, count[1] if count[1] is not None else len(self.steps))
        else:
            br["ghostRef"] = count[1]
        step["branch"] = br
        notes.append("branch %s" % ("taken" if taken else "not taken"))

    def _api(self, step, eip):
        env = self.env
        mem = self.mem
        n_events = len(env.events)
        pre_stack = self._stack()
        try:
            ev = env.call_stub(eip)
        except EmulationStop as s:
            ev = env.events[-1] if len(env.events) > n_events else None
            self._api_step(step, ev, eip)
            return self._finish(step, s.reason, s.detail)
        self._api_step(step, ev, eip)
        step["stack"] = pre_stack
        self.last_esp = None
        if ev is not None and ev.get("kind") == "thread":
            self.shadow = []
        self._unwind()
        writes = mem.take_write_log()
        if ev is not None and ev.get("kind") == "api":
            unknown = not ev.get("argc_known", True)
            if not ev.get("modeled", True):
                self.t_regs.add(EAX)
            else:
                self.t_regs.discard(EAX)
            if writes and self.t_mem:
                for addr, _o, new in writes:
                    self.t_mem.difference_update(range(addr, addr + len(new)))
            if unknown:
                self.degraded = "stack layout uncertain after %s (argument count unknown)" % ev.get("api")
            self._confidence(step, not ev.get("modeled", True), False)
        elif ev is not None and ev.get("kind") == "syscall":
            self.t_regs.add(EAX)
        if writes:
            self._track_writes(writes)
            step["mem"] = [self._fmt_write(w) for w in writes[:4]]
        extra = [e for e in env.events[n_events:] if e is not ev]
        if extra:
            step["events"] = extra
        self.steps.append(step)
        return True

    def _tally_cpu(self, step, insn):
        cpu = self.cpu
        lv = getattr(cpu, "last_verify", None)
        if lv == "verified":
            self.trust["cpu-verified"] += 1
        elif lv == "mismatch":
            self.trust["cpu-mismatch"] += 1
            if cpu.mismatches:
                step["vx"] = cpu.mismatches[-1]["diffs"]
        elif lv == "model":
            self.trust["cpu-model"] += 1
        elif lv == "unverifiable":
            self.trust["cpu-unverified"] += 1
        elif self.backend == "unicorn":
            from .x86.uc_backend import PY_ONLY
            self.trust["cpu-model" if insn.op in PY_ONLY else "cpu-unicorn"] += 1
            if insn.op == "uc":
                step["note"] = "decoded by Capstone, executed by Unicorn"
        else:
            self.trust["cpu-python"] += 1

    def trust_ledger(self):
        """Aggregate: how much of this run is real CPU emulation vs. modelled vs. stubbed."""
        t = dict(self.trust)
        t["tainted"] = sum(1 for s in self.steps if "cf" in s)
        folded = t.get("cpu-folded", 0)
        cpu_steps = t["cpu-verified"] + t["cpu-mismatch"] + t["cpu-unicorn"] + t["cpu-python"] + t["cpu-model"] + \
            t["cpu-unverified"] + folded
        api = t["api-modeled"] + t["api-unmodeled"] + t["syscall-faked"] + t["internal"]
        total = max(cpu_steps + api, 1)
        real = t["cpu-verified"] + t["cpu-unicorn"] + folded
        lines = []
        pct = lambda n: round(100.0 * n / total, 1)
        if self.backend == "verify":
            lines.append("%.1f%% of steps ran on the Python CPU and matched Unicorn (QEMU) exactly" % pct(t["cpu-verified"]))
            if t["cpu-mismatch"]:
                lines.append("%d steps DISAGREED with Unicorn (see mismatches)" % t["cpu-mismatch"])
            if t["cpu-unverified"]:
                lines.append("%d steps could not be cross-checked (Unicorn limitation or known QEMU bug)" % t["cpu-unverified"])
        elif self.backend == "unicorn":
            lines.append("%.1f%% of steps executed by Unicorn (QEMU)" % pct(t["cpu-unicorn"]))
        else:
            lines.append("%.1f%% of steps ran on the Python CPU (not cross-checked in this run; "
                         "use --backend verify)" % pct(t["cpu-python"]))
        if folded:
            lines.append("%.1f%% (%d instructions) ran inside folded hot loops, executed by Unicorn" % (pct(folded), folded))
        lines.append("%.1f%% were modelled instructions (cpuid/rdtsc/int/x87 GetPC answered by the fake machine)" % pct(t["cpu-model"]))
        lines.append("%.1f%% were API calls with a hand-written handler, %.1f%% with a synthesized handler, "
                     "%.1f%% hit unmodelled stubs, %.1f%% faked syscalls"
                     % (pct(t["api-modeled"]), pct(t.get("api-synth", 0)), pct(t["api-unmodeled"]), pct(t["syscall-faked"])))
        if t["tainted"]:
            lines.append("%.1f%% of steps depended on a stubbed/faked value (low confidence)" % pct(t["tainted"]))
        verified_real = real / float(total)
        stub_share = (t["api-unmodeled"] + t["syscall-faked"] + t["tainted"]) / float(total)
        if self.backend == "python":
            grade = None
        else:
            grade = "high" if verified_real > 0.9 and stub_share < 0.02 and not t["cpu-mismatch"] else \
                "medium" if verified_real > 0.6 and stub_share < 0.2 and t["cpu-mismatch"] < 5 else "low"
        mism = getattr(self.cpu, "mismatches", [])
        return {"backend": self.backend, "counts": t, "total_steps": total, "instructions": total,
                "real_cpu_share": round(verified_real, 4), "stub_share": round(stub_share, 4),
                "grade": grade, "lines": lines, "mismatches": mism[:20]}

    def _api_step(self, step, ev, eip):
        if ev is not None and ev.get("kind") == "api":
            bucket = "api-synth" if ev.get("synth") else "api-modeled" if ev.get("modeled", True) else "api-unmodeled"
            self.trust[bucket] = self.trust.get(bucket, 0) + 1
        elif ev is not None and ev.get("kind") == "syscall":
            self.trust["syscall-faked"] += 1
        else:
            self.trust["internal"] += 1
        step["bytes"] = ""
        if ev is None or ev.get("kind") != "api":
            if ev is None:
                step["text"] = "call %s" % (self._symbolize(eip) or "?")
            else:
                step["text"] = "<%s>" % ev["kind"].replace("_", " ")
                step["note"] = ev.get("detail") or ev["kind"]
                step["events"] = [ev]
            self._regs_field(step)
            step["stack"] = self._stack()
            return
        args = ", ".join(a["text"] if a["text"] is not None else a["value"] for a in ev.get("args", []))
        step["text"] = "%s(%s)" % (ev.get("api", "?"), args)
        step["api"] = ev
        step["note"] = ev.get("detail") or ""
        if not ev.get("modeled", True):
            step["note"] = (step["note"] + "; " if step["note"] else "") + "API not modeled: returned a default value"
        self._regs_field(step)
        step["stack"] = self._stack()

    def _unwind(self):
        """Call depth = calls whose return address is still on the stack.
        Frames disappear however the stack is unwound (ret, pop, add esp,
        exception resume), so call/pop tricks don't skew it."""
        esp = self.cpu.regs[ESP]
        sh = self.shadow
        while sh and esp > sh[-1]:
            sh.pop()
        self.depth = len(sh)

    def _track_writes(self, writes):
        for addr, old, new in writes:
            r = self.mem.region_at(addr)
            if r is None:
                continue
            if r.kind in ("shellcode", "alloc") and len(self.written) < 4000000:
                self.written.update(range(addr, addr + len(new)))
            elif r.kind == "image" and bytes(old) != bytes(new):
                self.env.note_dll_write(addr, new)

    def _prepare_hashes(self, data, where, stage=None):
        """Name the API-hash constants in some bytes and make those APIs
        resolvable in the fake DLLs (so hash-walking resolvers find them)."""
        if not data or len(data) > 4 * 1024 * 1024:
            return []
        try:
            from .apihash import scan
            hits = scan(data)
        except Exception as e:          # the hash DB is an aid, never a reason to fail
            self.import_notes.append("API-hash scan failed: %s" % e)
            return []
        by_dll = {}
        for h in hits:
            h["where"] = where
            if stage is not None:
                h["stage"] = stage
            by_dll.setdefault(h["dll"], []).append(h["name"])
            self.api_hashes.append(h)
        for dll, names in by_dll.items():
            self.env.add_exports(dll, names)
        return hits

    def _new_stage(self, step, eip, region, kind, base, size):
        try:
            data = self.mem.read(base, min(size, 0x100000))
        except MemFault:
            data = b""
        if data:
            self._prepare_hashes(data, "stage %d" % len(self.stages), stage=len(self.stages))
        n = len(self.stages)
        self.stages.append({"n": n, "step": len(self.steps), "address": "0x%08X" % eip,
                            "region": region, "kind": kind, "base": "0x%08X" % base, "size": len(data),
                            "sha256": hashlib.sha256(data).hexdigest(), "_data": data})
        step["stage"] = n

    def _check_region(self, step, eip):
        if eip in self.written:
            r = self.mem.region_at(eip)
            key = r.base if r else eip >> 12
            if key not in self.smc_reported:
                self.smc_reported.add(key)
                ev = self.env.record("enter_code", address=eip, region=r.name if r else "?",
                                     self_written=True,
                                     detail="executes code the sample itself wrote at runtime "
                                            "(decoded / self-modifying / downloaded)")
                step.setdefault("events", []).append(ev)
                if r is not None:
                    self._new_stage(step, eip, r.name, "self-written", r.base, r.size)
        page = eip >> 12
        if page in self.page_seen:
            return
        self.page_seen.add(page)
        region = self.mem.region_at(eip)
        if region is None:
            return
        alloc = self.env.allocation_at(eip)
        if alloc and alloc["source"] not in ("loader",):
            first = not alloc["executed"]
            alloc["executed"] = True
            ev = self.env.record("enter_code", address=eip, region=region.name, base=alloc["base"],
                                 detail="execution moves into memory allocated at runtime by %s (0x%08X)"
                                        % (alloc["source"], alloc["base"]))
            step.setdefault("events", []).append(ev)
            if first and "stage" not in step:
                self._new_stage(step, eip, region.name, "runtime-allocated", alloc["base"], alloc["size"])
        elif region.kind == "stack":
            ev = self.env.record("enter_code", address=eip, region=region.name,
                                 detail="executes code on the stack")
            step.setdefault("events", []).append(ev)

    def _fault(self, step, f, eip):
        env = self.env
        step.setdefault("bytes", "")
        step.setdefault("text", "<%s>" % f.kind)
        n_events = len(env.events)
        handled = env.dispatch_exception(f, eip)
        evs = env.events[n_events:]
        if evs:
            step["events"] = evs
        self.mem.take_write_log()
        if handled:
            self._unwind()
            step["note"] = "%s at 0x%08X -> exception handler 0x%08X" % (f.kind, eip, self.cpu.eip)
            step["exception"] = True
            self._regs_field(step)
            step["stack"] = self._stack()
            self.steps.append(step)
            return True
        step["note"] = "unhandled %s: %s" % (f.kind, f.detail or ("address 0x%08X" % f.addr))
        self._regs_field(step)
        return self._finish(step, "fault", str(f))

    # ------------------------------------------------------------------
    # patching (forks)
    # ------------------------------------------------------------------

    def apply_patch(self, p):
        """p: {"reg": "EAX", "value": n} | {"flag": "ZF", "value": 0/1} |
        {"mem": addr, "hex": "90 90"} | {"eip": addr} | {"profile": {...}}"""
        cpu = self.cpu
        if "reg" in p:
            name = p["reg"].upper()
            v = int(p["value"]) & 0xFFFFFFFF
            if name == "EIP":
                cpu.eip = v
            elif name == "EFLAGS":
                cpu.eflags = v | 2
            else:
                cpu.regs[REG_NAMES.index(name)] = v
                self.t_regs.discard(REG_NAMES.index(name))
        elif "flag" in p:
            bit = FLAG_BITS[p["flag"].upper()]
            cpu.eflags = (cpu.eflags | bit) if p["value"] else (cpu.eflags & ~bit)
        elif "mem" in p:
            data = bytes.fromhex(p["hex"].replace(" ", ""))
            self.mem.write(int(p["mem"]), data)
            self.mem.take_write_log()
            cpu._cache.clear()
        elif "eip" in p:
            cpu.eip = int(p["eip"]) & 0xFFFFFFFF
        elif "profile" in p:
            self.env.p.update(p["profile"])
        else:
            raise ValueError("unknown patch %r" % (p,))
        self.patches_applied.append(dict(p, step=len(self.steps)))
        self.last_regs = None
        self.last_esp = None

    def force_other_branch(self):
        """Execute the conditional branch at EIP, then continue down the side
        it did NOT take. Returns False if EIP isn't a conditional branch."""
        try:
            insn = self.cpu.fetch(self.cpu.eip)
        except CpuFault:
            return False
        if insn.op not in ("jcc", "loop", "loope", "loopne", "jecxz"):
            return False
        self.step_once()
        step = self.steps[-1]
        br = step.get("branch")
        if not br:
            return False
        self.cpu.eip = int(br["alt"], 16)
        step["forced"] = True
        step["note"] = (step.get("note", "") + "; " if step.get("note") else "") + \
            "FORKED: execution forced down the %s side (%s)" % ("fall-through" if br["taken"] else "taken", br["alt"])
        self.patches_applied.append({"force_branch": br["alt"], "step": len(self.steps) - 1})
        self.last_regs = None
        return True

    # ------------------------------------------------------------------
    # output
    # ------------------------------------------------------------------

    def stage_list(self):
        return [{k: v for k, v in s.items() if not k.startswith("_")} for s in self.stages]

    def artifacts(self):
        """(name, bytes, description) for everything worth saving to disk."""
        out = []
        for s in self.stages[1:]:
            out.append(("stage_%d_%s.bin" % (s["n"], s["base"]), s["_data"],
                        "stage %d (%s) entered at step %d" % (s["n"], s["kind"], s["step"])))
        for i, inj in enumerate(self.env.injection_payloads):
            out.append(("injected_%d_%s.bin" % (i, inj["address"]), inj["data"],
                        "written into %s at %s" % (inj["target"], inj["address"])))
        for i, f in enumerate(self.env.files.values()):
            if f["by_sample"] and f["data"]:
                safe = re.sub(r"[^A-Za-z0-9._-]", "_", f["path"].split("\\")[-1])
                out.append(("dropped_%d_%s" % (i, safe), bytes(f["data"]), "file written: " + f["path"]))
        return out

    def trace(self):
        env = self.env
        unmodeled_steps = sum(1 for s in self.steps if s.get("api") and not s["api"].get("modeled", True))
        low = sum(1 for s in self.steps if "cf" in s)
        return {
            "schema": 2,
            "meta": {
                "title": "ShellTrace",
                "sample": self.sample_name,
                "sha256": self.stages[0]["sha256"],
                "size": self.stages[0]["size"],
                "base": "0x%08X" % self.base,
                "entry": "0x%08X" % self.entry,
                "input": (self.image or {}).get("format", "raw shellcode"),
                "backend": {"python": "pure-Python x86-32", "verify": "pure-Python x86-32, every step cross-checked in Unicorn",
                            "unicorn": "Unicorn (QEMU) x86-32 + Python decoder/Capstone"}[self.backend] + " + fake Windows",
                "cpu_backend": self.backend,
                "profile": env.p["os_name"],
                "preset": env.p["preset"],
                "os_label": env.os["label"],
                "options": self.options,
                "ghost_depth": self.ghost_depth,
                "max_steps": self.max_steps,
                "elapsed_s": round(self.elapsed, 3),
                "import_notes": self.import_notes,
                "patches": self.patches_applied,
            },
            "stop": self.stop,
            "stats": {
                "steps": len(self.steps),
                "instructions": self.cpu.icount,
                "api_calls": sum(1 for s in self.steps if s.get("api")),
                "unmodeled_api_calls": unmodeled_steps,
                "branches": sum(1 for s in self.steps if s.get("branch")),
                "exceptions": sum(1 for e in env.events if e["kind"] == "exception"),
                "low_confidence_steps": low,
            },
            "stages": self.stage_list(),
            "trust": self.trust_ledger(),
            "api_hashes": self.api_hashes,
            "env": env.summary(),
            "events": env.events,
            "regions": [r.as_dict() for r in self.mem.regions],
            "steps": self.steps,
        }

    def final_memory_strings(self, min_len=5):
        """Printable strings in sample/allocated memory at the end of the run,
        split into ones already visible in the original bytes and ones that
        only exist after the sample decoded/built them."""
        original = self.stages[0]["_data"]
        orig_strings = set(_strings(original, min_len))
        found = []
        for r in self.mem.regions:
            if r.kind not in ("shellcode", "alloc", "heap", "stack"):
                continue
            try:
                data = self.mem.read(r.base, min(r.size, 0x200000))
            except MemFault:
                continue
            for s in _strings(data, min_len):
                if s not in orig_strings:
                    found.append((r.name, s))
        seen = set()
        uniq = []
        for region, s in found:
            if s not in seen:
                seen.add(s)
                uniq.append({"region": region, "string": s})
        return {"original": sorted(orig_strings), "decoded": uniq[:500]}


def _strings(data, min_len):
    out = []
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        out.append(m.group().decode("latin-1"))
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
        out.append(m.group().decode("utf-16-le"))
    return out
