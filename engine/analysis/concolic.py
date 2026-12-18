"""
Concolic solving of environment checks with z3.

The concrete solver in idioms.py handles "compare a traced value with a
constant". Real checks are often more: a hash of the computer name, a
formula over the CPU count, a byte loop over a buffer. This module
re-executes the run concretely up to the check and, alongside, keeps a
symbolic (z3) copy of every value that came from the environment:

  - bytes an API wrote into a caller's buffer (GetComputerName, GetSystemInfo, recv, ...)
  - EAX returned by APIs
  - bytes read from PEB / TEB / KUSER_SHARED_DATA
  - CPUID / RDTSC results

Instructions over symbolic values are interpreted in z3 (mov/movzx/movsx,
add/sub/adc-less arithmetic, logic, shifts/rotates, imul, lea, push/pop,
cmp/test, xchg, lods/stos, cdq ...). Every earlier branch that depends on
a symbolic value is pinned to the direction it really took (that is the
"concolic" part: same path, so loops unroll exactly as observed). The
target branch is asked to go the other way. z3 then gives concrete inputs,
which become patches; the patched run is executed to check the branch
really flips.

Limits: values used as addresses are concretized; unsupported instructions
over symbolic data concretize them (reported); one target branch occurrence
at a time; x86-32 traces only.
"""

import time

try:
    import z3
    HAVE_Z3 = True
except ImportError:          # pragma: no cover
    HAVE_Z3 = False

from ..x86.decoder import EAX, ECX, EDX, EBX, ESP, EBP, ESI, EDI
from ..winenv.env import PEB_ADDR, TEB_ADDR, KUSER_ADDR

REGN = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
SYS_REGIONS = ((PEB_ADDR, 0x1000, "PEB"), (TEB_ADDR, 0x1000, "TEB"), (KUSER_ADDR, 0x1000, "KUSER"))


class Unsupported(Exception):
    pass


class Sym(object):
    def __init__(self):
        self.reg = [None] * 8          # z3 BV32 or None (concrete)
        self.mem = {}                  # addr -> z3 BV8
        self.flags = None              # (kind, a, b, res, bits)
        self.inputs = []               # (name, z3 var, patch-builder info)
        self.path = []                 # pinned constraints
        self.concretized = []
        self.orig = {}                 # input byte address -> value the API really produced


def _bv(v, bits=32):
    return z3.BitVecVal(v & ((1 << bits) - 1), bits)


class Concolic(object):
    def __init__(self, make_runner, trace, timeout_ms=8000, printable=True):
        if not HAVE_Z3:
            raise RuntimeError("z3 is not installed (pip install z3-solver)")
        self.make_runner = make_runner
        self.trace = trace
        self.timeout_ms = timeout_ms
        self.printable = printable

    # ------------------------------------------------------------------
    # symbolic value helpers
    # ------------------------------------------------------------------

    def _rget(self, S, cpu, size, n):
        if size == 4:
            e = S.reg[n]
            return e if e is not None else None
        if size == 2:
            e = S.reg[n]
            return z3.Extract(15, 0, e) if e is not None else None
        # 8-bit: n 0-3 = low bytes, 4-7 = high bytes of regs 0-3
        if n < 4:
            e = S.reg[n]
            return z3.Extract(7, 0, e) if e is not None else None
        e = S.reg[n - 4]
        return z3.Extract(15, 8, e) if e is not None else None

    def _rset(self, S, cpu, size, n, val):
        """val: z3 expr of `size*8` bits or None (= now concrete, read back from cpu after step)."""
        if size == 4:
            S.reg[n] = val
            return
        idx = n if size == 2 or n < 4 else n - 4
        cur = S.reg[idx]
        if val is None and cur is None:
            return
        conc = _bv(cpu.regs[idx])
        base = cur if cur is not None else conc
        if size == 2:
            S.reg[idx] = z3.Concat(z3.Extract(31, 16, base), val if val is not None else z3.Extract(15, 0, conc))
        elif n < 4:
            S.reg[idx] = z3.Concat(z3.Extract(31, 8, base), val if val is not None else z3.Extract(7, 0, conc))
        else:
            S.reg[idx] = z3.Concat(z3.Extract(31, 16, base), val if val is not None else z3.Extract(15, 8, conc),
                                   z3.Extract(7, 0, base))

    def _mget(self, S, cpu, addr, size):
        parts = [S.mem.get(addr + i) for i in range(size)]
        if all(p is None for p in parts):
            return None
        out = []
        for i in range(size - 1, -1, -1):
            p = parts[i]
            if p is None:
                p = _bv(cpu.mem.read(addr + i, 1)[0], 8)
            out.append(p)
        return z3.Concat(*out) if len(out) > 1 else out[0]

    def _mset(self, S, addr, size, val):
        for i in range(size):
            if val is None:
                S.mem.pop(addr + i, None)
            else:
                S.mem[addr + i] = z3.simplify(z3.Extract(8 * i + 7, 8 * i, val))

    def _get(self, S, cpu, op):
        """Symbolic value of an operand, or None if concrete."""
        kind = op[0]
        if kind == "r":
            return self._rget(S, cpu, op[1], op[2])
        if kind == "m":
            self._check_addr_concrete(S, op)
            return self._mget(S, cpu, cpu.ea(op), op[1])
        return None

    def _conc(self, cpu, op):
        size = op[1] or 4
        if op[0] == "r":
            return _bv(cpu.get_reg(size, op[2]), size * 8)
        if op[0] == "m":
            return _bv(cpu.mem.read_int(cpu.ea(op), size), size * 8)
        if op[0] == "i":
            return _bv(op[2], size * 8)
        raise Unsupported("operand %r" % (op,))

    def _val(self, S, cpu, op):
        v = self._get(S, cpu, op) if op[0] in ("r", "m") else None
        return v if v is not None else self._conc(cpu, op)

    def _check_addr_concrete(self, S, op):
        for r in (op[3], op[4]):
            if r is not None and S.reg[r] is not None:
                S.concretized.append("address register %s" % REGN[r])
                S.reg[r] = None

    def _put(self, S, cpu, op, val):
        if op[0] == "r":
            self._rset(S, cpu, op[1], op[2], val)
        elif op[0] == "m":
            self._check_addr_concrete(S, op)
            self._mset(S, cpu.ea(op), op[1], val)

    # ------------------------------------------------------------------
    # one instruction
    # ------------------------------------------------------------------

    def _sym_step(self, S, cpu, ins):
        """Update the symbolic state for `ins` (called BEFORE the concrete step)."""
        op = ins.op
        ops = ins.ops
        size = ins.size or 4
        bits = size * 8
        symbolic_in = any(self._get(S, cpu, o) is not None for o in ops if o[0] in ("r", "m")) \
            if op not in ("lea", "push", "pop", "lods", "stos", "jcc") else True
        if op == "jcc":
            return
        if op in ("mov",):
            self._put(S, cpu, ops[0], self._get(S, cpu, ops[1]) if ops[1][0] in ("r", "m") else None)
            return
        if op in ("movzx", "movsx"):
            src = self._get(S, cpu, ops[1])
            if src is None:
                self._put(S, cpu, ops[0], None)
            else:
                ext = ops[0][1] * 8 - ops[1][1] * 8
                self._put(S, cpu, ops[0], z3.ZeroExt(ext, src) if op == "movzx" else z3.SignExt(ext, src))
            return
        if op == "lea":
            m = ops[1]
            terms = []
            symb = False
            for r, sc in ((m[3], 1), (m[4], m[5])):
                if r is None:
                    continue
                e = S.reg[r]
                if e is not None:
                    symb = True
                terms.append((e if e is not None else _bv(cpu.regs[r])) * sc)
            if symb:
                e = _bv(m[6])
                for t in terms:
                    e = e + t
                self._put(S, cpu, ops[0], e)
            else:
                self._put(S, cpu, ops[0], None)
            return
        if op == "push":
            v = self._get(S, cpu, ops[0]) if ops[0][0] in ("r", "m") else None
            self._mset(S, (cpu.regs[ESP] - size) & 0xFFFFFFFF, size, v)
            return
        if op == "pop":
            v = self._mget(S, cpu, cpu.regs[ESP], size)
            self._put(S, cpu, ops[0], v)
            return
        if op == "xchg":
            a, b = self._get(S, cpu, ops[0]), self._get(S, cpu, ops[1])
            self._put(S, cpu, ops[0], b)
            self._put(S, cpu, ops[1], a)
            return
        if op == "lods":
            v = self._mget(S, cpu, cpu.regs[ESI], size)
            self._rset(S, cpu, size, EAX if size == 4 else 0, v)
            return
        if op == "stos":
            v = self._rget(S, cpu, size, 0)
            self._mset(S, cpu.regs[EDI], size, v)
            return
        if op == "cdq":
            e = S.reg[EAX]
            S.reg[EDX] = None if e is None else z3.If(z3.Extract(31, 31, e) == 1, _bv(0xFFFFFFFF), _bv(0))
            return
        if not symbolic_in:
            # all inputs concrete: outputs become concrete
            for o in ops[:1]:
                if o[0] in ("r", "m") and op not in ("cmp", "test", "bt"):
                    self._put(S, cpu, o, None)
            if op in ("cmp", "test", "add", "sub", "and", "or", "xor", "inc", "dec", "neg", "shl", "shr", "sar",
                      "rol", "ror", "imul2", "imul3", "bt", "not"):
                S.flags = None
            if op in ("mul", "imul", "div", "idiv"):
                S.reg[EAX] = S.reg[EDX] = None
            return
        if op in ("add", "sub", "and", "or", "xor", "cmp", "test"):
            a = self._val(S, cpu, ops[0])
            b = self._val(S, cpu, ops[1])
            if b.size() < a.size():
                b = z3.SignExt(a.size() - b.size(), b)
            res = {"add": a + b, "sub": a - b, "cmp": a - b, "and": a & b, "test": a & b,
                   "or": a | b, "xor": a ^ b}[op]
            S.flags = ({"add": "add", "sub": "sub", "cmp": "sub"}.get(op, "logic"), a, b, res, a.size())
            if op not in ("cmp", "test"):
                if op == "xor" and ops[0] == ops[1]:
                    res = None                      # xor reg,reg = 0, concrete
                self._put(S, cpu, ops[0], res)
            return
        if op in ("inc", "dec", "neg", "not"):
            a = self._val(S, cpu, ops[0])
            res = {"inc": a + 1, "dec": a - 1, "neg": -a, "not": ~a}[op]
            if op != "not":
                S.flags = ({"inc": "add", "dec": "sub", "neg": "sub"}[op], a if op != "neg" else _bv(0, a.size()),
                           _bv(1, a.size()) if op != "neg" else a, res, a.size())
            self._put(S, cpu, ops[0], res)
            return
        if op in ("shl", "shr", "sar", "rol", "ror"):
            a = self._val(S, cpu, ops[0])
            if ops[1][0] == "i":
                c = ops[1][2] & 0x1F
            else:
                if S.reg[ECX] is not None:
                    raise Unsupported("symbolic shift count")
                c = cpu.regs[ECX] & 0x1F
            if c == 0:
                return
            n = a.size()
            res = {"shl": a << c, "shr": z3.LShR(a, c), "sar": a >> c,
                   "rol": z3.RotateLeft(a, c), "ror": z3.RotateRight(a, c)}[op]
            S.flags = ("logic", a, a, res, n) if op in ("shl", "shr", "sar") else S.flags
            self._put(S, cpu, ops[0], res)
            return
        if op in ("imul2", "imul3"):
            a = self._val(S, cpu, ops[1] if op == "imul3" else ops[0])
            b = self._val(S, cpu, ops[2] if op == "imul3" else ops[1])
            if b.size() < a.size():
                b = z3.SignExt(a.size() - b.size(), b)
            res = a * b
            S.flags = ("mul", a, b, res, a.size())
            self._put(S, cpu, ops[0], res)
            return
        if op == "bt":
            a = self._val(S, cpu, ops[0])
            if ops[1][0] != "i":
                raise Unsupported("bt with register bit index")
            S.flags = ("bt", a, ops[1][2] % a.size(), None, a.size())
            return
        raise Unsupported(ins.text)

    def _cond(self, S, cc):
        """z3 Bool for condition code cc (0-15) from the symbolic flag source."""
        kind, a, b, res, n = S.flags
        if kind == "bt":
            cf = z3.Extract(b, b, a) == 1
            zf = sf = of = None
        else:
            zf = res == 0
            sf = z3.Extract(n - 1, n - 1, res) == 1
            if kind == "sub":
                cf = z3.ULT(a, b)
                of = z3.And(z3.Extract(n - 1, n - 1, a) != z3.Extract(n - 1, n - 1, b),
                            z3.Extract(n - 1, n - 1, res) != z3.Extract(n - 1, n - 1, a))
            elif kind == "add":
                cf = z3.ULT(res, a)
                of = z3.And(z3.Extract(n - 1, n - 1, a) == z3.Extract(n - 1, n - 1, b),
                            z3.Extract(n - 1, n - 1, res) != z3.Extract(n - 1, n - 1, a))
            elif kind == "mul":
                wide = z3.SignExt(n, a) * z3.SignExt(n, b)
                cf = of = wide != z3.SignExt(n, res)
            else:
                cf = z3.BoolVal(False)
                of = z3.BoolVal(False)
        table = {0: lambda: of, 1: lambda: z3.Not(of), 2: lambda: cf, 3: lambda: z3.Not(cf),
                 4: lambda: zf, 5: lambda: z3.Not(zf), 6: lambda: z3.Or(cf, zf), 7: lambda: z3.Not(z3.Or(cf, zf)),
                 8: lambda: sf, 9: lambda: z3.Not(sf), 12: lambda: sf != of, 13: lambda: sf == of,
                 14: lambda: z3.Or(zf, sf != of), 15: lambda: z3.And(z3.Not(zf), sf == of)}
        if cc not in table:
            raise Unsupported("parity condition")
        e = table[cc]()
        if e is None:
            raise Unsupported("flag not produced by bt")
        return e

    # ------------------------------------------------------------------
    # driver
    # ------------------------------------------------------------------

    def _new_input(self, S, name, bits, where):
        v = z3.BitVec(name, bits)
        S.inputs.append((name, v, where))
        return v

    def _replay_capture(self, S, targets, window, time_limit):
        """Replay concretely to max(targets), keeping symbolic state. Returns
        (runner, {step: (taken, cond or None)}) for the target steps, pinning
        every other symbolic branch to the direction it really took."""
        import time as _t
        t0 = _t.time()
        steps = self.trace["steps"]
        last = max(targets)
        start = max(0, min(targets) - window)
        r = self.make_runner()
        r.seek(start)
        cpu = r.cpu
        captured = {}
        tset = set(targets)
        n_api = 0
        while len(r.steps) <= last and not r.done:
            if _t.time() - t0 > time_limit:
                return None, {}, "time limit while replaying"
            k = len(r.steps)
            eip = cpu.eip
            if r.env.is_stub(eip):
                r.step_once()
                st = r.steps[-1]
                api = st.get("api") or {}
                n_api += 1
                nm = api.get("name", "api")
                S.reg[ECX] = S.reg[EDX] = None
                if api.get("kind") == "api":
                    S.reg[EAX] = self._new_input(S, "ret_%d_%s" % (k, nm), 32, ("reg", "EAX", k + 1))
                    for wi, w in enumerate(st.get("mem") or []):
                        a = int(w["addr"], 16)
                        newb = bytes.fromhex(w.get("new", ""))
                        for i in range(min(w["len"], 64)):
                            if i < len(newb):
                                S.orig[a + i] = newb[i]
                            if a + i == cpu.regs[ESP] or a + i < 0x10000:
                                continue
                            S.mem[a + i] = self._new_input(S, "buf_%d_%s_w%d_%X" % (k, nm, wi, a + i), 8,
                                                           ("mem", a + i, k + 1))
                else:
                    S.reg[EAX] = None
                continue
            ins = cpu.fetch(eip)
            for o in ins.ops:
                if o[0] == "m" and ins.op != "lea":
                    try:
                        a = cpu.ea(o)
                    except Exception:
                        continue
                    for base, size, nm in SYS_REGIONS:
                        if base <= a < base + size and nm != "TEB":
                            for i in range(o[1] or 4):
                                if a + i not in S.mem:
                                    S.mem[a + i] = self._new_input(S, "%s_%X" % (nm, a + i - base), 8,
                                                                   ("mem", a + i, start))
            try:
                if ins.op == "jcc" and S.flags is not None:
                    taken = bool(cpu.cond(ins.cond))
                    try:
                        c = self._cond(S, ins.cond)
                    except Unsupported as e:
                        c = None
                        S.concretized.append("branch at step %d: %s" % (k, e))
                    if k in tset:
                        captured[k] = (taken, c)
                    elif c is not None:
                        S.path.append(c if taken else z3.Not(c))
                elif ins.op in ("cpuid", "rdtsc"):
                    pass
                else:
                    self._sym_step(S, cpu, ins)
            except Unsupported as e:
                S.concretized.append("step %d %s: %s" % (k, ins.text, e))
                for o in ins.ops[:1]:
                    if o[0] in ("r", "m"):
                        try:
                            self._put(S, cpu, o, None)
                        except Exception:
                            pass
                S.flags = None
            r.step_once()
            if ins.op in ("cpuid",):
                for reg in (EAX, EBX, ECX, EDX):
                    S.reg[reg] = self._new_input(S, "cpuid_%d_%s" % (k, REGN[reg]), 32, ("reg", REGN[reg], k + 1))
            elif ins.op == "rdtsc":
                for reg in (EAX, EDX):
                    S.reg[reg] = self._new_input(S, "rdtsc_%d_%s" % (k, REGN[reg]), 32, ("reg", REGN[reg], k + 1))
            if ins.op not in ("jcc",) and len(r.steps) and r.steps[-1].get("exception"):
                S.flags = None
        return r, captured, None

    def solve_joint(self, target_steps, window=4000, time_limit=90):
        """Find ONE assignment of environment inputs that flips every branch in
        target_steps at once (joint multi-constraint solving across the path),
        instead of solving each check on its own. Verified by a single re-run."""
        targets = sorted(set(target_steps))
        if not targets:
            return {"ok": False, "why": "no target steps"}
        S = Sym()
        r, captured, err = self._replay_capture(S, targets, window, time_limit)
        if err:
            return {"ok": False, "why": err}
        usable = {k: v for k, v in captured.items() if v[1] is not None}
        if not usable:
            return {"ok": False, "why": "none of the target branches depend on a tracked environment input",
                    "concretized": S.concretized[:8]}
        solver = z3.Optimize()
        solver.set("timeout", self.timeout_ms)
        for c in S.path:
            solver.add(c)
        used = set()
        for k, (taken, cond) in usable.items():
            want = z3.Not(cond) if taken else cond
            solver.add(want)
            used |= {str(v) for v in z3.z3util.get_vars(want)}
        for c in S.path:
            used |= {str(v) for v in z3.z3util.get_vars(c)}
        if self.printable:
            for name, v, where in S.inputs:
                if name in used and v.size() == 8 and name.startswith("buf_"):
                    conc = r.mem.read(where[1], 1)[0] if where[0] == "mem" and r.mem.is_mapped(where[1]) else 0
                    if 0x20 < conc < 0x7F:
                        solver.add(z3.Or(z3.And(v >= ord("A"), v <= ord("Z")),
                                         z3.And(v >= ord("0"), v <= ord("9")), v == ord("-")))
        for name, v, where in S.inputs:
            if name in used and where[0] == "mem" and r.mem.is_mapped(where[1]):
                solver.add_soft(v == r.mem.read(where[1], 1)[0], 4 ** (where[1] % 4))
        if solver.check() != z3.sat:
            return {"ok": False, "why": "no single input assignment flips all %d checks together "
                    "(they conflict on this path)" % len(usable), "targets": targets,
                    "concretized": S.concretized[:8]}
        m = solver.model()
        patches, changed = {}, []
        for name, v, where in S.inputs:
            if name not in used:
                continue
            val = m.eval(v, model_completion=True).as_long()
            if where[0] == "mem":
                _, addr, st = where
                old = r.mem.read(addr, 1)[0] if r.mem.is_mapped(addr) else None
                if old == val:
                    continue
                patches.setdefault(st, {}).setdefault("mem", {})[addr] = val
                changed.append((name, old, val))
            else:
                _, reg, st = where
                patches.setdefault(st, {}).setdefault("reg", {})[reg] = val
                changed.append((name, None, val))
        plist = []
        for st, p in sorted(patches.items()):
            for reg, val in p.get("reg", {}).items():
                plist.append((st, {"reg": reg, "value": val}))
            mem = p.get("mem", {})
            for run in _runs(sorted(mem)):
                plist.append((st, {"mem": run[0], "hex": bytes(mem[a] for a in run).hex()}))
        out = {"ok": True, "targets": targets, "flipped_together": sorted(usable),
               "skipped": sorted(set(targets) - set(usable)), "patches": plist,
               "inputs_changed": [{"input": n, "was": o, "now": v} for n, o, v in changed],
               "path_constraints": len(S.path), "concretized": S.concretized[:8]}
        text = _as_text(changed, S.orig, S.inputs)
        if text:
            out["as_text"] = text
        return out

    def verify_joint(self, result):
        """Re-run once with the joint patches and confirm EVERY target branch flipped."""
        if not result.get("ok"):
            return False
        from ..run import apply_patches
        steps = self.trace["steps"]
        want = {}
        for k in result["flipped_together"]:
            want[steps[k]["addr"]] = not bool(steps[k]["branch"]["taken"])
        r = self.make_runner()
        apply_patches(r, result["patches"])
        r.seek(max(result["targets"]) + 1)
        seen = {}
        first = min(p[0] for p in result["patches"]) if result["patches"] else 0
        for s in r.steps[first:]:
            a = s.get("addr")
            if a in want and s.get("branch") and a not in seen:
                seen[a] = bool(s["branch"]["taken"])
        ok = bool(seen) and all(seen.get(a) == want[a] for a in want if a in seen)
        result["verified"] = ok
        result["verified_sites"] = len(seen)
        return ok

    def solve(self, target_step, window=4000, time_limit=60):
        """Try to flip the branch recorded at `target_step`."""
        t0 = time.time()
        steps = self.trace["steps"]
        tgt = steps[target_step]
        if not tgt.get("branch"):
            return {"ok": False, "why": "step %d is not a conditional branch" % target_step}
        start = max(0, target_step - window)
        r = self.make_runner()
        r.seek(start)
        cpu = r.cpu
        S = Sym()
        n_api = 0
        while len(r.steps) < target_step and not r.done:
            if time.time() - t0 > time_limit:
                return {"ok": False, "why": "time limit while replaying"}
            k = len(r.steps)
            eip = cpu.eip
            if r.env.is_stub(eip):
                r.step_once()
                st = r.steps[-1]
                api = st.get("api") or {}
                n_api += 1
                nm = api.get("name", "api")
                S.reg[ECX] = S.reg[EDX] = None
                if api.get("kind") == "api":
                    S.reg[EAX] = self._new_input(S, "ret_%d_%s" % (k, nm), 32, ("reg", "EAX", k + 1))
                    for wi, w in enumerate(st.get("mem") or []):
                        a = int(w["addr"], 16)
                        newb = bytes.fromhex(w.get("new", ""))
                        for i in range(min(w["len"], 64)):
                            if i < len(newb):
                                S.orig[a + i] = newb[i]
                            if a + i == cpu.regs[ESP] or a + i < 0x10000:
                                continue
                            S.mem[a + i] = self._new_input(S, "buf_%d_%s_w%d_%X" % (k, nm, wi, a + i), 8,
                                                           ("mem", a + i, k + 1))
                else:
                    S.reg[EAX] = None
                continue
            ins = cpu.fetch(eip)
            # environment structures read directly
            for o in ins.ops:
                if o[0] == "m" and ins.op != "lea":
                    try:
                        a = cpu.ea(o)
                    except Exception:
                        continue
                    for base, size, nm in SYS_REGIONS:
                        if base <= a < base + size and nm != "TEB":
                            for i in range(o[1] or 4):
                                if a + i not in S.mem:
                                    S.mem[a + i] = self._new_input(S, "%s_%X" % (nm, a + i - base), 8,
                                                                   ("mem", a + i, start))
            try:
                if ins.op == "jcc" and S.flags is not None and k != target_step:
                    taken = bool(cpu.cond(ins.cond))
                    try:
                        c = self._cond(S, ins.cond)
                        S.path.append(c if taken else z3.Not(c))
                    except Unsupported as e:
                        S.concretized.append("branch at step %d: %s" % (k, e))
                elif ins.op in ("cpuid", "rdtsc"):
                    pass
                else:
                    self._sym_step(S, cpu, ins)
            except Unsupported as e:
                S.concretized.append("step %d %s: %s" % (k, ins.text, e))
                for i in range(8):
                    pass
                for o in ins.ops[:1]:
                    if o[0] in ("r", "m"):
                        try:
                            self._put(S, cpu, o, None)
                        except Exception:
                            pass
                S.flags = None
            r.step_once()
            if ins.op in ("cpuid",):
                for reg in (EAX, EBX, ECX, EDX):
                    S.reg[reg] = self._new_input(S, "cpuid_%d_%s" % (k, REGN[reg]), 32, ("reg", REGN[reg], k + 1))
            elif ins.op == "rdtsc":
                for reg in (EAX, EDX):
                    S.reg[reg] = self._new_input(S, "rdtsc_%d_%s" % (k, REGN[reg]), 32, ("reg", REGN[reg], k + 1))
            if ins.op in ("call", "callind", "ret", "jmp", "jmpind"):
                pass
            if ins.op not in ("jcc",) and len(r.steps) and r.steps[-1].get("exception"):
                S.flags = None
        if len(r.steps) != target_step:
            return {"ok": False, "why": "replay diverged before step %d" % target_step}
        ins = cpu.fetch(cpu.eip)
        if ins.op != "jcc":
            return {"ok": False, "why": "step %d is not a jcc in replay" % target_step}
        if S.flags is None:
            return {"ok": False, "why": "the branch condition does not depend on any environment input"
                                        " we track (or it was concretized)", "concretized": S.concretized[:8]}
        taken = bool(cpu.cond(ins.cond))
        cond = self._cond(S, ins.cond)
        solver = z3.Optimize()          # prefer the smallest change: keep every input we can
        solver.set("timeout", self.timeout_ms)
        for c in S.path:
            solver.add(c)
        want = z3.Not(cond) if taken else cond
        solver.add(want)
        used = {str(v) for v in z3.z3util.get_vars(want)}
        for c in S.path:
            used |= {str(v) for v in z3.z3util.get_vars(c)}
        # keep strings looking like strings
        if self.printable:
            for name, v, where in S.inputs:
                if name in used and v.size() == 8 and name.startswith("buf_"):
                    conc = cpu.mem.read(where[1], 1)[0] if where[0] == "mem" else 0
                    if 0x20 < conc < 0x7F:
                        solver.add(z3.Or(z3.And(v >= ord("A"), v <= ord("Z")), z3.And(v >= ord("0"), v <= ord("9")),
                                         v == ord("-")))
        for name, v, where in S.inputs:
            if name in used:
                if where[0] == "mem" and r.mem.is_mapped(where[1]):
                    # changing a high byte of a dword costs more: prefer small numeric changes
                    solver.add_soft(v == r.mem.read(where[1], 1)[0], 4 ** (where[1] % 4))
                elif where[0] == "reg":
                    pass
        res = solver.check()
        if res != z3.sat:
            return {"ok": False, "why": "z3: %s (the other side is unreachable on this path)" % res,
                    "concretized": S.concretized[:8], "inputs": sorted(used)}
        m = solver.model()
        patches = {}
        changed = []
        for name, v, where in S.inputs:
            if name not in used:
                continue
            val = m.eval(v, model_completion=True).as_long()
            if where[0] == "mem":
                _, addr, st = where
                old = r.mem.read(addr, 1)[0] if r.mem.is_mapped(addr) else None
                if old == val:
                    continue
                patches.setdefault(st, {}).setdefault("mem", {})[addr] = val
                changed.append((name, old, val))
            else:
                _, reg, st = where
                patches.setdefault(st, {}).setdefault("reg", {})[reg] = val
                changed.append((name, None, val))
        plist = []
        for st, p in sorted(patches.items()):
            for reg, val in p.get("reg", {}).items():
                plist.append((st, {"reg": reg, "value": val}))
            mem = p.get("mem", {})
            for run in _runs(sorted(mem)):
                plist.append((st, {"mem": run[0], "hex": bytes(mem[a] for a in run).hex()}))
        out = {"ok": True, "target_step": target_step, "taken_now": taken, "patches": plist,
               "inputs_changed": [{"input": n, "was": o, "now": v} for n, o, v in changed],
               "path_constraints": len(S.path), "concretized": S.concretized[:8],
               "seconds": round(time.time() - t0, 2)}
        text = _as_text(changed, S.orig, S.inputs)
        if text:
            out["as_text"] = text
        return out

    def verify(self, result):
        """Run with the patches; does the branch at the target site go the other way?"""
        if not result.get("ok"):
            return False
        from ..run import apply_patches
        r = self.make_runner()
        apply_patches(r, result["patches"])
        tgt = result["target_step"]
        site = self.trace["steps"][tgt]["addr"]
        r.seek(tgt + 1)
        for s in r.steps[min(p[0] for p in result["patches"]):]:
            if s.get("addr") == site and s.get("branch"):
                ok = bool(s["branch"]["taken"]) != bool(result["taken_now"])
                result["verified"] = ok
                return ok
        result["verified"] = False
        return False


def _runs(addrs):
    out, cur = [], []
    for a in addrs:
        if cur and a != cur[-1] + 1:
            out.append(cur)
            cur = []
        cur.append(a)
    if cur:
        out.append(cur)
    return out


def _as_text(changed, orig, inputs):
    """Show an API output buffer the solver changed as the full new string."""
    extent = {}
    for name, v, where in inputs:
        if name.startswith("buf_") and where[0] == "mem":
            key = name.rsplit("_", 1)[0]
            extent.setdefault(key, set()).add(where[1])
    newv = {}
    for name, old, new in changed:
        if name.startswith("buf_"):
            newv[int(name.rsplit("_", 1)[1], 16)] = new
            newv.setdefault("_keys", set()).add(name.rsplit("_", 1)[0])
    out = []
    for key in newv.get("_keys", ()):
        addrs = sorted(extent.get(key, ()))
        if not addrs:
            continue
        s = bytearray()
        for a in addrs:
            b = newv.get(a, orig.get(a, 0))
            if b == 0:
                break
            s.append(b)
        if s and all(32 <= b < 127 for b in s):
            out.append({"buffer": key, "at": "0x%08X" % addrs[0], "text": s.decode()})
    return out


def solve_check(make_runner, trace, step, **kw):
    c = Concolic(make_runner, trace)
    res = c.solve(step, **{k: v for k, v in kw.items() if k in ("window", "time_limit")})
    if res.get("ok"):
        c.verify(res)
    return res


def solve_joint(make_runner, trace, steps, **kw):
    """One input assignment that flips every branch in `steps` together."""
    c = Concolic(make_runner, trace)
    res = c.solve_joint(steps, **{k: v for k, v in kw.items() if k in ("window", "time_limit")})
    if res.get("ok"):
        c.verify_joint(res)
    return res
