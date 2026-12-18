"""
What the code is doing, in plain English:

  loops()          repeated backward branches, labelled (API-name hashing,
                   XOR decoding, copying, generic) with iteration counts
  branch_checks()  for each conditional branch site, where the value it
                   tests came from (a small def-use walk back through the
                   recorded steps) and what kind of check that makes it
                   (debugger, VM, timing, sandbox, OS version, ...)
  solve()          light constraint solving for a branch: the condition
                   that held, what would flip it, and a concrete patch
                   (memory byte or register) that takes the other path.
                   Pattern-based plus a small concrete search over
                   candidate values; not a general SMT solver.
"""

import re

from .index import TraceIndex, mnemonic, operands, reg_of, REG_RE

CC_NAMES = {"o": 0, "no": 1, "b": 2, "c": 2, "nae": 2, "ae": 3, "nb": 3, "nc": 3, "e": 4, "z": 4,
            "ne": 5, "nz": 5, "be": 6, "na": 6, "a": 7, "nbe": 7, "s": 8, "ns": 9, "p": 10, "pe": 10,
            "np": 11, "po": 11, "l": 12, "nge": 12, "ge": 13, "nl": 13, "le": 14, "ng": 14, "g": 15, "nle": 15}
CC_TEXT = ["overflow", "no overflow", "below (unsigned)", "above or equal (unsigned)", "equal / zero",
           "not equal / non-zero", "below or equal (unsigned)", "above (unsigned)", "negative", "non-negative",
           "parity even", "parity odd", "less (signed)", "greater or equal (signed)", "less or equal (signed)",
           "greater (signed)"]
FLAG_SETTING = {"add", "or", "adc", "sbb", "and", "sub", "xor", "cmp", "test", "inc", "dec", "neg", "shl",
                "shr", "sar", "rol", "ror", "bt", "bts", "btr", "btc", "scasb", "scasd", "cmpsb", "cmpsd",
                "bsf", "bsr", "imul", "mul"}
WRITES_FIRST = {"mov", "movzx", "movsx", "lea", "pop", "xor", "add", "sub", "and", "or", "shl", "shr", "sar",
                "rol", "ror", "inc", "dec", "neg", "not", "imul", "adc", "sbb", "xchg", "bswap", "bsf", "bsr"}
WRITES_FIRST.update("cmov" + c for c in CC_NAMES)
WRITES_FIRST.update("set" + c for c in CC_NAMES)

CHECK_RULES = [
    # (regex over origin text, kind, label)
    (r"PEB\.BeingDebugged", "anti-debug", "anti-debug: PEB.BeingDebugged"),
    (r"PEB\.NtGlobalFlag", "anti-debug", "anti-debug: PEB.NtGlobalFlag heap-debug flags"),
    (r"ProcessHeap\.(Force)?Flags", "anti-debug", "anti-debug: process heap flags"),
    (r"IsDebuggerPresent|CheckRemoteDebuggerPresent|ProcessDebug", "anti-debug", "anti-debug: debugger API"),
    (r"exception handler|SEH resume|exception resume", "anti-debug", "anti-debug: exception-handler side effect (int3/SEH trick)"),
    (r"KdDebuggerEnabled", "anti-debug", "anti-debug: kernel debugger flag"),
    (r"cpuid leaf 0x0*1 ECX", "anti-vm", "anti-VM: CPUID hypervisor bit"),
    (r"cpuid leaf 0x4000000", "anti-vm", "anti-VM: CPUID hypervisor vendor"),
    (r"cpuid leaf", "anti-vm", "anti-VM: CPUID fingerprint"),
    (r"rdtsc|RDTSC", "timing", "timing check: RDTSC delta"),
    (r"GetTickCount|QueryPerformanceCounter|TickCount", "timing", "timing check: tick count"),
    (r"GlobalMemoryStatusEx|GetSystemInfo|GetDiskFreeSpace|NumberOfProcessors", "sandbox", "sandbox check: hardware size"),
    (r"GetCursorPos|GetLastInputInfo", "sandbox", "sandbox check: user activity"),
    (r"Process32|FindWindow", "sandbox", "sandbox check: analysis tools running"),
    (r"GetUserName|GetComputerName", "sandbox", "sandbox check: user/computer name"),
    (r"VMware|VBox|vm_probe|I/O port", "anti-vm", "anti-VM: VM artifact"),
    (r"GetFileAttributes|CreateFile", "sandbox", "environment check: file present?"),
    (r"RegOpenKey|RegQueryValue", "sandbox", "environment check: registry key present?"),
    (r"PEB\.OSMajorVersion|PEB\.OSMinorVersion|PEB\.OSBuildNumber|GetVersion|RtlGetVersion|NtMajorVersion",
     "os-gate", "OS version gate"),
    (r"CreateMutex|GetLastError", "guard", "single-instance check (mutex)"),
    (r"connect|send|recv|InternetReadFile|HttpSendRequest|URLDownloadToFile|gethostbyname", "network",
     "network result check"),
    (r"export name|AddressOfNames", "resolver", "API resolution: hash/name compare"),
    (r"VirtualAlloc|HeapAlloc|LoadLibrary|GetProcAddress", "resolver", "API result check (NULL?)"),
]


# ----------------------------------------------------------------------
# loops
# ----------------------------------------------------------------------

def loops(ix, min_iter=3):
    sites = {}
    for i in ix.branch_steps:
        s = ix.steps[i]
        br = s["branch"]
        tgt = int(br["target"], 16)
        addr = int(s["addr"], 16)
        if tgt > addr:
            continue
        rec = sites.setdefault(s["addr"], {"site": s["addr"], "head": br["target"], "taken": 0, "steps": []})
        rec["steps"].append(i)
        if br["taken"]:
            rec["taken"] += 1
    # iterations that ran inside folded hot loops (engine/fold.py) still count
    for s in ix.steps:
        f = s.get("fold")
        if not f:
            continue
        for rec in sites.values():
            h = f.get("hits", {}).get(rec["site"])
            if h:
                rec["taken"] += h
                rec["folded"] = rec.get("folded", 0) + h
    out = []
    for rec in sites.values():
        if rec["taken"] + 1 < min_iter:
            continue
        head = int(rec["head"], 16)
        site = int(rec["site"], 16)
        body = []
        seen = set()
        first = rec["steps"][0]
        # collect the loop body text from the steps of the first iterations
        j = first
        while j >= 0 and len(body) < 64:
            s = ix.steps[j]
            if s.get("bytes"):
                a = int(s["addr"], 16)
                if head <= a <= site and s["addr"] not in seen:
                    seen.add(s["addr"])
                    body.append((a, s.get("text", "")))
                elif not (head <= a <= site) and j < first:
                    break
            j -= 1
        body.sort()
        texts = [t for _, t in body]
        joined = "\n".join(texts)
        label = "loop"
        kind = "loop"
        m = re.search(r"\bro[rl] \w+,0x([0-9a-f]+)", joined)
        if m and re.search(r"\badd\b", joined):
            label = "API-name hashing loop (%s %d)" % ("ROR" if "ror" in joined else "ROL", int(m.group(1), 16))
            kind = "hash"
        elif re.search(r"xor BYTE PTR \[[^\]]+\],0x([0-9a-f]+)", joined):
            k = re.search(r"xor BYTE PTR \[[^\]]+\],0x([0-9a-f]+)", joined).group(1)
            label = "XOR decode loop (key 0x%s)" % k.upper()
            kind = "decode"
        elif re.search(r"\blods[bd]?\b", joined) and re.search(r"\bxor al,", joined) and re.search(r"\bstos", joined):
            k = re.search(r"xor al,0x([0-9a-f]+)", joined)
            label = "XOR decode loop (key 0x%s)" % (k.group(1).upper() if k else "?")
            kind = "decode"
        elif re.search(r"\bxor (BYTE|DWORD) PTR \[", joined):
            label = "XOR decode loop (key in register)"
            kind = "decode"
        elif re.search(r"\brep movs|\bmovs", joined):
            label = "copy loop"
            kind = "copy"
        elif re.search(r"AddressOfNames|export name", " ".join(ix.note(i) for i in rec["steps"][:20])):
            label = "export-table walk"
            kind = "resolver"
        out.append({"site": rec["site"], "head": rec["head"], "iterations": rec["taken"] + 1,
                    "first_step": rec["steps"][0], "last_step": rec["steps"][-1], "label": label,
                    "kind": kind, "body": texts[:24], "folded_iterations": rec.get("folded", 0)})
    out.sort(key=lambda r: r["first_step"])
    return out


# ----------------------------------------------------------------------
# def-use walk
# ----------------------------------------------------------------------

def _writes_reg(ix, k, reg):
    s = ix.steps[k]
    text = s.get("text", "")
    if s.get("api"):
        return reg == "EAX"
    if text.startswith("<exception resume"):
        return reg in (s.get("rd") or s.get("regs") or {})
    m = mnemonic(text)
    ops = operands(text)
    if m in ("cpuid",):
        return reg in ("EAX", "EBX", "ECX", "EDX")
    if m == "rdtsc":
        return reg in ("EAX", "EDX")
    if m in ("lodsb", "lodsd", "lodsw", "cwde", "cbw"):
        return reg == "EAX"
    if m in ("mul", "div", "idiv") or (m == "imul" and len(ops) == 1):
        return reg in ("EAX", "EDX")
    if m == "cdq":
        return reg == "EDX"
    if m in ("loop", "loope", "loopne"):
        return reg == "ECX"
    if m == "popa":
        return reg != "ESP"
    if m == "xchg":
        return any(reg_of(o) == reg for o in ops)
    if m in WRITES_FIRST and ops:
        return reg_of(ops[0]) == reg
    return False


def _origin_of_reg(ix, j, reg, depth=0, budget=60):
    """Describe where the value of `reg` used at step j came from."""
    if depth > 4:
        return []
    k = j - 1
    lo = max(0, j - budget)
    while k >= lo:
        if _writes_reg(ix, k, reg):
            break
        k -= 1
    if k < lo:
        return [{"step": None, "text": "%s set before step %d" % (reg, lo)}]
    s = ix.steps[k]
    text = s.get("text", "")
    if s.get("api"):
        return [{"step": k, "text": "return value of %s" % s["api"]["api"], "api": s["api"]["name"]}]
    if text.startswith("<exception resume"):
        return [{"step": k, "text": "%s set by an exception handler (SEH resume restored the CONTEXT)" % reg}]
    m = mnemonic(text)
    note = s.get("note", "")
    if m == "cpuid":
        regs = ix.regs_before(k)
        leaf = regs.get("EAX", "?")
        return [{"step": k, "text": "cpuid leaf %s %s" % (leaf, reg), "cpuid_leaf": leaf}]
    if m == "rdtsc":
        return [{"step": k, "text": "RDTSC timestamp (%s)" % reg}]
    ops = operands(text)
    origins = []
    mem_note = None
    if note:
        mm = re.search(r"reads ([^;]+)", note)
        if mm:
            mem_note = mm.group(1).strip()
    if m in ("xor", "sub") and len(ops) == 2 and ops[0] == ops[1]:
        return [{"step": k, "text": "%s zeroed (%s)" % (reg, text)}]
    if m in ("mov", "movzx", "movsx", "lea", "pop", "lodsb", "lodsd", "cmovne", "cmove"):
        src = ops[1] if len(ops) > 1 else ""
        r2 = reg_of(src)
        if r2:
            return _origin_of_reg(ix, k, r2, depth + 1, budget)
        if "PTR" in src or src.startswith("ds:") or "[" in src or m in ("pop", "lodsb", "lodsd"):
            addr = (s.get("ma") or [None])[0]
            origins.append({"step": k, "text": mem_note or ("memory %s" % (addr or src)), "address": addr,
                            "size": 1 if ("BYTE" in src or m in ("movzx", "lodsb") and "BYTE" in src) else 4})
            for r in REG_RE.findall(src) if mem_note is None else []:
                pass
            return origins
        if src.startswith("0x") or src.isdigit():
            return [{"step": k, "text": "constant %s" % src}]
    # arithmetic: combine both operands
    if mem_note:
        origins.append({"step": k, "text": mem_note, "address": (s.get("ma") or [None])[0]})
    for o in ops:
        r2 = reg_of(o)
        if r2 and r2 != reg or (r2 == reg and m not in ("mov",)):
            if r2 == reg and k == j - 1 and depth > 2:
                continue
            origins.extend(_origin_of_reg(ix, k, r2, depth + 1, budget))
    if not origins:
        origins.append({"step": k, "text": text})
    return origins


def flag_setter(ix, i, window=8):
    for j in range(i - 1, max(-1, i - window), -1):
        s = ix.steps[j]
        if s.get("api") or not s.get("bytes"):
            return None
        if mnemonic(s.get("text", "")) in FLAG_SETTING:
            return j
    return None


def branch_origins(ix, i):
    s = ix.steps[i]
    m = mnemonic(s.get("text", ""))
    if m in ("loop", "jecxz", "loope", "loopne"):
        return None, _origin_of_reg(ix, i, "ECX")
    j = flag_setter(ix, i)
    if j is None:
        return None, []
    text = ix.text(j)
    ops = operands(text)
    origins = []
    note = ix.note(j)
    mm = re.search(r"reads ([^;]+)", note) if note else None
    if mm:
        origins.append({"step": j, "text": mm.group(1).strip(), "address": (ix.steps[j].get("ma") or [None])[0]})
    seen = set()
    for o in ops:
        r = reg_of(o)
        if r and r not in seen:
            seen.add(r)
            origins.extend(_origin_of_reg(ix, j, r))
    return j, origins


def _match(hay):
    for rx, kind, label in CHECK_RULES:
        if re.search(rx, hay):
            return kind, label
    return None, None


def classify(origins, ix=None, i=None):
    """Label from where the tested value came from; fall back to nearby
    context (an API called just before, an exception just handled)."""
    kind, label = _match(" | ".join(o["text"] for o in origins))
    if kind or ix is None or i is None:
        return kind, label
    hay = ""
    for k in range(max(0, i - 14), i):
        s = ix.steps[k]
        if s.get("api"):
            hay += " | " + s["api"]["name"]
        for e in s.get("events", []) or []:
            if e["kind"] in ("exception_resume", "vm_probe"):
                hay += " | " + e["kind"].replace("_", " ")
            elif e["kind"] == "exception":
                hay += " | exception handler (%s)" % e.get("name", "")
    return _match(hay)


# ----------------------------------------------------------------------
# light solving
# ----------------------------------------------------------------------

def _cond_name(text):
    m = mnemonic(text)
    if m.startswith("j") and m[1:] in CC_NAMES:
        return CC_NAMES[m[1:]]
    return None


def _eval(cc, op, a, b, size):
    """Run `op a, b` on a scratch CPU and evaluate condition cc."""
    from ..x86 import Memory, CPU
    cpu = CPU(Memory())
    mask = (1 << (size * 8)) - 1
    a &= mask
    b &= mask
    if op == "bt":
        bit = (a >> (b % (size * 8))) & 1
        cpu.eflags = 2 | (1 if bit else 0)
    elif op in ("test", "and"):
        cpu.alu("test", a, b, size)
    elif op in ("cmp", "sub"):
        cpu.alu("cmp", a, b, size)
    elif op in ("or", "xor", "add"):
        cpu.alu(op, a, b, size)
    elif op in ("dec", "inc"):
        cpu.alu("sub" if op == "dec" else "add", a, 1, size)
    else:
        return None
    return cpu.cond(cc)


def _size_of(operand):
    o = operand.lower()
    if o.startswith("byte") or o in ("al", "bl", "cl", "dl", "ah", "bh", "ch", "dh"):
        return 1
    if o.startswith("word") or o in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
        return 2
    return 4


def solve(ix, i, j, origins):
    s = ix.steps[i]
    br = s["branch"]
    cc = _cond_name(s.get("text", ""))
    if cc is None or j is None:
        return None
    text = ix.text(j)
    op = mnemonic(text)
    ops = operands(text)
    if not ops:
        return None
    regs = ix.regs_before(j)

    def val(o):
        r = reg_of(o)
        if r:
            v = int(regs.get(r, "0x0"), 16)
            low = o.strip().lower()
            if low in ("al", "bl", "cl", "dl"):
                return v & 0xFF
            if low in ("ah", "bh", "ch", "dh"):
                return (v >> 8) & 0xFF
            if low in ("ax", "bx", "cx", "dx", "si", "di", "bp", "sp"):
                return v & 0xFFFF
            return v
        if o.startswith("0x"):
            return int(o, 16)
        if o.isdigit():
            return int(o)
        # memory operand: the runner records the value a cmp/test read
        mv = ix.steps[j].get("mv")
        return int(mv, 16) if mv else None

    size = _size_of(ops[0])
    a = val(ops[0])
    b = val(ops[1]) if len(ops) > 1 else (1 if op in ("inc", "dec") else None)
    if op == "test" and len(ops) == 2 and ops[0] == ops[1]:
        b = a
    if a is None and op in ("test", "cmp") and len(ops) == 2 and b is not None:
        # memory first operand: recover from origin with a known address
        a = None
    holds = CC_TEXT[cc]
    result = {"branch_step": i, "flag_step": j, "compare": text, "condition": "%s %s" % (mnemonic(s["text"]), holds),
              "taken": br["taken"]}
    if a is None or b is None:
        result["note"] = "operand value not recoverable from the trace"
        return result
    actual = _eval(cc, op, a, b, size)
    result["values"] = {"a": "0x%X" % a, "b": "0x%X" % b}
    want = not br["taken"]
    same_reg = op == "test" and ops[0] == ops[1]
    candidates = [0, 1, b, b + 1, b - 1, a ^ 1, a ^ 0xFF, ~a, 0x80000000, a | (1 << ((b % (size * 8)) if op == "bt" else 31)),
                  a & ~(1 << ((b % (size * 8)) if op == "bt" else 31)), 0xFFFFFFFF, b * 2 + 1, 0x7FFFFFFF]
    flip = None
    for cand in candidates:
        cand &= (1 << (size * 8)) - 1
        r = _eval(cc, op, cand, cand if same_reg else b, size)
        if r is not None and r == want:
            flip = cand
            break
    first = reg_of(ops[0]) or ops[0]
    if op == "test" and same_reg:
        expr = "%s %s 0" % (first, "==" if (cc in (4,)) else "!=") if cc in (4, 5) else "%s (test)" % first
        result["holds"] = "%s = 0x%X, so the branch was %s" % (first, a, "taken" if br["taken"] else "not taken")
    else:
        result["holds"] = "%s %s 0x%X with %s = 0x%X: branch %s" % (op, first, b, first, a,
                                                                    "taken" if br["taken"] else "not taken")
    if flip is not None:
        result["flip"] = "%s = 0x%X takes the other path" % (first, flip)
        result["flip_value"] = flip
        # Turn it into a patch: prefer the memory location the value came from
        patch = None
        mem_first = reg_of(ops[0]) is None and ix.steps[j].get("ma")
        if mem_first:
            addr = int(ix.steps[j]["ma"][0], 16)
            patch = {"step": j, "patch": {"mem": addr, "hex": (flip & ((1 << (8 * size)) - 1)).to_bytes(size, "little").hex()},
                     "why": "set %s before the compare" % (origins[0]["text"] if origins else "the memory operand")}
        for o in ([] if patch else origins):
            if o.get("address") and o.get("step") is not None:
                patch = {"step": o["step"], "patch": {"mem": int(o["address"], 16),
                                                      "hex": (flip & ((1 << (8 * o.get("size", 1))) - 1)).to_bytes(
                                                          o.get("size", 1), "little").hex()},
                         "why": "set %s before it is read" % o["text"]}
                break
        if patch is None and reg_of(ops[0]):
            patch = {"step": j, "patch": {"reg": reg_of(ops[0]), "value": flip},
                     "why": "set %s right before the compare" % reg_of(ops[0])}
        result["patch"] = patch
    result["force"] = {"step": i, "force_branch": True, "why": "execute the branch, then continue down the other side"}
    return result


def branch_checks(ix, max_sites=300):
    """One record per distinct branch site (first occurrence), with origins,
    a check label when it looks like one, and the light solver's answer."""
    seen = {}
    out = []
    loop_sites = set()
    for i in ix.branch_steps:
        s = ix.steps[i]
        site = s["addr"]
        if site in seen:
            seen[site]["count"] += 1
            if s["branch"]["taken"]:
                seen[site]["taken_count"] += 1
            continue
        j, origins = branch_origins(ix, i)
        kind, label = classify(origins, ix, i)
        rec = {"site": site, "step": i, "count": 1, "taken_count": 1 if s["branch"]["taken"] else 0,
               "text": s.get("text", ""), "depth": s.get("d", 0), "origins": origins[:6],
               "kind": kind, "label": label, "alt": s["branch"]["alt"],
               "ghost_end": s["branch"].get("ghostEnd"),
               "ghost_api": next((g["text"] for g in s["branch"].get("ghost", []) if g.get("api")), None)}
        if kind and kind not in ("resolver",):
            rec["solve"] = solve(ix, i, j, origins)
        seen[site] = rec
        out.append(rec)
        if len(out) >= max_sites:
            break
    return out
