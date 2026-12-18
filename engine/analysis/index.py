"""
Indexed, read-only view over a trace for the analysis passes.
"""

import re

REG32 = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
REG_ALIASES = {
    "eax": "EAX", "ax": "EAX", "al": "EAX", "ah": "EAX",
    "ecx": "ECX", "cx": "ECX", "cl": "ECX", "ch": "ECX",
    "edx": "EDX", "dx": "EDX", "dl": "EDX", "dh": "EDX",
    "ebx": "EBX", "bx": "EBX", "bl": "EBX", "bh": "EBX",
    "esp": "ESP", "sp": "ESP", "ebp": "EBP", "bp": "EBP",
    "esi": "ESI", "si": "ESI", "edi": "EDI", "di": "EDI",
}
REG_RE = re.compile(r"\b(e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)\b")


def mnemonic(text):
    if not text:
        return ""
    t = text.split()
    if t and t[0] in ("rep", "repz", "repnz", "repe", "repne") and len(t) > 1:
        return t[1]
    return t[0] if t else ""


def operands(text):
    parts = text.split(None, 1)
    if len(parts) < 2 or parts[0] in ("rep", "repz", "repnz"):
        return []
    body = parts[1].split("  ;")[0]
    out = []
    depth = 0
    cur = ""
    for ch in body:
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def reg_of(operand):
    """Canonical 32-bit register name if the operand is a plain register."""
    return REG_ALIASES.get(operand.strip().lower())


class TraceIndex(object):
    def __init__(self, trace):
        self.t = trace
        self.steps = trace.get("steps", [])
        self.n = len(self.steps)
        self.api_steps = [i for i, s in enumerate(self.steps) if s.get("api") and s["api"].get("kind") == "api"]
        self.branch_steps = [i for i, s in enumerate(self.steps) if s.get("branch")]
        self.events = trace.get("events", [])
        self.events_by_kind = {}
        for e in self.events:
            self.events_by_kind.setdefault(e["kind"], []).append(e)
        self.step_events = {}
        for i, s in enumerate(self.steps):
            for e in s.get("events", []) or []:
                self.step_events.setdefault(i, []).append(e)
        self.addr_count = {}
        self.first_at = {}
        for i, s in enumerate(self.steps):
            if s.get("api") or not s.get("bytes"):
                continue
            a = s["addr"]
            self.addr_count[a] = self.addr_count.get(a, 0) + 1
            self.first_at.setdefault(a, i)
        self._full = [i for i, s in enumerate(self.steps) if "regs" in s]

    def text(self, i):
        return self.steps[i].get("text", "")

    def note(self, i):
        return self.steps[i].get("note", "")

    def regs_after(self, i):
        """Full register dict after step i executed."""
        if i < 0:
            i = 0
        import bisect
        k = bisect.bisect_right(self._full, i) - 1
        if k < 0:
            return {}
        start = self._full[k]
        regs = dict(self.steps[start]["regs"])
        for j in range(start + 1, i + 1):
            s = self.steps[j]
            if "regs" in s:
                regs = dict(s["regs"])
            elif s.get("rd"):
                regs.update(s["rd"])
        return regs

    def regs_before(self, i):
        return self.regs_after(i - 1) if i > 0 else self.regs_after(0)

    def apis_named(self, *names):
        out = []
        for i in self.api_steps:
            if self.steps[i]["api"]["name"] in names:
                out.append(i)
        return out

    def notes_matching(self, pattern, limit=50):
        rx = re.compile(pattern)
        out = []
        for i, s in enumerate(self.steps):
            n = s.get("note")
            if n and rx.search(n):
                out.append(i)
                if len(out) >= limit:
                    break
        return out
