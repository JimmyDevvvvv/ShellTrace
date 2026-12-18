"""
Generalized Unicorn+Capstone runner for arbitrary code exported from IDA
Pro via ida_bridge/export_from_ida.py.

This is NOT the same as unicorn_backend.py / engine.py, which only ever
run the one bundled demo sample with its hand-built stub handlers
(resolve_api / WinExec / ExitProcess). This file runs whatever bytes you
selected in IDA, with no foreknowledge of what APIs it calls or what its
branches mean -- which is why the per-step commentary is more generic and
why external API calls are handled by a single best-effort mechanism
instead of per-API Python handlers.

Needs: pip install unicorn capstone
Could NOT be run or tested in the sandbox this project was built in (no
IDA, no unicorn/capstone there). See README.md "IDA round-trip" for the
honest status of this path and what to check first if something misfires.

Usage:
    python3 -m engine.ida_runner --blob blob.bin --symbols blob.symbols.json -o web/trace.json
"""

import argparse
import json
import struct

try:
    from unicorn import (
        Uc, UC_ARCH_X86, UC_MODE_32,
        UC_HOOK_MEM_WRITE, UC_HOOK_MEM_UNMAPPED,
        UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT,
        UcError,
    )
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESP, UC_X86_REG_EBP, UC_X86_REG_ESI, UC_X86_REG_EDI,
        UC_X86_REG_EIP, UC_X86_REG_EFLAGS,
    )
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32
except ImportError as exc:  # pragma: no cover - exercised only without the deps
    raise SystemExit(
        "ida_runner.py needs unicorn + capstone, which this sandbox could not "
        "install.\n    pip install unicorn capstone\n"
        "Original import error: %s" % exc
    )

GHOST_DEPTH = 3
MAX_STEPS_DEFAULT = 500
STACK_SIZE = 0x00020000
PAGE = 0x1000

REG_IDS = {
    "EAX": UC_X86_REG_EAX, "ECX": UC_X86_REG_ECX, "EDX": UC_X86_REG_EDX,
    "EBX": UC_X86_REG_EBX, "ESP": UC_X86_REG_ESP, "EBP": UC_X86_REG_EBP,
    "ESI": UC_X86_REG_ESI, "EDI": UC_X86_REG_EDI,
}
REG_ORDER = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]

# Any mnemonic Capstone can report that is a conditional branch. Rather than
# hardcoding which EFLAGS bit each one checks, branch_taken is worked out
# generically after the fact: run the real instruction, see whether EIP
# actually landed on the jump target or fell through, and ghost-trace
# whichever one it DIDN'T take. Works for all of these uniformly.
CONDITIONAL_JUMP_MNEMONICS = {
    "ja", "jae", "jb", "jbe", "jc", "jcxz", "jecxz", "je", "jg", "jge",
    "jl", "jle", "jna", "jnae", "jnb", "jnbe", "jnc", "jne", "jng", "jnge",
    "jnl", "jnle", "jno", "jnp", "jns", "jnz", "jo", "jp", "jpe", "jpo",
    "js", "jz", "loop", "loope", "loopne", "loopnz", "loopz",
}


def _align(addr, size):
    base = addr & ~(PAGE - 1)
    end = (addr + max(size, 1) + PAGE - 1) & ~(PAGE - 1)
    return base, end - base


def load_export(blob_path, symbols_path):
    with open(blob_path, "rb") as f:
        blob = f.read()
    with open(symbols_path) as f:
        sym = json.load(f)
    return blob, sym


class IdaRunner:
    def __init__(self, blob, sym, max_steps=MAX_STEPS_DEFAULT):
        self.sym = sym
        self.base = int(sym["base"], 16)
        self.entry = int(sym.get("entry", sym["base"]), 16)
        # Names IDA had inside the exported range (functions, labels).
        self.names = {int(k, 16): v for k, v in sym.get("names", {}).items()}
        # Names IDA had for call targets OUTSIDE the exported range (the
        # usual case for a real import: "call ds:WinExec" where WinExec's
        # address isn't part of what you selected).
        self.names.update({int(k, 16): v for k, v in sym.get("external_names", {}).items()})
        self.comments = {int(k, 16): v for k, v in sym.get("comments", {}).items()}
        self.max_steps = max_steps

        self.uc = Uc(UC_ARCH_X86, UC_MODE_32)
        self.cs = Cs(CS_ARCH_X86, CS_MODE_32)

        map_base, map_size = _align(self.base, len(blob))
        self.uc.mem_map(map_base, map_size)
        self.uc.mem_write(self.base, blob)
        self.code_start, self.code_end = self.base, self.base + len(blob)

        # Put the stack well clear of the code region either direction.
        self.stack_base = (map_base + map_size + 0x10000) & ~0xFFFF
        self.uc.mem_map(self.stack_base, STACK_SIZE)
        self.uc.reg_write(UC_X86_REG_ESP, self.stack_base + STACK_SIZE - 0x1000)

        self._scratch_mapped = set()
        self._last_write = None
        self.uc.hook_add(UC_HOOK_MEM_WRITE, self._on_write)
        self.uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._on_unmapped)

    # -- hooks -----------------------------------------------------------

    def _on_write(self, uc, access, address, size, value, user_data):
        # Unicorn calls UC_HOOK_MEM_WRITE just before committing the write,
        # so the memory still holds the old byte(s) here.
        try:
            old = uc.mem_read(address, size)
        except Exception:
            old = None
        self._last_write = (address, size, value, old)

    def _on_unmapped(self, uc, access, address, size, value, user_data):
        # Only handles stray READS/WRITES outside anything mapped (a
        # heap/stack probe, an unresolved IAT slot, ...) by mapping a
        # scratch page on demand so it doesn't take the whole run down --
        # reads from it come back zero. Execution (FETCH) reaching
        # unmapped memory is handled separately in run(), as an explicit
        # check *before* each instruction is executed, rather than from
        # inside this hook: redirecting EIP from within a fetch-unmapped
        # hook and trusting Unicorn to retry at the new address mid-step
        # is a real but fiddly pattern this project couldn't verify
        # without a live Unicorn to test against (see README). The
        # explicit pre-check below gives the identical "external call
        # treated as a no-op returning 0" behavior through plain,
        # inspectable register/stack reads instead.
        if access not in (UC_MEM_FETCH_UNMAPPED, UC_MEM_FETCH_PROT):
            scratch_base, scratch_size = _align(address, 0x10)
            if scratch_base not in self._scratch_mapped:
                try:
                    uc.mem_map(scratch_base, scratch_size)
                    self._scratch_mapped.add(scratch_base)
                except UcError:
                    return False
            return True
        return False

    def _is_mapped(self, addr):
        for (s, e, _perm) in self.uc.mem_regions():
            if s <= addr < e:
                return True
        return False

    def _external_call_step(self, pc):
        """
        pc points at memory we never mapped -- the shape execution takes
        right after a `call`/`jmp` to a real API this emulator has no code
        for. Treat it as "the call returned 0": pop the return address a
        preceding `call` would have pushed, hand back EAX=0, and resume
        there. If the stack doesn't hold anything that looks like a
        plausible return address, there's nothing safe to recover to and
        the run ends here, still pointing exactly at the unresolved edge.
        """
        esp = self.uc.reg_read(UC_X86_REG_ESP)
        try:
            ret_addr = struct.unpack("<I", self.uc.mem_read(esp, 4))[0]
        except Exception:
            ret_addr = None
        plausible = ret_addr is not None and (self.code_start - 0x10000) <= ret_addr <= (self.code_end + 0x10000)
        name = self.names.get(pc, "sub_%08X" % pc)

        if not plausible:
            return {
                "addr": "0x%08X" % pc, "bytes": "--", "mnemonic": "(unmapped: %s)" % name,
                "note": "execution reached unmapped memory with no plausible return "
                        "address on the stack -- stopping here",
                "regs": self._regs_snapshot(pc), "stack": self._stack_rows(), "final": True,
            }, None

        event = {
            "phase": "call", "name": name,
            "detail": "%s(...)  [external -- emulated as a no-op returning 0]" % name,
        }
        step = {
            "addr": "0x%08X" % pc, "bytes": "--", "mnemonic": "%s(...)  ; call" % name,
            "note": event["detail"], "regs": self._regs_snapshot(pc),
            "stack": self._stack_rows(), "apiCall": event,
        }
        self.uc.reg_write(UC_X86_REG_EAX, 0)
        self.uc.reg_write(UC_X86_REG_ESP, esp + 4)
        return step, ret_addr

    # -- helpers -----------------------------------------------------------

    def _regs_snapshot(self, eip):
        d = {name: "0x%08X" % self.uc.reg_read(REG_IDS[name]) for name in REG_ORDER}
        d["EIP"] = "0x%08X" % eip
        d["EFLAGS"] = "0x%08X" % self.uc.reg_read(UC_X86_REG_EFLAGS)
        return d

    def _stack_rows(self, count=4):
        esp = self.uc.reg_read(UC_X86_REG_ESP)
        rows = []
        for i in range(count):
            addr = esp + 4 * i
            try:
                val = struct.unpack("<I", self.uc.mem_read(addr, 4))[0]
                rows.append({"addr": "0x%08X" % addr, "value": "0x%08X" % val})
            except Exception:
                break
        return rows

    def _disasm_one(self, pc):
        try:
            code_bytes = self.uc.mem_read(pc, 16)
        except Exception:
            return None
        for insn in self.cs.disasm(bytes(code_bytes), pc):
            return insn
        return None

    def _label(self, addr):
        return self.names.get(addr)

    def _mnemonic_text(self, insn):
        target_name = None
        if insn.mnemonic in ("call", "jmp") or insn.mnemonic in CONDITIONAL_JUMP_MNEMONICS:
            try:
                target = int(insn.op_str, 16)
                target_name = self._label(target)
            except ValueError:
                pass
        base = "%s %s" % (insn.mnemonic, insn.op_str) if insn.op_str else insn.mnemonic
        return "%s  ; %s" % (base, target_name) if target_name else base

    def _ghost_trace(self, start_pc, depth=GHOST_DEPTH):
        regions = self.uc.mem_regions()
        saved_mem = [(s, e, self.uc.mem_read(s, e - s + 1)) for (s, e, _p) in regions]
        saved_regs = {name: self.uc.reg_read(REG_IDS[name]) for name in REG_ORDER}
        saved_eflags = self.uc.reg_read(UC_X86_REG_EFLAGS)

        out = []
        pc = start_pc
        try:
            for _ in range(depth):
                insn = self._disasm_one(pc)
                if insn is None:
                    label = self._label(pc)
                    out.append({"addr": "0x%08X" % pc, "bytes": "--",
                                "mnemonic": "call %s" % label if label else "(unmapped)"})
                    break
                out.append({"addr": "0x%08X" % pc,
                             "bytes": " ".join("%02X" % b for b in insn.bytes),
                             "mnemonic": self._mnemonic_text(insn)})
                if insn.mnemonic in ("hlt", "ret", "retf"):
                    break
                try:
                    self.uc.emu_start(pc, pc + insn.size, count=1)
                except UcError:
                    break
                pc = self.uc.reg_read(UC_X86_REG_EIP)
        finally:
            for s, _e, data in saved_mem:
                self.uc.mem_write(s, bytes(data))
            for name, val in saved_regs.items():
                self.uc.reg_write(REG_IDS[name], val)
            self.uc.reg_write(UC_X86_REG_EFLAGS, saved_eflags)
        return out

    def _build_note(self, insn, is_cond, branch_taken, mem_write, api_event):
        if api_event:
            return api_event["detail"]
        if is_cond:
            return "branch %s — see the other path below" % ("taken" if branch_taken else "not taken")
        if mem_write:
            addr, size, value, _old = mem_write
            return "wrote %d byte(s) at 0x%08X = 0x%X" % (size, addr, value)
        cmt = self.comments.get(insn.address)
        return cmt or ""

    # -- main loop -----------------------------------------------------------

    def run(self):
        steps = []
        pc = self.entry

        while len(steps) < self.max_steps:
            if not self._is_mapped(pc):
                step, next_pc = self._external_call_step(pc)
                steps.append(step)
                if next_pc is None:
                    break
                pc = next_pc
                continue

            insn = self._disasm_one(pc)
            if insn is None:
                steps.append({
                    "addr": "0x%08X" % pc, "bytes": "??",
                    "mnemonic": "ERROR: could not fetch/disassemble",
                    "note": "emulation stopped", "regs": self._regs_snapshot(pc),
                    "stack": self._stack_rows(), "final": True,
                })
                break

            is_cond = insn.mnemonic in CONDITIONAL_JUMP_MNEMONICS
            try:
                branch_target = int(insn.op_str, 16) if is_cond else None
            except ValueError:
                branch_target = None
            fallthrough = pc + insn.size

            self._last_write = None
            try:
                self.uc.emu_start(pc, pc + insn.size, count=1)
            except UcError as exc:
                steps.append({
                    "addr": "0x%08X" % pc, "bytes": " ".join("%02X" % b for b in insn.bytes),
                    "mnemonic": self._mnemonic_text(insn), "note": "ERROR: %s" % exc,
                    "regs": self._regs_snapshot(pc), "stack": self._stack_rows(), "final": True,
                })
                break

            new_pc = self.uc.reg_read(UC_X86_REG_EIP)

            branch_taken = None
            ghost = None
            if is_cond and branch_target is not None:
                branch_taken = (new_pc == branch_target)
                alt_pc = fallthrough if branch_taken else branch_target
                ghost = self._ghost_trace(alt_pc)

            step = {
                "addr": "0x%08X" % pc,
                "bytes": " ".join("%02X" % b for b in insn.bytes),
                "mnemonic": self._mnemonic_text(insn),
                "note": self._build_note(insn, is_cond, branch_taken, self._last_write, None),
                "regs": self._regs_snapshot(pc),
                "stack": self._stack_rows(),
            }
            if self._last_write:
                addr, size, value, old = self._last_write
                lowbyte = value & 0xFF
                oldbyte = old[0] if old else 0
                step["mem"] = {
                    "addr": "0x%08X" % addr, "from": "%02X" % oldbyte, "to": "%02X" % lowbyte,
                    "char": chr(lowbyte) if 32 <= lowbyte < 127 else "\\0",
                }
            if is_cond and ghost is not None:
                step["isBranch"] = True
                step["branchGhost"] = ghost
                step["branchGhostNote"] = "the untaken side of this branch, previewed without disturbing the real run"

            if insn.mnemonic == "hlt":
                step["final"] = True
                steps.append(step)
                break

            steps.append(step)
            pc = new_pc

        return {
            "meta": {
                "title": self.sym.get("title", "ShellTrace (IDA import)"),
                "sample": self.sym.get("source", "exported from IDA Pro"),
                "backend": "unicorn + capstone (generic IDA runner)",
            },
            "steps": steps,
        }


def main():
    p = argparse.ArgumentParser(description="Run code exported from IDA through Unicorn+Capstone and emit trace.json")
    p.add_argument("--blob", required=True, help="raw bytes file from export_from_ida.py")
    p.add_argument("--symbols", required=True, help="matching *.symbols.json from export_from_ida.py")
    p.add_argument("-o", "--out", default="trace.json")
    p.add_argument("--max-steps", type=int, default=MAX_STEPS_DEFAULT)
    args = p.parse_args()

    blob, sym = load_export(args.blob, args.symbols)
    trace = IdaRunner(blob, sym, max_steps=args.max_steps).run()
    with open(args.out, "w") as f:
        json.dump(trace, f, indent=2)
    print("wrote %d steps to %s" % (len(trace["steps"]), args.out))


if __name__ == "__main__":
    main()
