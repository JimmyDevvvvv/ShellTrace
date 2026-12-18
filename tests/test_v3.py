"""
Tests for the third round: x64 parity (exception dispatch, forks, loop
folding), syscall emulation and SSN-resolution detection, running injected
code in place, caller-context stubs, API handler synthesis and handler
packs, multi-constraint symbolic solving, kernel driver emulation, signed
custody manifests, family attribution, the library API and the REST API.

Small test programs are assembled at test time with keystone; they call
APIs at the fixed addresses of the fake DLLs (looked up from a throwaway
environment), so no PEB walk is needed. Tests that need an optional
package skip cleanly without it.
"""

import json
import os
import re
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.run import build            # noqa: E402

CORPUS = os.path.join(ROOT, "benchmark", "corpus")
CALC = ".byte 0x63,0x61,0x6c,0x63,0x2e,0x65,0x78,0x65,0"


def custody_have_ed25519():
    from engine import custody
    return custody._have_ed25519()


def have(mod):
    try:
        __import__(mod)
        return True
    except ImportError:
        return False


NEED64 = unittest.skipUnless(have("unicorn") and have("capstone") and have("keystone"),
                             "unicorn/capstone/keystone not installed")
_ENV = {}


def api64(dll, name):
    from engine.win64.runner64 import Runner64
    if "x64" not in _ENV:
        _ENV["x64"] = Runner64(b"\xc3", arch="x64")
    env = _ENV["x64"].env
    a = env.get_proc_address(env.load_library(dll, quiet=True), name)
    assert a < 0x7FF90000, "%s!%s is not a listed export" % (dll, name)
    return a


def api32(dll, name):
    from engine.runner import Runner
    if "x86" not in _ENV:
        _ENV["x86"] = Runner(b"\xc3")
    env = _ENV["x86"].env
    a = env.get_proc_address(env.load_library(dll, quiet=True), name)
    assert a < 0x7FF90000, "%s!%s is not a listed export" % (dll, name)
    return a


def asm64(src, base=0x00A00000):
    import keystone
    src = "\n".join(re.sub(r"\s#.*$", "", l) for l in src.splitlines())
    return bytes(keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64).asm(src, base)[0])


def asm32(src, base=0x00A00000):
    import keystone
    src = "\n".join(re.sub(r"\s#.*$", "", l) for l in src.splitlines())
    return bytes(keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_32).asm(src, base)[0])


def api_arm64(dll, name):
    from engine.win64.runner64 import Runner64
    if "arm64" not in _ENV:
        _ENV["arm64"] = Runner64(b"\xc0\x03\x5f\xd6", arch="arm64")   # ret
    env = _ENV["arm64"].env
    return env.get_proc_address(env.load_library(dll, quiet=True), name)


def asm_arm64(src, base=0x00A00000):
    import keystone
    src = "\n".join(re.sub(r"\s//.*$", "", l) for l in src.splitlines())
    return bytes(keystone.Ks(keystone.KS_ARCH_ARM64, keystone.KS_MODE_LITTLE_ENDIAN).asm(src, base)[0])


def procs(t):
    return [p.get("command_line") for p in t["env"]["processes"]]


def exc_kinds(t):
    return [(e["kind"], e.get("type") or e.get("via")) for e in t["events"] if e["kind"].startswith("exception")]


# =================================================================== x64 parity

@NEED64
class TestX64Exceptions(unittest.TestCase):
    def test_veh_resumes_from_edited_context(self):
        src = """
          sub rsp, 0x28
          mov ecx, 1
          lea rdx, [rip+handler]
          mov rax, %d
          call rax
          xor eax, eax
          mov rax, [rax]
          lea rcx, [rip+cmd]
          mov edx, 1
          mov rax, %d
          call rax
          add rsp, 0x28
          ret
        handler:
          mov rax, [rcx+8]
          add qword ptr [rax+0xF8], 3
          mov eax, 0xFFFFFFFF
          ret
        cmd: %s
        """ % (api64("kernel32.dll", "AddVectoredExceptionHandler"), api64("kernel32.dll", "WinExec"), CALC)
        t = build(asm64(src), name="veh64", arch="x64", explore=False, max_steps=500)[0]
        self.assertIn("calc.exe", procs(t))
        self.assertIn(("exception_handler", "VEH"), exc_kinds(t))

    def _seh_program(self, kind):
        if kind == "raw":
            hlabel, hdata = "handler", ""
        else:
            hlabel = "cthunk"
            hdata = ".long 1, func-start, func_end-start, %s, except-start" % ("1" if kind == "execute" else "filter-start")
        return asm64("""
        start:
          sub rsp, 0x28
          lea rcx, [rip+rtf]
          mov edx, 1
          lea r8, [rip+start]
          mov rax, %d
          call rax
          call func
          lea rcx, [rip+cmd]
          mov edx, 1
          mov rax, %d
          call rax
          add rsp, 0x28
          ret
        func:
          push rbx
          sub rsp, 0x20
          xor eax, eax
          mov rax, [rax]
          add rsp, 0x20
          pop rbx
          ret
        except:
          mov qword ptr [rip+marker], rax
          add rsp, 0x20
          pop rbx
          ret
        func_end:
        handler:
          add qword ptr [r8+0xF8], 3
          xor eax, eax
          ret
        filter:
          mov rax, [rcx]
          mov eax, [rax]
          cmp eax, 0xC0000005
          sete al
          movzx eax, al
          ret
        cthunk:
          jmp qword ptr [rip+iat]
        iat: .quad %d
        marker: .quad 0
        cmd: %s
        .align 4
        rtf: .long func-start, func_end-start, uw-start
        uw: .byte 0x09, 5, 2, 0
            .byte 5, 0x32, 1, 0x30
            .long %s-start
            %s
        """ % (api64("ntdll.dll", "RtlAddFunctionTable"), api64("kernel32.dll", "WinExec"),
               api64("ntdll.dll", "__C_specific_handler"), CALC, hlabel, hdata))

    def test_frame_handler_through_runtime_function_table(self):
        t = build(self._seh_program("raw"), name="seh_raw", arch="x64", explore=False, max_steps=500)[0]
        self.assertIn("calc.exe", procs(t))
        self.assertIn(("exception_handler", "SEH (x64 RtlAddFunctionTable)"), exc_kinds(t))

    def test_c_specific_handler_execute_and_filter(self):
        for kind in ("execute", "filter"):
            code = self._seh_program(kind)
            t, _, r = build(code, name="seh_" + kind, arch="x64", explore=False, max_steps=500)
            self.assertIn("calc.exe", procs(t), kind)
            self.assertIn(("exception_resume", "__except"), exc_kinds(t), kind)
            marker = 0x00A00000 + code.index(b"calc.exe") - 8
            self.assertEqual(r.mem.read(marker, 4), struct.pack("<I", 0xC0000005), kind)   # GetExceptionCode()
        self.assertIn(("exception_handler", "__except filter"), exc_kinds(t))

    def test_raise_exception_and_ntcontinue(self):
        src = """
          sub rsp, 0x28
          mov ecx, 1
          lea rdx, [rip+handler]
          mov rax, %d
          call rax
          mov ecx, 0x40010006
          xor edx, edx
          xor r8d, r8d
          xor r9d, r9d
          mov rax, %d
          call rax
          lea rcx, [rip+ctx]
          mov rax, %d
          call rax
          lea rax, [rip+target]
          mov qword ptr [rip+ctx+0xF8], rax
          lea rcx, [rip+ctx]
          xor edx, edx
          mov rax, %d
          call rax
          int3
        target:
          lea rcx, [rip+cmd]
          mov edx, 1
          mov rax, %d
          call rax
          add rsp, 0x28
          ret
        handler:
          mov eax, 0xFFFFFFFF
          ret
        cmd: %s
        .align 16
        ctx: .fill 0x4d0, 1, 0
        """ % (api64("kernel32.dll", "AddVectoredExceptionHandler"), api64("kernel32.dll", "RaiseException"),
               api64("ntdll.dll", "RtlCaptureContext"), api64("ntdll.dll", "NtContinue"),
               api64("kernel32.dll", "WinExec"), CALC)
        t = build(asm64(src), name="raise64", arch="x64", explore=False, max_steps=500)[0]
        self.assertIn("calc.exe", procs(t))
        names = [e.get("name") for e in t["events"] if e["kind"] == "exception"]
        self.assertIn("DBG_PRINTEXCEPTION_C", names)


@NEED64
class TestX64ForksAndFolding(unittest.TestCase):
    SRC = """
      sub rsp, 0x28
      mov ecx, 300000
      xor ebx, ebx
    lp:
      add ebx, ecx
      rol ebx, 3
      dec ecx
      jnz lp
      mov dword ptr [rip+result], ebx
      mov rax, %d
      call rax
      test eax, eax
      jnz out
      lea rcx, [rip+cmd]
      mov edx, 1
      mov rax, %d
      call rax
    out:
      add rsp, 0x28
      ret
    result: .long 0
    cmd: %s
    """

    def test_fold_is_exact_and_explorer_forces_the_debugger_check(self):
        code = asm64(self.SRC % (api64("kernel32.dll", "IsDebuggerPresent"), api64("kernel32.dll", "WinExec"), CALC))
        t, _, r = build(code, name="fold64", arch="x64", preset="debugged", max_steps=50000)
        ebx = 0
        for ecx in range(300000, 0, -1):
            ebx = (ebx + ecx) & 0xFFFFFFFF
            ebx = ((ebx << 3) | (ebx >> 29)) & 0xFFFFFFFF
        got = struct.unpack("<I", r.mem.read(0x00A00000 + code.index(b"calc.exe") - 4, 4))[0]
        self.assertEqual(got, ebx)
        self.assertTrue(any(s.get("fold") for s in t["steps"]))
        self.assertLess(t["stats"]["steps"], 20000)
        self.assertEqual(procs(t), [])                    # debugger present: the straight run stops
        forced = [p for p in t["analysis"]["paths"] if "starts calc.exe" in p["new_effects"]]
        self.assertTrue(forced, "explorer should reach WinExec on x64")

    def test_patch_register_on_x64(self):
        code = asm64(self.SRC % (api64("kernel32.dll", "IsDebuggerPresent"), api64("kernel32.dll", "WinExec"), CALC))
        base = build(code, name="p", arch="x64", preset="debugged", explore=False, max_steps=50000)[0]
        st = next(i for i, s in enumerate(base["steps"]) if s.get("text", "").startswith("test eax"))
        t = build(code, name="p", arch="x64", preset="debugged", explore=False, max_steps=50000,
                  patches=[(st, {"reg": "RAX", "value": 0})])[0]
        self.assertIn("calc.exe", procs(t))


# =================================================================== syscalls

ALLOC_CALLER = """
  sub rsp, 0x48
  mov qword ptr [rip+base], 0
  mov qword ptr [rip+size], 0x1000
  mov rcx, -1
  lea rdx, [rip+base]
  xor r8d, r8d
  lea r9, [rip+size]
  mov qword ptr [rsp+0x20], 0x3000
  mov qword ptr [rsp+0x28], 0x40
  call do_sys
  add rsp, 0x48
  ret
%s
base: .quad 0
size: .quad 0
"""


@NEED64
class TestSyscalls(unittest.TestCase):
    """The engine's job is to recognise and dispatch a syscall and name the
    resolution technique. The technique *implementations* are exercised at
    the classifier level (constructed watch state), not assembled here."""

    def _run(self, body, **kw):
        t = build(asm64(ALLOC_CALLER % body), name="sys", arch="x64", explore=False, max_steps=3000, **kw)[0]
        sc = [e for e in t["events"] if e["kind"] == "syscall"]
        return t, sc

    def test_ntdll_stub_bytes_are_real(self):
        from engine.win64.runner64 import Runner64
        r = Runner64(b"\xc3", arch="x64")
        nt = r.env.modules["ntdll.dll"]
        a = r.env.get_proc_address(nt.base, "NtAllocateVirtualMemory")
        self.assertEqual(a, r.env.get_proc_address(nt.base, "ZwAllocateVirtualMemory"))
        self.assertEqual(r.mem.read(a, 24).hex(), "4c8bd1b818000000f604250803fe7f0175030f05c3cd2ec3")
        nxt = r.env.get_proc_address(nt.base, "NtQueryInformationProcess")
        self.assertEqual(nxt - a, 32)                         # real stride, SSN 0x19

    def test_direct_syscall_is_dispatched(self):
        # a bare direct syscall: mov r10,rcx ; mov eax,ssn ; syscall
        t, sc = self._run("do_sys:\n mov r10, rcx\n mov eax, 0x18\n syscall\n ret\n")
        self.assertEqual(len(t["env"]["allocations"]), 1)
        self.assertEqual(t["env"]["allocations"][0]["prot"], ["RWX"])
        self.assertEqual((sc[0]["name"], sc[0]["origin"]), ("NtAllocateVirtualMemory", "direct"))
        self.assertIn("ST-SYSCALL", {f["id"] for f in t["analysis"]["findings"]})

    def test_indirect_syscall_origin(self):
        # the syscall instruction lives inside ntdll's own stub (call stack looks clean)
        nta = api64("ntdll.dll", "NtAllocateVirtualMemory")
        t, sc = self._run("do_sys:\n mov r10, rcx\n mov eax, 0x18\n mov r11, %d\n add r11, 0x12\n jmp r11\n" % nta)
        self.assertEqual(sc[0]["origin"], "indirect")
        self.assertIn("ST-SYSCALL-IND", {f["id"] for f in t["analysis"]["findings"]})
        self.assertEqual(len(t["env"]["allocations"]), 1)

    def test_resolution_classifier(self):
        # drive engine.winenv.syscalls.ssn_resolution with constructed watch state,
        # so every technique is covered without assembling a working resolver
        from engine.win64.runner64 import Runner64
        from engine.winenv import syscalls as sc
        r = Runner64(b"\xc3", arch="x64")
        env = r.env
        ssn = env.sys_by_name["NtAllocateVirtualMemory"]
        nb = env.sys_by_name["NtQueryInformationProcess"]        # neighbour (ssn+1)

        def fresh():
            env.syswatch = sc.SyscallWatch()
            return env.syswatch

        w = fresh(); w.stub_reads[ssn] = {4, 5}                  # read the SSN field of the target stub
        self.assertEqual(sc.ssn_resolution(env, ssn)[0], "hells_gate")

        w = fresh(); w.stub_reads[nb] = {4, 5}; w.hooks["NtAllocateVirtualMemory"] = "start"
        self.assertEqual(sc.ssn_resolution(env, ssn)[0], "halos_gate")

        w = fresh(); w.stub_reads[nb] = {4, 5}; w.hooks["NtAllocateVirtualMemory"] = "after-mov"
        self.assertEqual(sc.ssn_resolution(env, ssn)[0], "tartarus_gate")

        w = fresh(); w.export_reads = 40
        self.assertEqual(sc.ssn_resolution(env, ssn)[0], "sorted_exports")

        w = fresh()
        import struct as _s
        self.assertEqual(sc.ssn_resolution(env, ssn, b"\xb8" + _s.pack("<I", ssn))[0], "hardcoded")

    def test_edr_hook_bypass_vs_seen(self):
        nta = api64("ntdll.dll", "NtAllocateVirtualMemory")
        # a normal call lands on the stub entry -> the hook sees it
        t, sc = self._run("do_sys:\n mov rax, %d\n jmp rax\n" % nta, overrides={"edr_hooks": "common"})
        self.assertEqual(sc, [])
        self.assertIn("NtAllocateVirtualMemory", t["env"]["syscalls"]["edr"]["seen_by_hook"])
        # a direct syscall reaches the kernel path without the stub -> bypassed
        t, sc = self._run("do_sys:\n mov r10, rcx\n mov eax, 0x18\n syscall\n ret\n",
                          overrides={"edr_hooks": "common"})
        self.assertTrue(sc[0]["bypassed_hook"])
        self.assertIn("ST-EDR-BYPASS", {f["id"] for f in t["analysis"]["findings"]})

    def test_dll_code_patch_detection(self):
        # overwrite the start of a stub (unhooking pattern) and a byte of EtwEventWrite
        nta = api64("ntdll.dll", "NtAllocateVirtualMemory")
        etw = api64("ntdll.dll", "EtwEventWrite")
        body = ("do_sys:\n mov r11, %d\n mov dword ptr [r11], 0xB8D18B4C\n mov r11, %d\n"
                " mov byte ptr [r11], 0xC3\n ret\n" % (nta, etw))
        t, _ = self._run(body, overrides={"edr_hooks": "common"})
        kinds = {p["function"]: p["technique"] for p in t["env"]["dll_patches"]}
        self.assertEqual(kinds.get("EtwEventWrite"), "T1562.006")
        self.assertIn("NtAllocateVirtualMemory", kinds)
        ids = {f["id"] for f in t["analysis"]["findings"]}
        self.assertTrue({"ST-ETW", "ST-DLLPATCH"} <= ids)


@unittest.skipUnless(have("keystone"), "keystone not installed")
class TestSyscalls32(unittest.TestCase):
    def test_int2e_dispatch(self):
        nta = api32("ntdll.dll", "NtAllocateVirtualMemory")
        caller = """
          call get
        get:
          pop ebx
          sub ebx, 5
          lea eax, [ebx+size-0xA00000]
          mov dword ptr [eax], 0x1000
          push 0x40
          push 0x3000
          push eax
          push 0
          lea eax, [ebx+base-0xA00000]
          push eax
          push -1
          call do_sys
          ret
        do_sys:
          mov eax, 0x18
          lea edx, [esp+4]
          int 0x2e
          ret 24
        base: .long 0
        size: .long 0
        """
        t = build(asm32(caller), name="s32", explore=False, max_steps=300, backend="python")[0]
        sc = [e for e in t["events"] if e["kind"] == "syscall"]
        self.assertEqual((sc[0]["name"], sc[0]["via"]), ("NtAllocateVirtualMemory", "int2e"))
        self.assertEqual(len(t["env"]["allocations"]), 1)


# =============================================== running injected code in place

@unittest.skipUnless(have("keystone"), "keystone not installed")
class TestInjectionInPlace(unittest.TestCase):
    def test_remote_written_payload_runs_as_child(self):
        # an injector: OpenProcess, VirtualAllocEx, WriteProcessMemory(a WinExec
        # calc stub), CreateRemoteThread into it. The written payload must then
        # run in place and its process_exec must surface on the parent.
        op = api32("kernel32.dll", "OpenProcess")
        va = api32("kernel32.dll", "VirtualAllocEx")
        wp = api32("kernel32.dll", "WriteProcessMemory")
        crt = api32("kernel32.dll", "CreateRemoteThread")
        we = api32("kernel32.dll", "WinExec")
        prog = """
          push 0x1234
          push 0
          push 0x1F0FFF
          mov eax, %d
          call eax
          mov esi, eax
          push 0x40
          push 0x3000
          push plen
          push 0
          push esi
          mov eax, %d
          call eax
          mov edi, eax
          push 0
          push plen
          lea ecx, [payload]
          push ecx
          push edi
          push esi
          mov eax, %d
          call eax
          push 0
          push 0
          push 0
          push edi
          push 0
          push 0
          push esi
          mov eax, %d
          call eax
          ret
        payload:
          jmp getcmd
        back:
          pop eax
          push 1
          push eax
          mov ebx, %d
          call ebx
          ret
        getcmd:
          call back
        cmd: .byte 0x63,0x61,0x6c,0x63,0x2e,0x65,0x78,0x65,0
        pend:
        plen = pend - payload
        """ % (op, va, wp, crt, we)
        inj = asm32(prog, base=0x00A00000)
        t = build(inj, name="injector", explore=False, max_steps=20000)[0]
        self.assertTrue(t["env"]["injections"], "injection APIs not recorded")
        kids = t.get("children", [])
        self.assertTrue(kids, "injected payload was not run in place")
        self.assertIn("calc.exe", [p.get("command_line") for p in kids[0]["trace"]["env"]["processes"]])
        self.assertIn("ST-INJ-RUN", {f["id"] for f in t["analysis"]["findings"]})


# =============================================== handler synthesis / packs

class TestHandlerSynthesis(unittest.TestCase):
    def test_builtin_pack_and_families_registered(self):
        from engine.winenv import apis, handler_packs
        from engine.runner import Runner
        Runner(b"\xc3")                       # loads packs + families on env init
        self.assertIn("EncodePointer", apis.SYNTHESIZED)        # from the JSON pack
        self.assertIn("EncodePointer", apis.HANDLERS)
        # a hand-written handler is never marked synthesized or overridden
        self.assertNotIn("WinExec", apis.SYNTHESIZED)
        self.assertNotIn("VirtualAlloc", apis.SYNTHESIZED)

    def test_declarative_pack_validation(self):
        from engine.winenv import handler_packs
        with self.assertRaises(ValueError):
            handler_packs.load_pack([{"name": "X", "spec": "q:bad"}])
        with self.assertRaises(ValueError):
            handler_packs.load_pack([{"name": "Y", "returns": {"op": "nonsense"}}])
        with self.assertRaises(ValueError):
            handler_packs.load_pack([{"spec": ""}])              # missing name

    @unittest.skipUnless(have("keystone"), "keystone not installed")
    def test_synth_handler_runs_and_is_flagged(self):
        from engine.runner import Runner
        r0 = Runner(b"\xc3")
        ep = r0.env.get_proc_address(r0.env.load_library("kernel32.dll", quiet=True), "EncodePointer")
        t = build(asm32("push 0xdeadbeef\n mov eax, %d\n call eax\n ret" % ep), name="s", explore=False,
                  max_steps=20)[0]
        call = next(s["api"] for s in t["steps"] if s.get("api"))
        self.assertEqual(call["name"], "EncodePointer")
        self.assertTrue(call["synth"])
        self.assertEqual(call["ret"], 0xDEADBEEF)               # EncodePointer returns its argument
        self.assertTrue(any("synthesized handler" in l for l in t["trust"]["lines"]))

    def test_custom_pack_via_load_pack(self):
        from engine.winenv import apis, handler_packs
        handler_packs.load_pack([{"name": "MyWeirdApi", "dll": "kernel32.dll", "spec": "x:a",
                                  "category": "misc", "returns": {"op": "const", "value": 0x1337}}])
        self.assertIn("MyWeirdApi", apis.HANDLERS)
        self.assertIn("MyWeirdApi", apis.SYNTHESIZED)


# =============================================== chain-of-custody

class TestCustody(unittest.TestCase):
    def _trace(self):
        return build(open(os.path.join(CORPUS, "single_exec.bin"), "rb").read() + b"calc.exe\x00",
                     name="single_exec.bin", explore=False, max_steps=5000)[0]

    def test_hmac_sign_and_verify(self):
        from engine import custody
        t = self._trace()
        man = custody.build_manifest(t, b"ABCD", argv=["engine.run", "x"], case="x")
        custody.sign(man, hmac_key="secret")
        rep = custody.verify(man, hmac_key="secret")
        self.assertTrue(rep["ok"])
        self.assertEqual(rep["signature"], "valid")
        bad = custody.verify(man, hmac_key="wrong")
        self.assertEqual(bad["signature"], "INVALID")
        self.assertFalse(bad["ok"])

    def test_chain_detects_tampering(self):
        from engine import custody
        man = custody.build_manifest(self._trace(), b"ABCD")
        custody.sign(man, hmac_key="k")
        man["entries"][0]["sha256"] = "0" * 64        # alter the recorded sample hash
        rep = custody.verify(man, hmac_key="k")
        self.assertFalse(rep["chain_ok"])
        self.assertFalse(rep["ok"])

    def test_file_digests_and_tamper(self):
        from engine import custody
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "out.json")
            with open(p, "w") as f:
                f.write("hello")
            man = custody.build_manifest(self._trace(), b"ABCD", artifacts=[("trace", p)])
            custody.sign(man, hmac_key="k")
            self.assertTrue(custody.verify(man, base_dir=d, hmac_key="k")["ok"])
            with open(p, "a") as f:
                f.write("!")
            rep = custody.verify(man, base_dir=d, hmac_key="k")
            self.assertFalse(rep["ok"])
            self.assertTrue(any(fi["status"] == "modified" for fi in rep["files"]))

    @unittest.skipUnless(custody_have_ed25519(), "cryptography not installed")
    def test_ed25519_roundtrip(self):
        from engine import custody
        with tempfile.TemporaryDirectory() as d:
            pub = custody.generate_keypair(os.path.join(d, "k"))
            man = custody.build_manifest(self._trace(), b"ABCD")
            custody.sign(man, ed25519_key_path=os.path.join(d, "k.ed25519"))
            self.assertTrue(custody.verify(man, public_key_hex=pub)["ok"])
            # a different pinned key must fail
            pub2 = custody.generate_keypair(os.path.join(d, "k2"))
            self.assertEqual(custody.verify(man, public_key_hex=pub2)["signature"], "INVALID")


# =============================================== family attribution

class TestAttribution(unittest.TestCase):
    def _attr(self, name, **kw):
        kw.setdefault("max_steps", 300000)
        t = build(open(os.path.join(CORPUS, name), "rb").read() + (b"calc.exe\x00" if "single_exec" in name else b""),
                  name=name, explore=False, **kw)[0]
        return {m["family"].split(" (")[0]: m for m in t["analysis"]["attribution"]}

    def test_metasploit_stager_attributed(self):
        a = self._attr("stager_reverse_tcp_nx.bin")
        self.assertIn("Metasploit", a)
        self.assertGreaterEqual(a["Metasploit"]["confidence"], 0.7)
        self.assertEqual(a["Metasploit"]["label"], "strong")
        self.assertTrue(a["Metasploit"]["evidence"])

    def test_ferrie_calc_poc(self):
        a = self._attr("ferrie_win_calc.bin")
        self.assertIn("SkyLined / Ferrie calc", a)

    def test_donut_header(self):
        a = self._attr("donut_x86_calc.bin", max_steps=50000)
        self.assertIn("Donut", a)
        self.assertIn("distinctive loader header", a["Donut"]["evidence"])

    def test_benign_not_attributed(self):
        from engine.attribution import attribute
        t = build(open(os.path.join(ROOT, "benchmark", "benign", "crc32.bin"), "rb").read(),
                  name="crc32.bin", explore=False, max_steps=20000)[0]
        self.assertEqual(attribute(t, b""), [])

    def test_syscall_loader_family(self):
        # a direct-syscall sample should match the syscall-evasion family
        from engine.attribution import attribute
        if not (have("unicorn") and have("keystone")):
            self.skipTest("need unicorn+keystone")
        t = build(asm64(ALLOC_CALLER % "do_sys:\n mov r10, rcx\n mov eax, 0x18\n syscall\n ret\n"),
                  name="sys", arch="x64", explore=False, max_steps=2000)[0]
        fams = {m["family"].split(" (")[0] for m in attribute(t, b"")}
        self.assertIn("Syscall-evasion loader", fams)


# =============================================== library API + REST

class TestLibraryAPI(unittest.TestCase):
    def test_analyze_bytes_result(self):
        import engine as st
        r = st.analyze_bytes(open(os.path.join(CORPUS, "ferrie_win_calc.bin"), "rb").read(), name="f.bin")
        self.assertIsInstance(r.score, (int, float))
        self.assertIn(r.level, ("none", "low", "medium", "high", "critical"))
        self.assertTrue(r.sha256)
        d = r.to_dict()
        self.assertEqual(set(["sha256", "score", "level", "findings", "attribution", "techniques"]) - set(d), set())
        self.assertTrue(st.__version__)

    def test_analyze_file(self):
        import engine as st
        r = st.analyze_file(os.path.join(CORPUS, "single_exec.bin"))
        self.assertIsNotNone(r.score)


class TestRestApi(unittest.TestCase):
    def setUp(self):
        from engine.restapi import make_server
        self.httpd, _ = make_server("127.0.0.1", 0, token="tok", workers=2)
        self.port = self.httpd.server_address[1]
        self.t = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.t.start()

    def tearDown(self):
        self.httpd.shutdown()

    def _req(self, path, method="GET", data=None, token="tok"):
        import urllib.request, urllib.error
        r = urllib.request.Request("http://127.0.0.1:%d%s" % (self.port, path), data=data, method=method)
        if token:
            r.add_header("Authorization", "Bearer " + token)
        try:
            return urllib.request.urlopen(r).getcode(), json.loads(urllib.request.urlopen(r).read())
        except urllib.error.HTTPError as e:
            return e.code, None

    def test_health_is_open(self):
        code, body = self._req("/healthz", token=None)
        self.assertEqual(code, 200)
        self.assertEqual(body["status"], "ok")

    def test_auth_required(self):
        code, _ = self._req("/v1/jobs", token=None)
        self.assertEqual(code, 401)
        code, _ = self._req("/v1/jobs", token="wrong")
        self.assertEqual(code, 401)

    def test_submit_poll_result(self):
        data = open(os.path.join(CORPUS, "ferrie_win_calc.bin"), "rb").read()
        code, sub = self._req("/v1/analyze?name=f.bin", "POST", data)
        self.assertEqual(code, 202)
        jid = sub["job"]
        for _ in range(100):
            _, j = self._req("/v1/jobs/" + jid)
            if j["status"] in ("done", "error"):
                break
            time.sleep(0.1)
        self.assertEqual(j["status"], "done")
        self.assertIsNotNone(j["score"])
        code, _ = self._req("/v1/jobs/%s/trace" % jid)
        self.assertEqual(code, 200)


# =============================================== joint (multi-constraint) solving

@unittest.skipUnless(have("z3") and have("keystone"), "z3/keystone not installed")
class TestJointSolve(unittest.TestCase):
    def _two_gate(self):
        # two environment-keyed branches, both on the observed path (both fall
        # through on the real machine, so the payload runs). A single input
        # assignment must satisfy both branch conditions at once.
        from engine.runner import Runner
        env = Runner(b"\xc3").env
        gtc = env.get_proc_address(env.load_library("kernel32.dll", quiet=True), "GetTickCount")
        we = env.get_proc_address(env.load_library("kernel32.dll", quiet=True), "WinExec")
        src = ("mov eax, %d\n call eax\n cmp eax, 0x12345678\n je skip\n"
               "mov eax, %d\n call eax\n cmp eax, 0x1a2b3c4d\n je skip\n"
               "lea ecx, [esp-0x20]\n mov dword ptr [ecx], 0x636c6163\n push 1\n push ecx\n"
               "mov eax, %d\n call eax\nskip:\n ret" % (gtc, gtc, we))
        return asm32(src)

    def test_joint_flips_two_checks_with_one_assignment(self):
        from engine.analysis.concolic import solve_joint
        code = self._two_gate()
        t, factory, _ = build(code, name="jt", explore=False, backend="python", fold=0, max_steps=2000)
        S = t["steps"]
        tgts = [i for i in range(1, len(S)) if S[i].get("branch") and S[i - 1].get("text", "").startswith("cmp eax,0x1")]
        self.assertEqual(len(tgts), 2)
        res = solve_joint(lambda: factory("python"), t, tgts)
        self.assertTrue(res["ok"], res.get("why"))
        self.assertEqual(res["flipped_together"], tgts)
        self.assertTrue(res["verified"])
        found = {c["input"]: c["now"] for c in res["inputs_changed"]}
        self.assertIn(0x12345678, found.values())
        self.assertIn(0x1A2B3C4D, found.values())

    def test_joint_runs_in_analysis(self):
        t = build(self._two_gate(), name="jt", explore=True, backend="python", fold=0, max_steps=3000)[0]
        js = t["analysis"].get("joint_solve")
        self.assertTrue(js and js.get("ok"))
        self.assertTrue(js.get("verified"))
        self.assertIn("flips", t["analysis"]["summary"])


# =============================================== kernel driver emulation

@NEED64
class TestKernelDriver(unittest.TestCase):
    def _run(self):
        from tests._kdriver import sample_driver
        pe = sample_driver()
        return build(pe, name="test.sys", explore=False, max_steps=60000)[0]

    def test_driver_detected_and_entry_runs(self):
        t = self._run()
        self.assertEqual(t["meta"].get("mode"), "kernel-driver")
        self.assertEqual(t["meta"]["arch"], "x64")
        self.assertIn("ST-DRIVER", {f["id"] for f in t["analysis"]["findings"]})

    def test_dispatch_and_unload_recovered(self):
        k = self._run()["env"]["kernel"]
        self.assertIn("DEVICE_CONTROL", k["dispatch"])
        self.assertIsNotNone(k["unload"])

    def test_callback_registered_and_flagged(self):
        t = self._run()
        k = t["env"]["kernel"]
        self.assertTrue(any(c["type"] == "process-notify" for c in k["callbacks"]))
        self.assertTrue(any("process-notify" in r["technique"] for r in k["rootkit"]))
        ids = {f["id"] for f in t["analysis"]["findings"]}
        self.assertIn("ST-DRV-CALLBACK", ids)
        self.assertTrue(any(i.startswith("ST-ROOTKIT") for i in ids))

    def test_pool_and_routines_invoked(self):
        t = self._run()
        self.assertGreaterEqual(t["env"]["kernel"]["pool_allocations"], 1)
        actions = [e.get("detail", "") for e in t["events"] if e["kind"] == "driver" and e.get("action") == "invoke"]
        self.assertTrue(any("dispatch" in a for a in actions))
        self.assertTrue(any("callback" in a for a in actions))
        self.assertTrue(any("DriverUnload" in a for a in actions))

    def test_dbgprint_ran_in_dispatch(self):
        t = self._run()
        apis = [s["api"]["name"] for s in t["steps"] if s.get("api")]
        self.assertIn("ExAllocatePoolWithTag", apis)
        self.assertIn("DbgPrint", apis)        # only reached if the dispatch routine actually ran


# =============================================== ARM64 exception dispatch

@NEED64
class TestArm64Exceptions(unittest.TestCase):
    def test_veh_resumes_from_edited_context(self):
        src = """
          sub sp, sp, #0x20
          str lr, [sp]
          mov x0, #1
          adr x1, handler
          ldr x3, p_avh
          blr x3
          mov x9, #0
          ldr x0, [x9]              // faulting read
          adr x0, cmd
          mov w1, #1
          ldr x3, p_we
          blr x3
          ldr lr, [sp]
          add sp, sp, #0x20
          ret
        handler:
          ldr x1, [x0, #8]          // ContextRecord
          ldr x2, [x1, #0x108]      // Pc
          add x2, x2, #4
          str x2, [x1, #0x108]
          mov w0, #-1               // EXCEPTION_CONTINUE_EXECUTION
          ret
          .align 3
        p_avh: .quad %d
        p_we:  .quad %d
        cmd: %s
        """ % (api_arm64("kernel32.dll", "AddVectoredExceptionHandler"),
               api_arm64("kernel32.dll", "WinExec"), CALC)
        t = build(asm_arm64(src), name="veh_arm", arch="arm64", explore=False, max_steps=500)[0]
        self.assertIn("calc.exe", procs(t))
        self.assertIn(("exception_handler", "VEH (ARM64)"), exc_kinds(t))
        self.assertIn(("exception_resume", "VEH"), exc_kinds(t))

    def test_unhandled_exception_with_no_handler(self):
        # a fault with no VEH and no filter -> unhandled, run stops with the exception
        src = """
          mov x9, #0
          ldr x0, [x9]
          ret
        """
        t = build(asm_arm64(src), name="unh_arm", arch="arm64", explore=False, max_steps=200)[0]
        exc = [e for e in t["events"] if e["kind"] == "exception"]
        self.assertTrue(exc and exc[0]["name"] == "EXCEPTION_ACCESS_VIOLATION")
        self.assertEqual(t["stop"]["reason"], "fault")   # no handler: the run stops at the fault

    def test_raise_exception_reaches_veh(self):
        src = """
          sub sp, sp, #0x20
          str lr, [sp]
          mov x0, #1
          adr x1, handler
          ldr x3, p_avh
          blr x3
          movz w0, #0x1006
          movk w0, #0x4001, lsl #16   // 0x40011006
          mov x1, #0
          mov x2, #0
          mov x3, #0
          ldr x4, p_raise
          blr x4
          adr x0, cmd
          mov w1, #1
          ldr x4, p_we
          blr x4
          ldr lr, [sp]
          add sp, sp, #0x20
          ret
        handler:
          mov w0, #-1
          ret
          .align 3
        p_avh:   .quad %d
        p_raise: .quad %d
        p_we:    .quad %d
        cmd: %s
        """ % (api_arm64("kernel32.dll", "AddVectoredExceptionHandler"),
               api_arm64("kernel32.dll", "RaiseException"),
               api_arm64("kernel32.dll", "WinExec"), CALC)
        t = build(asm_arm64(src), name="raise_arm", arch="arm64", explore=False, max_steps=500)[0]
        self.assertIn(("exception_handler", "VEH (ARM64)"), exc_kinds(t))
        # the VEH resumes (returns -1) so the context (caller, just after the call) continues to WinExec
        self.assertIn("calc.exe", procs(t))


# =============================================== versioned syscall tables

class TestSyscallVersioning(unittest.TestCase):
    def test_low_block_authoritative_high_flagged(self):
        from engine.winenv import syscalls as sc
        by, auth, meta = sc.build_table("win10", "x64", ["NtCreateThreadEx", "NtAllocateVirtualMemory"])
        alloc = next(k for k, v in by.items() if v == "NtAllocateVirtualMemory")
        cte = next(k for k, v in by.items() if v == "NtCreateThreadEx")
        self.assertIn(alloc, auth)            # stable low block => build-accurate
        self.assertNotIn(cte, auth)           # high SSN => assigned, flagged non-authoritative
        self.assertEqual(meta["build"], 19045)

    def test_win7_low_block_shifted(self):
        from engine.winenv import syscalls as sc
        by10 = sc.table("win10", "x64")
        by7 = sc.table("win7", "x64")
        a10 = next(k for k, v in by10.items() if v == "NtAllocateVirtualMemory")
        a7 = next(k for k, v in by7.items() if v == "NtAllocateVirtualMemory")
        self.assertEqual(a7, a10 - 3)         # Win8 inserted three services at the front

    def test_authoritative_high_override(self):
        # a build with an authoritative 'high' entry makes that number build-accurate
        from engine.winenv import syscalls as sc
        data = sc._load_data()
        data["builds"]["win10"]["high"] = {"NtCreateThreadEx": 0xC2}
        try:
            by, auth, meta = sc.build_table("win10", "x64", ["NtCreateThreadEx"])
            self.assertEqual(by[0xC2], "NtCreateThreadEx")
            self.assertIn(0xC2, auth)
        finally:
            data["builds"]["win10"]["high"] = {}

    def test_summary_reports_build(self):
        from engine.win64.runner64 import Runner64
        r = Runner64(b"\xc3", arch="x64")
        tbl = r.env._syscall_summary()["table"]
        self.assertEqual(tbl["os"], "win10")
        self.assertGreaterEqual(tbl["authoritative_count"], 96)


# =============================================== XLM / Excel4 + embedded objects

class TestXLM(unittest.TestCase):
    def _biff(self, strings, sheet_grbit=0x0102, sheet="Macro1"):
        import struct
        def rec(rt, body): return struct.pack("<HH", rt, len(body)) + body
        def shortstr(s): return bytes([len(s), 0]) + s.encode("latin-1")
        body = struct.pack("<II", len(strings), len(strings))
        for s in strings:
            body += struct.pack("<H", len(s)) + b"\x00" + s.encode("latin-1")
        stream = rec(0x0809, struct.pack("<HH", 0x0600, 0x0005) + b"\x00" * 4)
        stream += rec(0x0085, struct.pack("<IH", 0, sheet_grbit) + shortstr(sheet))
        stream += rec(0x0085, struct.pack("<IH", 0, 0x0000) + shortstr("Sheet1"))
        stream += rec(0x00FC, body)
        stream += rec(0x000A, b"")
        return stream

    def test_xlm_detected(self):
        import engine.office as O
        stream = self._biff(["Auto_Open", '=EXEC("cmd /c calc")', "http://evil/x.exe"])
        orig = O._open_cfb
        O._open_cfb = lambda data: (["Workbook"], lambda s: stream)
        try:
            xlm = O.extract_xlm(O.OLE_MAGIC + b"x")
        finally:
            O._open_cfb = orig
        self.assertEqual(xlm["hidden_macro_sheets"], ["Macro1"])
        self.assertIn("Auto_Open", xlm["auto_exec"])
        self.assertIn("EXEC", xlm["suspicious"])

    def test_visible_only_macro_sheet(self):
        import engine.office as O
        stream = self._biff(["Auto_Open"], sheet_grbit=0x0100)   # type=macro, visibility=visible
        orig = O._open_cfb
        O._open_cfb = lambda data: (["Workbook"], lambda s: stream)
        try:
            xlm = O.extract_xlm(O.OLE_MAGIC + b"x")
        finally:
            O._open_cfb = orig
        self.assertEqual(xlm["hidden_macro_sheets"], [])
        self.assertEqual(len(xlm["macro_sheets"]), 1)

    def test_no_macro_sheet_means_no_xlm(self):
        import engine.office as O
        stream = self._biff(["hello"], sheet_grbit=0x0000)       # plain worksheet only
        orig = O._open_cfb
        O._open_cfb = lambda data: (["Workbook"], lambda s: stream)
        try:
            self.assertEqual(O.extract_xlm(O.OLE_MAGIC + b"x"), {})
        finally:
            O._open_cfb = orig

    def test_embedded_pe_object(self):
        import engine.office as O
        import struct
        pe = b"MZ" + b"\x00" * 0x3C + struct.pack("<I", 0x40) + b"PE\x00\x00" + b"\x00" * 200
        orig = O._open_cfb
        O._open_cfb = lambda data: (["ObjectPool/_1/\x01Ole10Native"], lambda s: pe)
        try:
            emb = O.embedded_objects(O.OLE_MAGIC + b"x")
        finally:
            O._open_cfb = orig
        self.assertEqual(len(emb), 1)
        self.assertIn("executable", emb[0]["kind"])

    def test_biff_record_continue_merge(self):
        import engine.office as O, struct
        # a record split with a CONTINUE (0x003C) must be merged
        part1 = struct.pack("<HH", 0x00FC, 4) + struct.pack("<I", 0)
        cont = struct.pack("<HH", 0x003C, 4) + b"ABCD"
        recs = list(O._biff_records(part1 + cont))
        self.assertEqual(recs[0][0], 0x00FC)
        self.assertEqual(len(recs[0][1]), 8)


# =============================================== IDA / Ghidra export robustness

class TestDisassemblerExport(unittest.TestCase):
    def test_rgb_to_bgr(self):
        from engine.analysis.ida import rgb_to_bgr
        self.assertEqual(rgb_to_bgr(0xFFD8B0), 0xB0D8FF)   # R/B swapped, G kept
        self.assertEqual(rgb_to_bgr(0x112233), 0x332211)
        self.assertEqual(rgb_to_bgr(0x00FF00), 0x00FF00)   # pure green unchanged

    def test_annotations_declare_rgb(self):
        from engine.analysis.ida import annotations
        t = build(open(os.path.join(CORPUS, "single_exec.bin"), "rb").read() + b"calc.exe\x00",
                  name="single_exec.bin", explore=False, max_steps=5000)[0]
        a = annotations(t)
        self.assertEqual(a["color_format"], "rgb")

    def test_import_script_is_valid_python(self):
        # the generated/ shipped IDAPython must at least compile (catches syntax
        # quirks before they reach a real IDA)
        import py_compile
        py_compile.compile(os.path.join(ROOT, "ida_bridge", "import_to_ida.py"), doraise=True)
        py_compile.compile(os.path.join(ROOT, "ida_bridge", "export_from_ida.py"), doraise=True)

    def test_import_skips_unloaded_addresses(self):
        # a real IDB won't contain every emulator address; the import must skip
        # them instead of aborting
        from engine.analysis.ida import annotations, rgb_to_bgr
        notes = annotations(build(open(os.path.join(CORPUS, "single_exec.bin"), "rb").read() + b"calc.exe\x00",
                                  name="single_exec.bin", explore=False, max_steps=5000)[0])
        store = {"col": {}}
        loaded = {int(a, 16) for a in list(notes["colors"])[:1]}   # only the first address "exists"

        class idc:
            CIC_ITEM = 1
            SN_NOWARN = SN_NOCHECK = 0
            BADADDR = 0xFFFFFFFFFFFFFFFF
            is_loaded = staticmethod(lambda ea: ea in loaded)
            get_cmt = staticmethod(lambda ea, r: "")
            set_cmt = staticmethod(lambda ea, t, r: None)
            set_color = staticmethod(lambda ea, w, c: store["col"].__setitem__(ea, c))
            get_func_name = staticmethod(lambda ea: "sub_%X" % ea)
            set_name = staticmethod(lambda ea, n, f: None)
        sys.modules["idc"] = idc
        sys.modules["idaapi"] = type("i", (), {"get_func": staticmethod(lambda ea: object()),
                                               "add_func": staticmethod(lambda ea: None)})
        sys.modules["ida_kernwin"] = type("k", (), {})
        sys.modules["ida_nalt"] = type("n", (), {"get_imagebase": staticmethod(lambda: int(notes["base"], 16))})
        sys.path.insert(0, os.path.join(ROOT, "ida_bridge"))
        import importlib
        sys.modules.pop("import_to_ida", None)
        import import_to_ida
        importlib.reload(import_to_ida)
        try:
            c, col, n = import_to_ida.apply(notes, delta=0)
            self.assertLessEqual(len(store["col"]), 1)        # only the loaded address coloured
        finally:
            for m in ("idc", "idaapi", "ida_kernwin", "ida_nalt"):
                sys.modules.pop(m, None)

    def test_ghidra_java_uses_rgb(self):
        src = open(os.path.join(ROOT, "ghidra_scripts", "ShellTraceImport.java")).read()
        self.assertIn("color_format", src)
        self.assertIn("rgb(", src)
        self.assertEqual(src.count("{"), src.count("}"))      # balanced braces (structural sanity)
