"""
End-to-end behaviour of the engine + fake Windows on the sample shellcode,
across OS versions and machine presets. Each test asserts what a real
Windows machine of that kind would make the sample do.

Uses the prebuilt samples/*.bin; rebuilds them first when nasm is present.
"""

import json
import os
import shutil
import struct
import tempfile
import unittest

from engine.run import Runner, main as run_main

HERE = os.path.dirname(os.path.abspath(__file__))
SAMPLES = os.path.join(os.path.dirname(HERE), "samples")

if shutil.which("nasm"):
    import importlib.util
    spec = importlib.util.spec_from_file_location("sample_build", os.path.join(SAMPLES, "build.py"))
    _b = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(_b)
    _b.build_all()


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def run(name, os_name="win10", preset="workstation", **kw):
    overrides = kw.pop("overrides", None)
    r = Runner(sample(name), os_name=os_name, preset=preset, overrides=overrides, sample_name=name, **kw)
    return r.run()


def procs(t):
    return [p["command_line"] for p in t["env"]["processes"]]


def apis(t):
    return [s["api"]["name"] for s in t["steps"] if s.get("api") and s["api"].get("kind") == "api"]


def events(t, kind):
    return [e for e in t["events"] if e["kind"] == kind]


class StagerHash(unittest.TestCase):
    def test_spawns_calc_on_every_windows_version(self):
        for osn in ("winxp", "win7", "win10", "win11"):
            t = run("stager_hash.bin", os_name=osn)
            self.assertEqual(procs(t), ["calc.exe"], osn)
            self.assertEqual(t["stop"]["reason"], "ExitProcess", osn)
            self.assertEqual(apis(t), ["WinExec", "ExitProcess"], osn)

    def test_debugger_gate(self):
        t = run("stager_hash.bin", preset="debugged")
        self.assertEqual(procs(t), [])
        self.assertEqual(apis(t), ["ExitProcess"])

    def test_peb_walk_is_explained(self):
        t = run("stager_hash.bin")
        notes = " | ".join(s.get("note", "") for s in t["steps"])
        for needle in ("TEB.ProcessEnvironmentBlock", "PEB.BeingDebugged", "PEB.Ldr",
                       "BaseDllName.Buffer", "DllBase", "IMAGE_DOS_HEADER.e_lfanew",
                       "DataDirectory[EXPORT]", "AddressOfNames", "AddressOfNameOrdinals",
                       "AddressOfFunctions"):
            self.assertTrue(needle in notes, "missing note: " + needle)

    def test_ghost_paths_do_not_change_the_real_run(self):
        a = run("stager_hash.bin", ghost_depth=0)
        b = run("stager_hash.bin", ghost_depth=12)
        self.assertEqual(len(a["steps"]), len(b["steps"]))
        self.assertEqual(a["steps"][-1]["addr"], b["steps"][-1]["addr"])
        self.assertEqual(apis(a), apis(b))
        ghosted = [s for s in b["steps"] if s.get("branch", {}).get("ghost")]
        self.assertTrue(ghosted)
        first = ghosted[0]["branch"]
        self.assertEqual(first["ghost"][0]["addr"], first["alt"])


class EncodedSeh(unittest.TestCase):
    def test_clean_machine(self):
        t = run("encoded_seh.bin")
        self.assertEqual(procs(t), ["calc.exe"])
        self.assertTrue(events(t, "getpc"), "fnstenv GetPC not seen")
        self.assertTrue(any(e.get("self_written") for e in events(t, "enter_code")),
                        "execution of self-decoded code not flagged")
        exc = events(t, "exception")
        self.assertEqual(exc[0]["name"], "EXCEPTION_BREAKPOINT")
        self.assertTrue(events(t, "exception_resume"))

    def test_vm_is_detected_by_cpuid(self):
        t = run("encoded_seh.bin", preset="sandbox")
        self.assertEqual(procs(t), [])
        leaf1 = [e for e in events(t, "cpuid") if e["leaf"] == 1]
        self.assertTrue(leaf1[0]["result"][2] & (1 << 31))

    def test_cpuid_timing_alone_flags_a_vm(self):
        # hypervisor bit hidden, but cpuid still traps: the rdtsc delta check fires
        t = run("encoded_seh.bin", overrides={"vm": "vmware", "hide_hypervisor_bit": True})
        self.assertEqual(procs(t), [])

    def test_debugger_eats_int3(self):
        t = run("encoded_seh.bin", preset="debugged")
        self.assertEqual(procs(t), [])
        self.assertTrue(any(e.get("consumed_by_debugger") for e in events(t, "exception")))


class ReverseConnect(unittest.TestCase):
    def test_beacon_recorded(self):
        t = run("reverse_connect.bin")
        net = t["env"]["network"]
        self.assertEqual(len(net), 1)
        self.assertEqual(net[0]["remote"], "10.10.10.5:4444")
        self.assertIn("STX1 checkin", net[0]["sent"])
        self.assertIn("Global\\stx_beacon_01", t["env"]["mutexes"])
        self.assertEqual(t["env"]["sleep_ms"], 90000)
        self.assertEqual(t["stop"]["reason"], "ExitProcess")
        self.assertIn("LoadLibraryA", apis(t))

    def test_stage_two_runs_from_rwx_memory(self):
        stage2 = b"\xB8\x2A\x00\x00\x00\xC3"          # mov eax, 42 ; ret
        data = (struct.pack("<I", len(stage2)) + stage2).decode("latin-1")
        t = run("reverse_connect.bin", overrides={"recv_data": data})
        allocs = [a for a in t["env"]["allocations"] if a["source"] == "VirtualAlloc"]
        self.assertTrue(allocs and allocs[0]["executed"])
        self.assertEqual(allocs[0]["prot"], ["RWX"])
        self.assertTrue(any("allocated at runtime" in e.get("detail", "") for e in events(t, "enter_code")))
        self.assertEqual(t["stop"]["reason"], "ExitProcess")

    def test_offline(self):
        t = run("reverse_connect.bin", overrides={"network": "offline"})
        self.assertEqual(t["env"]["network"][0]["sent_bytes"], 0)
        self.assertNotIn("send", apis(t))


class PersistDrop(unittest.TestCase):
    def test_drop_runkey_launch(self):
        t = run("persist_drop.bin")
        path = "C:\\Users\\alex\\AppData\\Local\\Temp\\svcupdate.exe"
        files = t["env"]["files_written"]
        self.assertEqual(files[0]["path"], path)
        self.assertTrue(files[0]["preview"].startswith("MZ"))
        reg = t["env"]["registry_written"]
        self.assertEqual(reg[0]["key"], "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run")
        self.assertEqual(reg[0]["values"]["SvcUpdate"], path)
        self.assertEqual(procs(t), [path])
        cats = {s["api"].get("category") for s in t["steps"] if s.get("api")}
        self.assertIn("persistence", cats)

    def test_sandbox_user_changes_paths(self):
        t = run("persist_drop.bin", preset="sandbox")
        self.assertIn("\\sandbox\\", t["env"]["files_written"][0]["path"])


class LegacyInitOrder(unittest.TestCase):
    def test_works_on_xp(self):
        t = run("legacy_initorder.bin", os_name="winxp")
        self.assertEqual(procs(t), ["calc.exe"])

    def test_breaks_on_win7_and_later(self):
        for osn in ("win7", "win10", "win11"):
            t = run("legacy_initorder.bin", os_name=osn)
            self.assertEqual(procs(t), [], osn)
            self.assertIn("thread returned", t["stop"]["reason"])


class CliAndIda(unittest.TestCase):
    def test_cli_and_ida_symbols(self):
        with tempfile.TemporaryDirectory() as d:
            blob = os.path.join(d, "blob.bin")
            shutil.copy(os.path.join(SAMPLES, "stager_hash.bin"), blob)
            sym = {"base": "0x00401000", "entry": "0x00401000",
                   "names": {"0x401000": "start"}, "comments": {"0x401000": "entry point"}}
            sp = os.path.join(d, "blob.symbols.json")
            with open(sp, "w") as f:
                json.dump(sym, f)
            out = os.path.join(d, "trace.json")
            run_main([blob, "--ida-symbols", sp, "-o", out])
            with open(out) as f:
                t = json.load(f)
        self.assertEqual(t["meta"]["base"], "0x00401000")
        self.assertEqual(t["steps"][0].get("label"), "start")
        self.assertIn("IDA: entry point", t["steps"][0]["note"])
        self.assertEqual(procs(t), ["calc.exe"])

    @unittest.skipUnless(shutil.which("nasm"), "nasm not installed")
    def test_ida_import_slots_and_thunks(self):
        # Code as it sits inside a PE: calls WinExec through an IAT slot,
        # and ExitProcess through a thunk -- neither is part of the export.
        src = """bits 32
        org 0x00401000
        push 1
        push cmd
        call [0x00405000]
        push 0
        call 0x00402000
        cmd: db "notepad.exe", 0
        """
        with tempfile.TemporaryDirectory() as d:
            a = os.path.join(d, "x.asm")
            b = os.path.join(d, "x.bin")
            with open(a, "w") as f:
                f.write(src)
            import subprocess
            subprocess.run(["nasm", "-f", "bin", "-o", b, a], check=True)
            sym = {"base": "0x00401000", "entry": "0x00401000", "names": {},
                   "import_slots": {"0x405000": "__imp__WinExec@8"},
                   "external_calls": {"0x402000": "j_ExitProcess"}}
            sp = os.path.join(d, "x.symbols.json")
            with open(sp, "w") as f:
                json.dump(sym, f)
            out = os.path.join(d, "t.json")
            run_main([b, "--ida-symbols", sp, "-o", out])
            with open(out) as f:
                t = json.load(f)
        self.assertEqual(procs(t), ["notepad.exe"])
        self.assertEqual(apis(t), ["WinExec", "ExitProcess"])
        self.assertIn("KERNEL32.DLL!WinExec", " ".join(s.get("text", "") for s in t["steps"]))


if __name__ == "__main__":
    unittest.main()
