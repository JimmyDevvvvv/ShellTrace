"""
Tests for the second round of work: the Unicorn backend and verifier, the
differential fuzzer, the API-hash database and export injection, x64/ARM64,
the simulated network, loop folding, the z3 concolic solver, Office/VBA
extraction, the team server (auth, comments, reanalyze), the versioned
ruleset, the Ghidra/IDA annotation round-trip and the triage grounding check.

Heavy emulation is cached and sample sizes kept small; tests that need an
optional package (unicorn, z3, olefile) skip cleanly when it is absent.
"""

import json
import os
import socket
import struct
import sys
import threading
import unittest
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.run import build, main as run_main            # noqa: E402
from engine import apihash                                 # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
_CACHE = {}


def have(mod):
    try:
        __import__(mod)
        return True
    except ImportError:
        return False


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def traced(name, preset="workstation", backend="python", **kw):
    key = (name, preset, backend, tuple(sorted(kw.items())))
    if key not in _CACHE:
        _CACHE[key] = build(sample(name), name=name, preset=preset, backend=backend, **kw)[0]
    return _CACHE[key]


def procs(t):
    return [p.get("command_line") or p.get("application") for p in t["env"]["processes"]]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ====================================================================== apihash

class TestApiHash(unittest.TestCase):
    def test_metasploit_ror13_constants(self):
        d = apihash.db()
        # the canonical Metasploit ror13 hashes
        self.assertIn(("kernel32.dll", "WinExec", "ror13_msf"), d.get(0x876F8B31, []))
        self.assertIn(("kernel32.dll", "LoadLibraryA", "ror13_msf"), d.get(0x0726774C, []))

    def test_scan_names_hashes_in_sample(self):
        hits = apihash.scan(sample("stager_hash.bin"))
        names = {(h["dll"], h["name"]) for h in hits}
        self.assertIn(("kernel32.dll", "WinExec"), names)
        self.assertTrue(all(h["algo"].startswith("ror13") for h in hits))

    def test_wine_argc_known(self):
        self.assertEqual(apihash.wine_argc("kernel32.dll", "WinExec"), ("stdcall", 2))
        self.assertEqual(apihash.wine_argc("ws2_32.dll", "WSASocketA")[0], "stdcall")


# ====================================================================== export injection

class TestExports(unittest.TestCase):
    def test_hash_walk_resolves_wine_exports(self):
        # a service payload resolves advapi32 APIs we do not hand-list; Wine supplies them
        t = traced("stager_hash.bin")
        self.assertIn("calc.exe", procs(t))
        self.assertTrue(any(h["dll"] == "kernel32.dll" for h in t["api_hashes"]))


# ====================================================================== Unicorn backend

@unittest.skipUnless(have("unicorn"), "unicorn not installed")
class TestUnicorn(unittest.TestCase):
    def test_verify_backend_matches_and_grades(self):
        t = traced("encoded_seh.bin", "sandbox", backend="verify", fold=0)
        tr = t["trust"]
        self.assertEqual(tr["counts"]["cpu-mismatch"], 0)
        self.assertIn(tr["grade"], ("high", "medium"))
        self.assertGreater(tr["real_cpu_share"], 0.5)

    def test_unicorn_backend_runs_payload(self):
        t = traced("stager_hash.bin", backend="unicorn", fold=0)
        self.assertIn("calc.exe", procs(t))
        self.assertGreater(t["trust"]["counts"]["cpu-unicorn"], 100)

    def test_known_unicorn_bugs_are_modelled_not_mismatched(self):
        from engine.x86.uc_backend import known_unicorn_bug
        from engine.x86.decoder import Decoder
        dec = Decoder()
        ret = dec.decode(bytes.fromhex("c28e8d"), 0)       # ret 0x8d8e
        self.assertTrue(known_unicorn_bug(ret))

    def test_fold_keeps_state_exact(self):
        folded = traced("encoded_seh.bin", "sandbox", backend="python", fold=500)
        full = traced("encoded_seh.bin", "sandbox", backend="python", fold=0)
        self.assertEqual(procs(folded), procs(full))
        self.assertTrue(any(s.get("fold") for s in folded["steps"]))
        self.assertLess(len(folded["steps"]), len(full["steps"]))


@unittest.skipUnless(have("unicorn"), "unicorn not installed")
class TestDiffFuzz(unittest.TestCase):
    def test_python_cpu_agrees_with_unicorn(self):
        from engine.difffuzz import run
        r = run(cases=4000, seed=11)
        self.assertEqual(r["mismatches"], 0, "Python CPU disagreed with Unicorn: %s" %
                         list(r["examples"].items())[:3])
        self.assertGreater(r["ops_covered"], 40)


# ====================================================================== x64 / arm64

@unittest.skipUnless(have("unicorn") and have("capstone"), "unicorn/capstone not installed")
class Test64bit(unittest.TestCase):
    def _pe(self, code, machine):
        from tests.test_phases import make_pe
        return make_pe(code, machine=machine)

    def test_x64_peb_walk_calc(self):
        # a tiny x64 PEB-walk calc runner assembled at test time
        if not have("keystone"):
            self.skipTest("keystone not installed")
        import keystone
        ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
        asm = """
            mov r15, rcx
            mov rax, gs:[0x60]
            mov rax, [rax+0x18]
            mov rsi, [rax+0x20]
            mov rsi, [rsi]
            mov rbx, [rsi+0x20]
            mov rcx, r15
            ret
        """
        code, _ = ks.asm(asm, 0)
        t = build(bytes(code), name="x64probe", arch="x64", explore=False, max_steps=200)[0]
        notes = " ".join(s.get("note", "") for s in t["steps"])
        self.assertIn("PEB", notes)
        self.assertEqual(t["meta"]["arch"], "x64")

    def test_pe64_loads_and_binds_imports(self):
        import keystone
        ks = keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64)
        code, _ = ks.asm("xor eax, eax\nret", 0)
        pe = self._pe(bytes(code), 0x8664)
        t = build(pe, name="t.exe", explore=False, max_steps=50)[0]
        self.assertEqual(t["meta"]["arch"], "x64")
        self.assertEqual(t["meta"]["cpu_backend"], "unicorn")

    def test_arm64_sample_runs(self):
        p = os.path.join(SAMPLES, "arm64", "arm64_winexec.bin")
        if not os.path.exists(p):
            self.skipTest("arm64 sample not built")
        t = build(open(p, "rb").read(), name="a64", arch="arm64", explore=False, max_steps=20000)[0]
        self.assertEqual(t["meta"]["arch"], "arm64")
        self.assertIn("calc.exe", procs(t))


# ====================================================================== network sim

class TestNetSim(unittest.TestCase):
    def test_served_stage_runs(self):
        from engine.winenv.netsim import NetSim
        net = NetSim({"tcp": [{"host": "*", "port": 4444, "frame": "len32", "_bytes": sample("stager_hash.bin")}]})
        data = net.tcp("127.0.0.1", 4444)
        self.assertEqual(struct.unpack_from("<I", data, 0)[0], len(sample("stager_hash.bin")))

    def test_dns_scenario(self):
        from engine.winenv.netsim import NetSim
        net = NetSim({"dns": {"evil.example": "203.0.113.9", "*": "198.51.100.1"}})
        self.assertEqual(net.resolve("evil.example"), "203.0.113.9")
        self.assertEqual(net.resolve("other.test"), "198.51.100.1")

    def test_http_scenario(self):
        from engine.winenv.netsim import NetSim
        net = NetSim({"http": [{"url": r"/payload$", "status": 200, "_bytes": b"ABCD"}]})
        self.assertEqual(net.http("GET", "http://c2/payload")[2], b"ABCD")
        self.assertEqual(net.http("GET", "http://c2/other")[0], 404)

    def test_reverse_stager_pulls_stage(self):
        net = {"tcp": [{"host": "*", "port": "*", "frame": "len32",
                        "data_file": os.path.join(ROOT, "samples", "stager_hash.bin")}]}
        # reverse_connect expects recv data; feed it our stager as the "stage"
        t = build(sample("reverse_connect.bin"), name="rc", overrides={"net": net}, explore=False,
                  max_steps=400000)[0]
        self.assertTrue(t["env"]["net"]["log"])


# ====================================================================== z3 concolic

@unittest.skipUnless(have("z3"), "z3 not installed")
class TestConcolic(unittest.TestCase):
    def _solve(self, name, cmp_prefix):
        from engine.analysis.concolic import solve_check
        t, factory, _ = build(sample(name), name=name, explore=False, backend="python", fold=0)
        S = t["steps"]
        target = next(i for i in range(1, len(S)) if S[i].get("branch")
                      and S[i - 1].get("text", "").startswith(cmp_prefix))
        return solve_check(lambda: factory("python"), t, target)

    def test_keyed_hostname_check(self):
        r = self._solve("keyed_host.bin", "cmp edi,0x")
        self.assertTrue(r["ok"], r.get("why"))
        self.assertTrue(r["verified"])
        self.assertTrue(r.get("as_text"))        # recovered a concrete computer name

    def test_cpu_formula_check(self):
        r = self._solve("cpu_formula.bin", "cmp eax,0x40")
        self.assertTrue(r["ok"], r.get("why"))
        self.assertTrue(r["verified"])

    def test_concolic_runs_in_analysis(self):
        t = build(sample("keyed_host.bin"), name="k", explore=True, backend="python")[0]
        z3checks = [c for c in t["analysis"]["checks"] if c.get("z3", {}).get("ok")]
        self.assertTrue(z3checks)
        self.assertTrue(any(c["z3"].get("verified") for c in z3checks))


# ====================================================================== Office / VBA

class TestOffice(unittest.TestCase):
    def test_msovba_decompress_roundtrip(self):
        from engine.office import decompress
        # a container that stores one uncompressed 4096 chunk
        raw = b"Attribute VB_Name = \"M\"\r\nSub x()\r\nEnd Sub\r\n"
        chunk = raw + b"\x00" * (4096 - len(raw))
        buf = b"\x01" + struct.pack("<H", 0x3000 | 4095) + chunk
        self.assertEqual(decompress(buf)[:len(raw)], raw)

    def test_shellcode_recovered_from_macro_text(self):
        from engine.office import _shellcode_from_vba
        sc = sample("stager_hash.bin")
        vba = ('Attribute VB_Name = "M"\nSub AutoOpen()\n b = Array(%s)\n'
               ' p = VirtualAlloc(0, 1, &H1000, &H40)\n RtlMoveMemory p, b, 1\n'
               ' CreateThread 0,0,p,0,0,0\nEnd Sub\n' % ", ".join(str(x) for x in sc))
        code, how, notes = _shellcode_from_vba({"M": vba})
        self.assertEqual(bytes(code), sc)
        self.assertTrue(any("AutoOpen" in n for n in notes))
        self.assertTrue(any("VirtualAlloc" in n for n in notes))

    DOC = os.path.join(ROOT, "benchmark", "office", "sample_with_vba.ppt")

    def _extract_blocking(self, blocked):
        """Run extract_vba with some optional libraries made unimportable,
        so each code path is tested whatever is installed on this machine."""
        import builtins
        from unittest import mock
        from engine.office import extract_vba
        real = builtins.__import__

        def fake(name, *a, **k):
            if blocked and name.startswith(blocked):
                raise ImportError(name)
            return real(name, *a, **k)
        with mock.patch("builtins.__import__", fake):
            return extract_vba(open(self.DOC, "rb").read())

    def _check(self, src):
        self.assertTrue(src, "no VBA modules extracted")
        text = "\n".join(src.values())
        self.assertIn("Sub Action_Click()", text)
        self.assertIn('MsgBox "The action button clicked!"', text)

    def test_extract_real_ppt_default_path(self):
        self._check(self._extract_blocking(()))

    def test_extract_real_ppt_olefile_only(self):
        try:
            import olefile  # noqa: F401
        except ImportError:
            self.skipTest("olefile not installed")
        self._check(self._extract_blocking(("oletools",)))

    def test_extract_real_ppt_builtin_reader_only(self):
        # no oletools, no olefile: built-in CFB reader + MS-OVBA decompressor
        self._check(self._extract_blocking(("oletools", "olefile")))

    def test_dir_parser_handles_projectversion_quirk(self):
        from engine.office import _module_names_from_dir
        rec = lambda rid, val: struct.pack("<HI", rid, len(val)) + val
        d = (rec(0x01, b"\x03\x00\x00\x00")
             + struct.pack("<HI", 0x09, 4) + b"\x01\x00\x00\x00" + b"\x02\x00"  # 6 data bytes
             + rec(0x19, b"M1") + rec(0x1A, b"M1") + rec(0x31, struct.pack("<I", 0x40))
             + rec(0x10, b""))
        self.assertEqual(_module_names_from_dir(d), [("M1", 0x40)])


# ====================================================================== ruleset

class TestRuleset(unittest.TestCase):
    def test_versioned_bundle_loads_vetted_only(self):
        from engine.analysis.signatures import load_json_signatures, run_json_signatures
        sigs = load_json_signatures()
        self.assertTrue(any(s.get("status") == "candidate" for s in sigs))
        self.assertTrue(any(s.get("_bundle", {}).get("version") for s in sigs))

    def test_import_merges_and_bumps_version(self):
        import tempfile
        import shutil
        from engine import ruleset
        d = tempfile.mkdtemp()
        try:
            bundle = os.path.join(d, "community.json")
            shutil.copy(ruleset.BUNDLE, bundle)
            b = ruleset.load(bundle)
            v0 = b["version"]
            other = {"rules": [{"id": "TEST-9999", "name": "x", "match": {"any": [{"api": "Sleep"}]}}]}
            n = ruleset.import_bundle(b, other, by="tester")
            self.assertEqual(n, 1)
            self.assertEqual(b["rules"][-1]["status"], "candidate")
            self.assertNotEqual(b["version"], v0)
        finally:
            shutil.rmtree(d)


# ====================================================================== IDA / Ghidra round-trip

class TestAnnotations(unittest.TestCase):
    def test_ida_apply_against_mock(self):
        from engine.analysis.ida import annotations
        notes = annotations(traced("persist_drop.bin"))
        # a fake IDA API that records what the import script does
        store = {"cmt": {}, "col": {}, "name": {}, "funcs": set()}

        class idc:
            CIC_ITEM = 1
            SN_NOWARN = SN_NOCHECK = 0
            BADADDR = 0xFFFFFFFFFFFFFFFF

            @staticmethod
            def is_loaded(ea):
                return True

            @staticmethod
            def get_cmt(ea, rpt):
                return store["cmt"].get(ea, "")

            @staticmethod
            def set_cmt(ea, t, rpt):
                store["cmt"][ea] = t

            @staticmethod
            def set_color(ea, w, c):
                store["col"][ea] = c

            @staticmethod
            def get_func_name(ea):
                return "sub_%X" % ea

            @staticmethod
            def set_name(ea, n, fl):
                store["name"][ea] = n
        sys.modules["idc"] = idc
        sys.modules["idaapi"] = type("idaapi", (), {"get_func": staticmethod(lambda ea: None),
                                                    "add_func": staticmethod(lambda ea: store["funcs"].add(ea))})
        sys.modules["ida_kernwin"] = type("k", (), {})
        sys.modules["ida_nalt"] = type("n", (), {"get_imagebase": staticmethod(lambda: int(notes["base"], 16))})
        for m in ("idc", "idaapi", "ida_kernwin", "ida_nalt"):
            pass
        sys.path.insert(0, os.path.join(ROOT, "ida_bridge"))
        if "import_to_ida" in sys.modules:
            del sys.modules["import_to_ida"]
        import importlib
        import import_to_ida
        importlib.reload(import_to_ida)
        c, col, n = import_to_ida.apply(notes, delta=0)
        self.assertGreater(c, 0)
        self.assertGreater(col, 0)
        self.assertTrue(any("resolve_api" in v for v in store["name"].values()))
        # colours must reach IDA as BGR (converted from the RGB annotation)
        from engine.analysis.ida import rgb_to_bgr
        rgb_vals = set(notes["colors"].values())
        self.assertTrue(all(c in {rgb_to_bgr(v) for v in rgb_vals} for c in store["col"].values()))
        self.assertTrue(any(v != rgb_to_bgr(v) for v in rgb_vals))   # at least one actually swapped
        for m in ("idc", "idaapi", "ida_kernwin", "ida_nalt"):
            sys.modules.pop(m, None)

    def test_ghidra_scripts_present(self):
        self.assertTrue(os.path.exists(os.path.join(ROOT, "ghidra_scripts", "ShellTraceImport.java")))
        self.assertTrue(os.path.exists(os.path.join(ROOT, "ghidra_scripts", "shelltrace_export.py")))


# ====================================================================== triage grounding

class TestTriage(unittest.TestCase):
    def test_grounding_accepts_real_citations(self):
        from engine.triage import check_grounding
        t = traced("encoded_seh.bin", "sandbox")
        good = "It decodes a payload [step 5] and resolves APIs by hash [step 10]. T1027.007."
        rep = check_grounding(t, good)
        self.assertFalse(rep["bad_steps"])

    def test_grounding_flags_invented_facts(self):
        from engine.triage import check_grounding
        t = traced("encoded_seh.bin", "sandbox")
        bad = "It connects to a C2 [step 999999] using T9999 and drops ransomware T1486."
        rep = check_grounding(t, bad)
        self.assertFalse(rep["ok"])
        self.assertIn(999999, rep["bad_steps"])
        self.assertIn("T1486", rep["techniques_unknown"])


# ====================================================================== team auth

class TestTeamAuth(unittest.TestCase):
    def test_password_and_token(self):
        import tempfile
        from engine.team import Users
        d = tempfile.mkdtemp()
        u = Users(os.path.join(d, "users.json"))
        u.add("alice", "s3cret", "admin")
        self.assertEqual(u.verify("alice", "s3cret"), "admin")
        self.assertIsNone(u.verify("alice", "wrong"))
        tok = u.issue("alice")
        self.assertEqual(u.check(tok), "alice")
        self.assertIsNone(u.check(tok[:-2] + "xy"))      # tampered mac

    def test_comments_store(self):
        import tempfile
        from engine.team import Comments
        c = Comments(tempfile.mkdtemp())
        sid = "abcdef012345"
        c.add(sid, "alice", 10, "looks like a decoder")
        self.assertEqual(len(c.list(sid)), 1)
        cid = c.list(sid)[0]["id"]
        self.assertEqual(c.delete(sid, cid, "bob", is_admin=False), 0)    # not the author
        self.assertEqual(c.delete(sid, cid, "alice", is_admin=False), 1)


class TestTeamServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import tempfile
        from engine.server import serve
        from engine.team import Users
        cls.d = tempfile.mkdtemp()
        cls.users = os.path.join(cls.d, "users.json")
        u = Users(cls.users)
        u.add("alice", "pw", "analyst")
        u.add("vic", "pw", "viewer")
        cls.port = free_port()
        cls.httpd = serve(port=cls.port, sessions=os.path.join(cls.d, "sessions"), auth=cls.users)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d/" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        import shutil
        shutil.rmtree(cls.d)

    def _req(self, ep, body=None, cookie=None, method=None):
        url = self.base + "api/" + ep
        headers = {"X-ShellTrace": "1"}
        if cookie:
            headers["Cookie"] = cookie
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["content-type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        return urllib.request.urlopen(req)

    def login(self, user, pw):
        r = self._req("login", {"user": user, "password": pw})
        return r.headers.get("Set-Cookie", "").split(";")[0]

    def test_auth_required_and_roles(self):
        # no cookie: run is rejected
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._req("run", {"sample": "stager_hash.bin"})
        self.assertEqual(cm.exception.code, 401)
        # wrong password
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._req("login", {"user": "alice", "password": "no"})
        self.assertEqual(cm.exception.code, 401)
        # viewer cannot run, analyst can
        vic = self.login("vic", "pw")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self._req("run", {"sample": "stager_hash.bin", "preset": "workstation"}, cookie=vic)
        self.assertEqual(cm.exception.code, 403)
        alice = self.login("alice", "pw")
        t = json.load(self._req("run", {"sample": "encoded_seh.bin", "preset": "sandbox", "explore": False},
                                cookie=alice))
        sid = t["session"]["id"]
        # comment as analyst, visible to the viewer
        self._req("comment", {"session": sid, "step": 5, "text": "decoder here"}, cookie=alice)
        cs = json.load(self._req("comments?session=" + sid, cookie=vic))
        self.assertEqual(cs[0]["text"], "decoder here")
        self.assertEqual(cs[0]["author"], "alice")

    def test_csrf_header_required(self):
        alice = self.login("alice", "pw")
        req = urllib.request.Request(self.base + "api/run", data=b"{}",
                                     headers={"content-type": "application/json", "Cookie": alice})
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 403)


if __name__ == "__main__":
    unittest.main()
