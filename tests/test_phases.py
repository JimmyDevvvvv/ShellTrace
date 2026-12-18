"""
Tests for the Phase 2-5 features: input formats, plugins, forks/patches,
analysis (findings, checks, explorer, IOCs, rules, graphs), reports,
diff, library, batch, IDA/triage exports, the server API and the UI.
"""

import base64
import json
import os
import shutil
import socket
import struct
import sys
import tempfile
import threading
import unittest
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine.run import build, main as run_main            # noqa: E402
from engine.inputs import load_sample, InputError, pcap_streams  # noqa: E402
from engine.plugins import load_plugins                   # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")
_CACHE = {}


def sample(name):
    with open(os.path.join(SAMPLES, name), "rb") as f:
        return f.read()


def traced(name, preset="workstation", explore=True, **kw):
    key = (name, preset, explore, tuple(sorted(kw.items())))
    if key not in _CACHE:
        _CACHE[key] = build(sample(name), name=name, preset=preset, explore=explore, **kw)[0]
    return _CACHE[key]


def procs(trace):
    return [p.get("command_line") or p.get("application") for p in trace["env"]["processes"]]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


# ------------------------------------------------------------------ builders

def make_pe(code, machine=0x14C, entry_off=0):
    """Minimal PE32 (or PE32+ header if machine is AMD64) with one RWX section."""
    base = 0x400000
    falign, salign = 0x200, 0x1000
    text_raw = code + b"\x00" * (-len(code) % falign)
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 0x40)
    pe32plus = machine == 0x8664
    opt_size = 0xF0 if pe32plus else 0xE0
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size, 0x0102)
    if pe32plus:
        opt = struct.pack("<HBBIIIII", 0x20B, 0, 0, len(text_raw), 0, 0, 0x1000 + entry_off, 0x1000)
        opt += struct.pack("<QII", base, salign, falign)
    else:
        opt = struct.pack("<HBBIIIIII", 0x10B, 0, 0, len(text_raw), 0, 0, 0x1000 + entry_off, 0x1000, 0)
        opt += struct.pack("<III", base, salign, falign)
    opt += struct.pack("<HHHHHHIIIIHH", 6, 0, 0, 0, 6, 0, 0, 0x2000, 0x200, 0, 3, 0)
    if pe32plus:
        opt += struct.pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    else:
        opt += struct.pack("<IIIIII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"\x00" * (16 * 8)
    sec = b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", len(code), 0x1000, len(text_raw), 0x200, 0, 0, 0, 0, 0xE0000020)
    hdr = dos + b"PE\x00\x00" + coff + opt + sec
    hdr += b"\x00" * (0x200 - len(hdr))
    return hdr + text_raw


def make_pcap(payload, prefix_len=True):
    """Ethernet pcap: one TCP flow server->client carrying the payload in 3 segments."""
    data = (struct.pack("<I", len(payload)) + payload) if prefix_len else payload
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    seq = 1000
    chunks = [data[:100], data[100:300], data[300:]]
    for k, ch in enumerate(chunks):
        tcp = struct.pack(">HHIIBBHHH", 4444, 49152, seq, 0, 5 << 4, 0x18, 8192, 0, 0) + ch
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), k, 0, 64, 6, 0,
                         bytes([10, 10, 10, 5]), bytes([10, 0, 0, 7])) + tcp
        eth = b"\x11" * 6 + b"\x22" * 6 + b"\x08\x00" + ip
        out += struct.pack("<IIII", 1700000000 + k, 0, len(eth), len(eth)) + eth
        seq += len(ch)
    return out


# ================================================================== inputs

class TestInputs(unittest.TestCase):
    def test_hex_base64_arrays_roundtrip(self):
        raw = sample("stager_hash.bin")
        forms = {
            "hex": raw.hex(),
            "hex_spaced": " ".join("%02x" % b for b in raw),
            "base64": base64.b64encode(raw).decode(),
            "c_array": "unsigned char buf[] = {" + ", ".join("0x%02x" % b for b in raw) + "};",
            "escaped": "".join("\\x%02x" % b for b in raw),
            "vba": "Array(" + ", ".join(str(b if b < 128 else b - 256) for b in raw) + ")",
        }
        for label, text in forms.items():
            got = load_sample(text.encode(), "auto", name=label)
            self.assertEqual(got["code"], raw, label)

    def test_pe_input_runs(self):
        pe = make_pe(sample("stager_hash.bin"))
        t = build(pe, name="tiny.exe", explore=False)[0]
        self.assertEqual(t["meta"]["input"], "pe")
        self.assertIn("calc.exe", procs(t))

    def test_pe64_loads_as_x64(self):
        got = load_sample(make_pe(b"\x90\x90\xc3", machine=0x8664), "pe")
        self.assertEqual(got["format"], "pe")
        self.assertEqual(got["image"]["arch"], "x64")

    def test_pcap_stream_carved_and_run(self):
        raw = sample("stager_hash.bin")
        cap = make_pcap(raw)
        streams = pcap_streams(cap)
        self.assertTrue(any(raw in s["data"] for s in streams))
        got = load_sample(cap, "auto")
        self.assertEqual(got["code"], raw)          # 4-byte length prefix stripped
        t = build(cap, name="cap.pcap", explore=False)[0]
        self.assertIn("calc.exe", procs(t))


# ================================================================== plugins

class TestPlugins(unittest.TestCase):
    def test_lznt1_roundtrip_and_vector(self):
        load_plugins()
        from plugins.ntdll_lznt1 import lznt1_decompress, lznt1_compress_literal
        data = os.urandom(5000)
        self.assertEqual(lznt1_decompress(lznt1_compress_literal(data)), data)
        # hand-built chunk: "abc" literals then a back-reference copying 9 bytes
        chunk = bytes([0x08, 0x61, 0x62, 0x63, 0x06, 0x20])
        hdr = struct.pack("<H", 0xB000 | (len(chunk) - 1))
        self.assertEqual(lznt1_decompress(hdr + chunk), b"abcabcabcabc")

    def test_crypt32_plugin_decodes_second_stage(self):
        t = traced("b64_stager.bin", explore=False)
        self.assertIn("calc.exe", procs(t))
        self.assertTrue(any(s["kind"] == "self-written" for s in t["stages"]))
        calls = [s["api"]["name"] for s in t["steps"] if s.get("api") and s["api"].get("kind") == "api"]
        self.assertIn("CryptStringToBinaryA", calls)


# ================================================================== forks

class TestForks(unittest.TestCase):
    def test_force_two_checks_unlocks_payload(self):
        base = traced("encoded_seh.bin", "sandbox", explore=False)
        self.assertNotIn("calc.exe", procs(base))
        f = build(sample("encoded_seh.bin"), name="e", preset="sandbox", explore=False,
                  patches=[(948, {"force_branch": True}), (956, {"force_branch": True})])[0]
        self.assertIn("calc.exe", procs(f))
        self.assertTrue(f["steps"][948].get("forced"))

    def test_suggested_memory_patches_defeat_debugger_checks(self):
        # the analyst loop: apply the solver's patch, rerun, the next check shows up, patch it too
        t = traced("stager_hash.bin", "debugged")
        self.assertNotIn("calc.exe", procs(t))
        patches, used = [], set()
        for _ in range(4):
            new = [(c["solve"]["patch"]["step"], c["solve"]["patch"]["patch"]) for c in t["analysis"]["checks"]
                   if c.get("kind") == "anti-debug" and (c.get("solve") or {}).get("patch")
                   and c["site"] not in used and not used.add(c["site"])]
            if not new or "calc.exe" in procs(t):
                break
            patches += new
            t = build(sample("stager_hash.bin"), name="s", preset="debugged", explore=False, patches=patches)[0]
        self.assertEqual(len(patches), 2)          # BeingDebugged, then NtGlobalFlag
        self.assertTrue(all("mem" in p for _, p in patches))
        self.assertIn("calc.exe", procs(t))

    def test_register_patch_via_cli(self):
        d = tempfile.mkdtemp()
        try:
            out = os.path.join(d, "t.json")
            t = run_main([os.path.join(SAMPLES, "encoded_seh.bin"), "-o", out, "--preset", "sandbox",
                          "--patch", "948:force", "--patch", "956:force", "--no-explore"])
            self.assertIn("calc.exe", procs(t))
            self.assertEqual(len(t["meta"]["patches"]), 2)
        finally:
            shutil.rmtree(d)


# ================================================================== analysis

class TestAnalysis(unittest.TestCase):
    def test_encoded_seh_sandbox(self):
        a = traced("encoded_seh.bin", "sandbox")["analysis"]
        techs = {f.get("attack") for f in a["findings"]}
        self.assertTrue({"T1622", "T1497.001", "T1027.007", "T1027", "T1140"} <= techs)
        labels = [c["label"] or "" for c in a["checks"]]
        self.assertTrue(any("CPUID hypervisor" in l for l in labels))
        # the RDTSC check is behind the CPUID check, so only the explorer reaches it
        nested = [c["label"] for n in a["paths"] for c in n.get("children", [])]
        self.assertTrue(any("RDTSC" in l for l in nested))
        self.assertTrue(any("XOR decode loop (key 0x5A)" == l["label"] for l in a["loops"]))
        self.assertIn("calc.exe", [d["string"] for d in a["strings"]["decoded"]])
        # explorer: forcing the CPUID check and then the RDTSC check starts calc
        found = []

        def walk(ns):
            for n in ns:
                if any("calc.exe" in e for e in n.get("new_effects") or []):
                    found.append(n["path"])
                walk(n.get("children", []))
        walk(a["paths"])
        self.assertIn([948, 956], found)
        self.assertIn("start calc.exe", a["summary"])
        self.assertGreaterEqual(a["score"]["value"], 7)

    def test_persistence_and_iocs(self):
        a = traced("persist_drop.bin")["analysis"]
        self.assertIn("T1547.001", {f.get("attack") for f in a["findings"]})
        regs = [i["value"] for i in a["iocs"] if i["type"] == "registry_value"]
        self.assertTrue(any("SvcUpdate" in r for r in regs))
        self.assertFalse(any("OneDrive" in r for r in regs))   # pre-existing value, not the sample's
        self.assertTrue(any(i["type"] == "sha256" for i in a["iocs"]))

    def test_network_iocs(self):
        a = traced("reverse_connect.bin")["analysis"]
        vals = {(i["type"], i["value"]) for i in a["iocs"]}
        self.assertIn(("ip_port", "10.10.10.5:4444"), vals)
        self.assertIn(("mutex", "Global\\stx_beacon_01"), vals)

    def test_yara_and_sigma_drafts_are_well_formed(self):
        for name in ("persist_drop.bin", "encoded_seh.bin", "stager_hash.bin"):
            a = traced(name)["analysis"]
            y = a["yara"]
            self.assertTrue(y.startswith("rule shelltrace_"))
            self.assertEqual(y.count("{"), y.count("}"))
            names = [ln.split("=")[0].strip() for ln in y.splitlines() if ln.strip().startswith("$")]
            self.assertEqual(len(names), len(set(names)), name)
            self.assertIn("condition:", y)
        sig = traced("persist_drop.bin")["analysis"]["sigma"]
        self.assertTrue(sig and all("logsource:" in s and "detection:" in s for s in sig))

    def test_graphs(self):
        g = traced("encoded_seh.bin", "sandbox")["analysis"]["graph"]
        kinds = [n["kind"] for n in g["story"]["nodes"]]
        for k in ("entry", "loop", "stage", "check", "ghost", "end"):
            self.assertIn(k, kinds)
        ids = {n["id"] for n in g["cfg"]["nodes"]}
        self.assertTrue(all(e["from"] in ids and e["to"] in ids for e in g["cfg"]["edges"]))
        # every conditional branch ends its basic block
        for n in g["cfg"]["nodes"]:
            texts = [l[1] for l in n.get("lines", [])[:-1]]
            self.assertFalse(any(t.split()[0] in ("je", "jne", "jb", "jecxz") for t in texts if t), n["id"])

    def test_confidence_marks_unmodeled_results(self):
        # a branch on the return value of an API the emulator does not model
        sys.path.insert(0, SAMPLES)
        import build as sb
        src = os.path.join(SAMPLES, "_conf_test.asm")
        with open(src, "w") as f:
            f.write("""bits 32
start:
    mov ebp, esp
    sub esp, 0x20
    push HASH_LOADLIBRARYA
    call find_api
    mov [ebp-4], eax
    push HASH_GETPROCADDRESS
    call find_api
    mov [ebp-8], eax
    call .k
    db "kernel32.dll", 0
.k: call [ebp-4]
    call .n
    db "GetNumaHighestNodeNumber", 0
.n: push eax
    call [ebp-8]
    push 0
    call eax
    test eax, eax
    jz .zero
    nop
.zero:
    push HASH_EXITPROCESS
    call find_api
    push 0
    call eax
%include "inc/resolve.inc"
""")
        try:
            code = sb.nasm("_conf_test.asm", {k: "0x%08X" % v for k, v in sb.HASHES.items()})
        finally:
            os.remove(src)
        t = build(code, name="conf", explore=False)[0]
        k = next(i for i, s in enumerate(t["steps"]) if s.get("api") and s["api"]["name"] == "GetNumaHighestNodeNumber")
        self.assertFalse(t["steps"][k]["api"]["modeled"])
        self.assertEqual(t["steps"][k + 1]["text"], "test eax,eax")
        self.assertEqual(t["steps"][k + 2]["cf"], 0.4)                      # branch decided by a faked value
        self.assertIn("unmodeled", t["steps"][k + 2]["cfr"])
        # not modelled, but its real argument size comes from Wine's export specs,
        # so the stack stays exact and later, unrelated steps are not marked down
        self.assertTrue(t["steps"][k]["api"]["argc_known"])
        c = t["analysis"]["confidence"]
        self.assertGreater(c["low_confidence_steps"], 0)
        self.assertIn("GetNumaHighestNodeNumber", " ".join(c["unmodeled_apis"]))

    def test_signature_library_json(self):
        from engine.analysis.signatures import load_json_signatures
        sigs = load_json_signatures()
        self.assertGreaterEqual(len(sigs), 8)
        self.assertTrue(all("id" in s and "match" in s for s in sigs))


# ================================================================== outputs

class TestOutputs(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.d)

    def test_reports_artifacts_and_follow(self):
        out = os.path.join(self.d, "t.json")
        t = run_main([os.path.join(SAMPLES, "b64_stager.bin"), "-o", out, "--no-explore",
                      "--report", os.path.join(self.d, "r.html"), "--pdf", os.path.join(self.d, "r.pdf"),
                      "--yara", os.path.join(self.d, "r.yar"), "--sigma", os.path.join(self.d, "r.yml"),
                      "--artifacts", os.path.join(self.d, "art")])
        with open(os.path.join(self.d, "r.pdf"), "rb") as f:
            self.assertEqual(f.read(4), b"%PDF")
        with open(os.path.join(self.d, "r.html")) as f:
            html = f.read()
        self.assertIn("Risk", html)
        self.assertIn("calc.exe", html)
        self.assertNotIn("http://", html.replace("http://www.w3.org", ""))
        arts = os.listdir(os.path.join(self.d, "art"))
        self.assertTrue(any(a.startswith("stage_1") for a in arts))
        stage = open(os.path.join(self.d, "art", [a for a in arts if a.startswith("stage_1")][0]), "rb").read()
        self.assertTrue(stage.startswith(sample("stager_hash.bin")))
        self.assertTrue(t["artifacts"])

    def test_export_html_is_self_contained(self):
        from engine.export_html import build as export
        html = export(traced("stager_hash.bin", explore=False))
        self.assertIn("window.EMBEDDED_TRACE", html)
        self.assertNotIn('src="app.js"', html)
        self.assertNotIn("fonts.googleapis", html)
        self.assertNotIn("</script>\n<script>\n\n</script>", html)

    def test_ida_annotations(self):
        from engine.analysis.ida import annotations
        n = annotations(traced("persist_drop.bin"))
        self.assertIn("0x00A00035", n["comments"])
        self.assertIn("LoadLibraryA", n["comments"]["0x00A00035"])
        self.assertIn("resolve_api_by_hash", n["names"].values())
        self.assertTrue(all(isinstance(v, int) for v in n["colors"].values()))
        # the IDA-side script parses this format without IDA present
        sys.path.insert(0, os.path.join(ROOT, "ida_bridge"))
        import import_to_ida
        p = os.path.join(self.d, "n.json")
        with open(p, "w") as f:
            json.dump(n, f)
        self.assertEqual(import_to_ida.load(p)["names"], n["names"])

    def test_triage_prompt_is_grounded(self):
        from engine.triage import build_prompt, facts
        t = traced("encoded_seh.bin", "sandbox")
        p = build_prompt(t)
        self.assertIn("Use ONLY these facts", p)
        f = facts(t)
        self.assertTrue(any(c["step"] == 948 for c in f["checks"]))
        self.assertTrue(f["path_explorer"])
        json.loads(p.split("FACTS (JSON):\n", 1)[1])

    def test_diff_profiles(self):
        from engine.diff import diff
        d = diff(traced("encoded_seh.bin", explore=False), traced("encoded_seh.bin", "sandbox", explore=False), "ws", "sb")
        self.assertTrue(d["same_sample"])
        self.assertEqual(d["first_divergence"]["step"], 949)
        self.assertIn("CPUID", d["first_divergence"]["check"])
        self.assertIn("process: calc.exe", d["effects"]["only_a"])
        self.assertFalse(d["effects"]["only_b"])

    def test_library(self):
        from engine.library import Library
        lib = Library(os.path.join(self.d, "lib"))
        for n in ("stager_hash.bin", "encoded_seh.bin", "persist_drop.bin", "reverse_connect.bin"):
            lib.add(traced(n), tags=["test"])
        self.assertEqual(len(lib.entries), 4)
        hits = lib.search("calc.exe")
        self.assertEqual({h["entry"]["name"] for h in hits}, {"stager_hash.bin", "encoded_seh.bin"})
        self.assertTrue(lib.search("T1547.001"))
        sim = lib.similar(traced("stager_hash.bin"))
        self.assertEqual(sim[0]["entry"]["name"], "encoded_seh.bin")
        self.assertTrue(all(s["entry"]["name"] != "stager_hash.bin" for s in sim))
        self.assertEqual(lib.get_trace(lib.find(traced("persist_drop.bin")["meta"]["sha256"])["key"])["meta"]["sample"],
                         "persist_drop.bin")
        self.assertTrue(Library(os.path.join(self.d, "lib")).entries)   # persisted

    def test_batch(self):
        from engine.batch import run_batch
        src = os.path.join(self.d, "in")
        os.makedirs(os.path.join(src, "__pycache__"))
        for n in ("stager_hash.bin", "persist_drop.bin"):
            shutil.copy(os.path.join(SAMPLES, n), src)
        with open(os.path.join(src, "payload.txt"), "w") as f:
            f.write(sample("stager_hash.bin").hex())
        with open(os.path.join(src, "notes.md"), "w") as f:
            f.write("skip me")
        rows = run_batch(src, os.path.join(self.d, "out"), explore=False, jobs=2)
        self.assertEqual(sorted(r["sample"] for r in rows), ["payload.txt", "persist_drop.bin", "stager_hash.bin"])
        self.assertEqual(rows, sorted(rows, key=lambda r: -r["score"]))
        out = os.listdir(os.path.join(self.d, "out"))
        for f in ("results.csv", "results.json", "index.html", "persist_drop.bin.report.html"):
            self.assertIn(f, out)


# ================================================================== server

class TestServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from engine.server import serve
        cls.d = tempfile.mkdtemp()
        os.environ["SHELLTRACE_LIBRARY"] = os.path.join(cls.d, "lib")
        cls.port = free_port()
        cls.httpd = serve(port=cls.port, sessions=os.path.join(cls.d, "sessions"))
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        cls.base = "http://127.0.0.1:%d/" % cls.port

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        shutil.rmtree(cls.d)
        os.environ.pop("SHELLTRACE_LIBRARY", None)

    def get(self, p, raw=False):
        with urllib.request.urlopen(self.base + p) as r:
            data = r.read()
        return data if raw else json.loads(data)

    def post(self, p, body):
        req = urllib.request.Request(self.base + "api/" + p, data=json.dumps(body).encode(),
                                     headers={"content-type": "application/json"})
        with urllib.request.urlopen(req) as r:
            return json.load(r)

    def test_flow(self):
        t = self.post("run", {"sample": "encoded_seh.bin", "preset": "sandbox"})
        sid = t["session"]["id"]
        self.assertNotIn("calc.exe", procs(t))
        # exact memory: the first XOR of the decoder changes 0xA6 -> 0xFC at 0x00A00015
        xor = next(i for i, s in enumerate(t["steps"]) if s["text"].startswith("xor BYTE PTR [ebx]"))
        m = self.get("api/mem?session=%s&step=%d&addr=0x00A00010&len=16" % (sid, xor))
        self.assertEqual(m["changed"], [5])
        self.assertEqual((m["before"][5], m["after"][5]), (0xA6, 0xFC))
        far = self.get("api/mem?session=%s&step=20000&addr=0x7FFDDFC0&len=64" % sid)   # partly unmapped
        self.assertIn(None, far["after"])
        # fork twice -> payload
        f1 = self.post("fork", {"session": sid, "step": 948, "force": True})
        f2 = self.post("fork", {"session": f1["session"]["id"], "step": 956, "force": True})
        self.assertIn("calc.exe", procs(f2))
        self.assertIn("process: calc.exe", f2["fork_diff"]["effects"]["only_b"])
        self.assertEqual(len(f2["session"]["patches"]), 2)
        # memory inside the fork after its patches
        self.assertTrue(self.get("api/mem?session=%s&step=1000&addr=0x00A00000&len=16" % f2["session"]["id"])["executed"])
        # register patch through the API
        f3 = self.post("fork", {"session": sid, "step": 947, "patch": {"reg": "ECX", "value": "0"}})
        self.assertNotEqual(f3["steps"][948]["branch"]["taken"], t["steps"][948]["branch"]["taken"])
        # replay on another profile
        r = self.post("replay", {"session": sid, "preset": "workstation"})
        self.assertIn("calc.exe", procs(r))
        # reports
        self.assertEqual(self.get("api/report?session=%s&fmt=pdf" % sid, raw=True)[:4], b"%PDF")
        self.assertTrue(self.get("api/report?session=%s&fmt=yara" % sid, raw=True).startswith(b"rule "))
        self.assertIn("comments", self.get("api/report?session=%s&fmt=ida" % sid))
        # library
        self.post("library/add", {"session": sid})
        self.post("library/add", {"session": r["session"]["id"]})
        self.assertTrue(self.get("api/library?q=T1622"))
        self.assertTrue(self.get("api/library?similar=" + sid))
        # sessions survive a restart of the store (read back from disk)
        from engine.server import Store
        st2 = Store(os.path.join(self.d, "sessions"))
        self.assertEqual(len(st2.get(sid).trace["steps"]), len(t["steps"]))
        self.assertGreaterEqual(len(self.get("api/sessions")), 5)

    def test_upload_and_errors(self):
        txt = base64.b64encode(sample("stager_hash.bin").hex().encode()).decode()
        t = self.post("run", {"name": "x.txt", "data_b64": txt, "explore": False})
        self.assertEqual(t["meta"]["input"], "hex")
        for bad in ("api/trace?session=../../etc", "api/trace?session=ffffffffffff", "../engine/run.py", "nope.html"):
            with self.assertRaises(urllib.error.HTTPError) as cm:
                self.get(bad, raw=True)
            self.assertEqual(cm.exception.code, 404, bad)
        with self.assertRaises(urllib.error.HTTPError) as cm:
            self.post("run", {"name": "e.bin", "data_b64": ""})
        self.assertEqual(cm.exception.code, 400)
        self.assertIn(b"SHELLTRACE", self.get("", raw=True))


# ================================================================== UI

def _have_playwright():
    try:
        from playwright.sync_api import sync_playwright  # noqa: F401
        return True
    except ImportError:
        return False


@unittest.skipUnless(_have_playwright(), "playwright not installed")
class TestUI(unittest.TestCase):
    def test_static_export_renders_every_tab(self):
        from playwright.sync_api import sync_playwright
        from engine.export_html import build as export
        d = tempfile.mkdtemp()
        try:
            p = os.path.join(d, "case.html")
            with open(p, "w") as f:
                f.write(export(traced("encoded_seh.bin", "sandbox")))
            errs = []
            with sync_playwright() as pw:
                b = pw.chromium.launch()
                pg = b.new_page(viewport={"width": 1400, "height": 900})
                pg.on("pageerror", lambda e: errs.append(str(e)))
                pg.goto("file://" + p)
                pg.wait_for_function("window.ST && ST.S.length > 0")
                pg.evaluate("ST.go(948)")
                self.assertIn("CPUID", pg.inner_text("#checkInfo"))
                pg.select_option("#bpKind", "api")
                pg.fill("#bpA", "ExitProcess")
                pg.click("#bpAdd")
                pg.evaluate("ST.go(0)")
                pg.click("#btnFwdBp")
                self.assertEqual(pg.evaluate("ST.S[ST.cur].api.name"), "ExitProcess")
                pg.evaluate("ST.go(5)")
                self.assertIn("fc", pg.inner_text("#hexView"))
                for tab in ("graph", "paths", "report", "diff", "library", "sessions"):
                    pg.click(".tab[data-tab=%s]" % tab)
                pg.click(".tab[data-tab=graph]")
                pg.click(".segb[data-g=cfg]")
                self.assertGreater(pg.evaluate("document.querySelectorAll('#graphCanvas .gnode').length"), 10)
                self.assertIn("executed", pg.inner_text("#coverage"))
                b.close()
            self.assertEqual(errs, [])
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()
