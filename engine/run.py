"""
ShellTrace command line: emulate a sample, analyse it, write the trace
(and optionally a report, rule drafts and artifacts).

    python3 -m engine.run samples/encoded_seh.bin -o web/trace.json
    python3 -m engine.run payload.txt --format auto            # hex/base64/byte arrays
    python3 -m engine.run dropper.exe                          # 32-bit PE
    python3 -m engine.run capture.pcap --stream 0              # carved from a capture
    python3 -m engine.run s.bin --os winxp --preset sandbox
    python3 -m engine.run s.bin --patch 944:force              # fork: take the other side
    python3 -m engine.run s.bin --patch 3:mem=0x7FFDF002:01    # fork: patch memory first
    python3 -m engine.run s.bin --report report.html --pdf report.pdf --artifacts out/
    python3 -m engine.run s.bin --follow                       # also analyse injected payloads
"""

import argparse
import json
import os
import sys

from .runner import Runner, DEFAULT_BASE
from .inputs import load_sample, InputError
from .plugins import load_plugins

__all__ = ["Runner", "main", "build", "parse_patch"]


def write_trace(trace, path):
    """.json, or .json.gz (long runs compress ~15x: repeated text and loop rows)."""
    if path.endswith(".gz"):
        import gzip
        with gzip.open(path, "wt", compresslevel=6) as f:
            json.dump(trace, f, separators=(",", ":"))
    else:
        with open(path, "w") as f:
            json.dump(trace, f, separators=(",", ":"))


def read_trace(path):
    if path.endswith(".gz"):
        import gzip
        with gzip.open(path, "rt") as f:
            return json.load(f)
    with open(path) as f:
        return json.load(f)


def resolve_backend(backend):
    """auto = cross-check every step in Unicorn when it is installed."""
    if backend in (None, "auto"):
        try:
            from .x86.uc_backend import HAVE_UNICORN
        except Exception:
            HAVE_UNICORN = False
        return "verify" if HAVE_UNICORN else "python"
    return backend


def net_from_args(args):
    from .winenv.netsim import load_scenario
    cfg = load_scenario(args.net) or {}
    for spec in args.serve:
        where, _, rest = spec.partition("=")
        fname, _, frame = rest.partition(",")   # frame: len32 | msf_rc4
        host, _, port = where.rpartition(":")
        cfg.setdefault("tcp", []).append({"host": host or "*", "port": "*" if port == "*" else int(port),
                                          "data_file": os.path.abspath(fname), "frame": frame or None})
    for spec in args.http:
        rx, _, fname = spec.rpartition("=")
        cfg.setdefault("http", []).append({"url": rx, "status": 200, "body_file": os.path.abspath(fname)})
    for spec in args.dns:
        name, _, ip = spec.partition("=")
        cfg.setdefault("dns", {})[name] = ip or None
    return cfg or None


def parse_int(s):
    return int(s, 0)


def parse_patch(spec):
    """'STEP:force' | 'STEP:reg=EAX:0x1' | 'STEP:flag=ZF:1' | 'STEP:mem=0xADDR:hexbytes' | 'STEP:eip=0xADDR'"""
    step, _, what = spec.partition(":")
    step = int(step, 0)
    if what == "force":
        return step, {"force_branch": True}
    kind, _, rest = what.partition("=")
    if kind == "reg":
        r, _, v = rest.partition(":")
        return step, {"reg": r, "value": int(v, 0)}
    if kind == "flag":
        f, _, v = rest.partition(":")
        return step, {"flag": f, "value": int(v, 0)}
    if kind == "mem":
        a, _, h = rest.partition(":")
        return step, {"mem": int(a, 0), "hex": h}
    if kind == "eip":
        return step, {"eip": int(rest, 0)}
    raise ValueError("bad --patch %r" % spec)


def apply_patches(runner, patches):
    for step, p in sorted(patches, key=lambda x: x[0]):
        runner.seek(step)
        if runner.done:
            break
        if p.get("force_branch"):
            if not runner.force_other_branch():
                runner.import_notes.append("patch at step %d: not a conditional branch, ignored" % step)
        else:
            runner.apply_patch(p)


def build(data, name="sample.bin", fmt="auto", base=DEFAULT_BASE, entry=None, os_name="win10",
          preset="workstation", overrides=None, max_steps=300000, ghost_depth=8, symbols=None, stream=None,
          patches=(), analysis=True, explore=True, explore_budget=80000, backend="auto", fold=2000, arch="auto",
          explore_depth=3, explore_forks=12, follow_inline=True, _depth=0):
    """Load, emulate (with optional patches) and analyse. Returns (trace, runner_factory, runner)."""
    load_plugins()   # default plugins/ folder + SHELLTRACE_PLUGINS; idempotent
    loaded = load_sample(data, fmt, name=name, entry_rva=entry, stream=stream)
    if symbols:
        base = int(symbols["base"], 16)
        entry = int(symbols.get("entry", symbols["base"]), 16)
    image = loaded.get("image")
    code = loaded.get("code", b"")
    if image is None and entry is not None and entry < base:
        entry = base + entry

    backend = resolve_backend(backend)
    if arch == "auto":
        arch = (image or {}).get("arch", "x86")
    if arch not in ("x86", "x64", "arm64"):
        raise InputError("unknown --arch %r" % arch)

    is_driver = bool(image and image.get("is_driver"))

    def factory(backend=backend):
        if is_driver:
            from .win64.kernel import KernelRunner
            return KernelRunner(code, base=base, entry=None if image else entry, os_name=os_name, preset=preset,
                                overrides=overrides, max_steps=max_steps, ghost_depth=ghost_depth, sample_name=name,
                                image=image, arch="x64", fold=fold)
        if arch != "x86":
            from .win64.runner64 import Runner64
            return Runner64(code, base=base, entry=None if image else entry, os_name=os_name, preset=preset,
                            overrides=overrides, max_steps=max_steps, ghost_depth=ghost_depth, sample_name=name,
                            image=image, arch=arch, fold=fold)
        return Runner(code, base=base, entry=None if image else entry, os_name=os_name, preset=preset,
                      overrides=overrides, max_steps=max_steps, ghost_depth=ghost_depth, symbols=symbols,
                      sample_name=name, image=image, backend=backend, fold=fold)

    r = factory()
    r.import_notes = loaded.get("notes", []) + r.import_notes
    if image is not None:
        r.image["format"] = loaded["format"]
    else:
        r.image = None
    apply_patches(r, patches)
    trace = r.run()
    trace["meta"]["input"] = loaded["format"]
    maps = image["maps"] if image is not None else [(r.base, code, "sample")]
    if sum(len(m[1]) for m in maps) <= 256 * 1024:   # lets the static UI show the original bytes
        trace["image_maps"] = [{"addr": "0x%08X" % a, "hex": bytes(d).hex(), "name": n} for a, d, n in maps]
    if follow_inline and _depth == 0:
        kids = run_injected_inline(r, os_name, preset, max_steps, _depth)
        if kids:
            trace["children"] = kids
    if analysis:
        from .analysis import analyze
        mk = None
        if explore and not patches and not is_driver:                  # what-if forks
            mk = (lambda: factory("python")) if arch == "x86" else factory
        trace["analysis"] = analyze(trace, sample_bytes=code if image is None else image["maps"][0][1],
                                    make_runner=mk, strings=r.final_memory_strings(),
                                    do_explore=bool(mk), explore_budget=explore_budget,
                                    explore_depth=explore_depth, explore_forks=explore_forks,
                                    children=trace.get("children"))
    return trace, factory, r


def run_injected_inline(runner, os_name, preset, max_steps, depth):
    """Run code the sample wrote into another process and then started (a
    remote thread or queued APC) as child traces, right here -- the injected
    bytes are the payload, the remote thread/APC is its entry. This is how the
    sample's effect actually lands, so analysing it in place (rather than only
    with --follow) keeps injection and everything downstream of it visible."""
    env = runner.env
    starts = [int(i["start"], 16) for i in env.injections
              if i.get("action") in ("remote_thread", "apc") and i.get("start")]
    out = []
    arch = getattr(runner, "arch", "x86")
    for k, inj in enumerate(env.injection_payloads):
        a, data = inj["addr"], inj["data"]
        start = next((s for s in starts if a <= s < a + len(data)), None)
        if start is None or not data.strip(b"\x00"):
            continue
        try:
            t, _, cr = build(data, name="%s.child%d" % (runner.sample_name, k), fmt="raw", base=a, entry=start,
                             os_name=os_name, preset=preset, max_steps=min(max_steps, 200000), explore=False,
                             arch=arch, follow_inline=(depth < 1), _depth=depth + 1)
            if hasattr(cr, "close"):
                cr.close()
            out.append({"target": inj.get("target"), "address": "0x%08X" % a, "start": "0x%08X" % start,
                        "steps": len(t["steps"]), "stop": t["stop"], "trace": t,
                        "score": t.get("analysis", {}).get("score", {}).get("value"),
                        "findings": [f["name"] for f in t.get("analysis", {}).get("findings", [])]})
        except Exception:
            continue
    return out


def follow_children(runner, args, parent_name):
    """Analyse code written into other processes (WriteProcessMemory + a
    remote thread starting inside it) as child traces."""
    children = []
    starts = [int(i["start"], 16) for i in runner.env.injections if i["action"] in ("remote_thread", "apc")]
    for k, inj in enumerate(runner.env.injection_payloads):
        a = inj["addr"]
        data = inj["data"]
        start = next((s for s in starts if a <= s < a + len(data)), None)
        if start is None or not data:
            continue
        name = "%s.child%d" % (parent_name, k)
        t, _, _ = build(data, name=name, fmt="raw", base=a, entry=start, os_name=args.os, preset=args.preset,
                        max_steps=args.max_steps, explore=False)
        out = os.path.join(os.path.dirname(os.path.abspath(args.out)), "child_%d.json" % k)
        with open(out, "w") as f:
            json.dump(t, f, separators=(",", ":"))
        children.append({"file": os.path.basename(out), "target": inj["target"], "address": "0x%08X" % a,
                         "start": "0x%08X" % start, "steps": len(t["steps"]),
                         "score": t.get("analysis", {}).get("score", {}).get("value")})
    return children


def main(argv=None):
    ap = argparse.ArgumentParser(description="Emulate 32-bit Windows shellcode/PE and write a ShellTrace trace.")
    ap.add_argument("sample")
    ap.add_argument("-o", "--out", default="web/trace.json")
    ap.add_argument("--format", default="auto", choices=["auto", "raw", "hex", "base64", "array", "pe", "pcap", "office"])
    ap.add_argument("--stream", type=int, default=None, help="pcap: which TCP stream to carve (default: largest)")
    ap.add_argument("--base", type=parse_int, default=DEFAULT_BASE)
    ap.add_argument("--entry", type=parse_int, default=None, help="address/offset (PE: RVA)")
    ap.add_argument("--os", default="win10", choices=["winxp", "win7", "win10", "win11"])
    ap.add_argument("--preset", default="workstation", choices=["workstation", "sandbox", "debugged"])
    ap.add_argument("--network", choices=["sinkhole", "offline"], default=None)
    ap.add_argument("--recv-data", default=None)
    ap.add_argument("--net", default=None, help="simulated network scenario (JSON), see engine/winenv/netsim.py")
    ap.add_argument("--serve", action="append", default=[], metavar="HOST:PORT=FILE[,len32]",
                    help="answer TCP connections to HOST:PORT (HOST may be *) with FILE's bytes")
    ap.add_argument("--http", action="append", default=[], metavar="URL_REGEX=FILE",
                    help="answer matching HTTP(S) requests with FILE as the body")
    ap.add_argument("--dns", action="append", default=[], metavar="NAME=IP", help="DNS answer (NAME may be *)")
    ap.add_argument("--max-steps", type=int, default=1000000)
    ap.add_argument("--ghost-depth", type=int, default=8)
    ap.add_argument("--ida-symbols", default=None)
    ap.add_argument("--plugin", action="append", default=[])
    ap.add_argument("--arch", default="auto", choices=["auto", "x86", "x64", "arm64"],
                    help="raw input is x86 unless told otherwise; PE files say their own")
    ap.add_argument("--fold", type=int, default=2000, metavar="N",
                    help="run loops hotter than N iterations in Unicorn and record them as one step (0 = record everything)")
    ap.add_argument("--no-fold", dest="fold", action="store_const", const=0)
    ap.add_argument("--backend", default="auto", choices=["auto", "python", "verify", "unicorn"],
                    help="python: pure-Python CPU; verify: Python CPU + every step cross-checked in Unicorn "
                         "(default when Unicorn is installed); unicorn: Unicorn executes")
    ap.add_argument("--patch", action="append", default=[], help="fork the run, see module docstring")
    ap.add_argument("--no-analysis", action="store_true")
    ap.add_argument("--no-explore", action="store_true", help="skip the path explorer")
    ap.add_argument("--explore-depth", type=int, default=3, help="how many nested checks the path explorer forces (default 3)")
    ap.add_argument("--explore-forks", type=int, default=12, help="max forks the path explorer runs")
    ap.add_argument("--explore-budget", type=int, default=80000, help="step budget per explorer fork")
    ap.add_argument("--report", default=None, help="write an HTML report")
    ap.add_argument("--pdf", default=None, help="write a PDF report (needs reportlab)")
    ap.add_argument("--yara", default=None, help="write the YARA draft")
    ap.add_argument("--sigma", default=None, help="write the Sigma drafts")
    ap.add_argument("--artifacts", default=None, help="folder for stages, injected payloads, dropped files")
    ap.add_argument("--follow", action="store_true", help="analyse injected payloads as child traces")
    ap.add_argument("--edr-hooks", default=None, metavar="SET",
                    help="install SIMULATED user-mode hooks ('common' or comma-separated Nt* names) so syscall "
                         "bypasses are reported (no real EDR runs)")
    ap.add_argument("--edr-hook-style", default="start", choices=["start", "after-mov"],
                    help="where the simulated hook sits in the stub (after-mov = Tartarus'-Gate case)")
    ap.add_argument("--custody", default=None, metavar="FILE",
                    help="write a signed chain-of-custody manifest over the sample and all outputs")
    ap.add_argument("--sign-key", default=None, help="Ed25519 private key file for --custody (generated if missing)")
    ap.add_argument("--hmac-key", default=None, help="HMAC key for --custody if no Ed25519 key is used")
    args = ap.parse_args(argv)

    load_plugins(args.plugin)
    with open(args.sample, "rb") as f:
        data = f.read()
    symbols = None
    if args.ida_symbols:
        with open(args.ida_symbols) as f:
            symbols = json.load(f)
    overrides = {}
    if args.network:
        overrides["network"] = args.network
    if args.recv_data is not None:
        overrides["recv_data"] = args.recv_data
    net = net_from_args(args)
    if net:
        overrides["net"] = net
    if args.edr_hooks:
        overrides["edr_hooks"] = "common" if args.edr_hooks == "common" else args.edr_hooks.split(",")
        overrides["edr_hook_style"] = args.edr_hook_style
    patches = [parse_patch(p) for p in args.patch]
    try:
        trace, factory, runner = build(data, name=os.path.basename(args.sample), fmt=args.format, base=args.base,
                                       entry=args.entry, os_name=args.os, preset=args.preset, overrides=overrides,
                                       max_steps=args.max_steps, ghost_depth=args.ghost_depth, symbols=symbols,
                                       stream=args.stream, patches=patches, analysis=not args.no_analysis,
                                       explore=not args.no_explore, backend=args.backend, fold=args.fold, arch=args.arch,
                                       explore_depth=args.explore_depth, explore_forks=args.explore_forks,
                                       explore_budget=args.explore_budget)
    except InputError as e:
        print("input error: %s" % e, file=sys.stderr)
        static = getattr(e, "static", None)
        if static:
            xlm = static.get("xlm") or {}
            if xlm:
                print("  XLM / Excel 4.0 macros detected (reported, not emulated):", file=sys.stderr)
                for s in xlm.get("macro_sheets", []):
                    print("    macro sheet: %s (%s)" % (s["name"], s["visibility"]), file=sys.stderr)
                if xlm.get("auto_exec"):
                    print("    auto-exec: %s" % ", ".join(xlm["auto_exec"]), file=sys.stderr)
                if xlm.get("suspicious"):
                    print("    dangerous functions: %s" % ", ".join(xlm["suspicious"]), file=sys.stderr)
            for em in static.get("embedded") or []:
                print("    embedded object: %s in %s (%d bytes)" % (em["kind"], em["stream"], em["bytes"]),
                      file=sys.stderr)
        return None
    out_dir = os.path.dirname(os.path.abspath(args.out))
    os.makedirs(out_dir, exist_ok=True)
    if args.artifacts:
        os.makedirs(args.artifacts, exist_ok=True)
        saved = []
        for name, blob, desc in runner.artifacts():
            with open(os.path.join(args.artifacts, name), "wb") as f:
                f.write(blob)
            saved.append({"file": name, "size": len(blob), "description": desc})
        trace["artifacts"] = saved
    if args.follow:
        trace["children"] = follow_children(runner, args, os.path.basename(args.sample))
    write_trace(trace, args.out)
    an = trace.get("analysis")
    if an:
        from . import report
        if args.report:
            report.write_html(trace, args.report)
        if args.pdf:
            report.write_pdf(trace, args.pdf)
        if args.yara and an.get("yara"):
            with open(args.yara, "w") as f:
                f.write(an["yara"] + "\n")
        if args.sigma and an.get("sigma"):
            with open(args.sigma, "w") as f:
                f.write("\n---\n".join(an["sigma"]) + "\n")
    if args.custody:
        from . import custody
        outs = [("trace", args.out)]
        if args.report:
            outs.append(("html_report", args.report))
        if args.pdf:
            outs.append(("pdf_report", args.pdf))
        if args.artifacts:
            for a in trace.get("artifacts", []):
                outs.append(("artifact:" + a["description"], os.path.join(args.artifacts, a["file"])))
        man = custody.build_manifest(trace, data, argv=["engine.run"] + (argv or sys.argv[1:]),
                                     artifacts=outs, case=os.path.basename(args.sample))
        key = args.sign_key
        if key and custody._have_ed25519() and not os.path.exists(key):
            custody.generate_keypair(os.path.splitext(key)[0])
            key = os.path.splitext(key)[0] + ".ed25519"
        custody.sign(man, ed25519_key_path=key if key and os.path.exists(key) else None, hmac_key=args.hmac_key)
        custody.write(man, args.custody)
    st = trace["stats"]
    print("%s: %d steps, %d API calls, %d branches, %d exceptions -> %s (%s)%s"
          % (trace["meta"]["sample"], st["steps"], st["api_calls"], st["branches"], st["exceptions"],
             args.out, trace["stop"]["reason"] if trace["stop"] else "?",
             (" | score %s/10 %s" % (an["score"]["value"], an["score"]["level"])) if an else ""))
    if an and an.get("attribution"):
        top = an["attribution"][0]
        print("  attribution: %s (%s, %.2f)" % (top["family"], top["label"], top["confidence"]))
    return trace


if __name__ == "__main__":
    main()
