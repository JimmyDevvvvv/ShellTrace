"""
Findings: behaviours mapped to MITRE ATT&CK, each tied to the exact steps
that triggered it (so the score is explainable, not a black box).

Two kinds of detectors:
  - Python detectors (below, and from plugins via register_detector)
  - JSON signatures in signatures/*.json: a small, shareable format the
    community can add to without writing code. Matchers:
        {"api": "regex on API name"}
        {"api": "...", "arg": "regex on the formatted arguments"}
        {"note": "regex on step notes"}
        {"event": "kind", "field": "name", "equals": value}
        {"check": "regex on branch-check labels"}
        {"loop": "regex on loop labels"}
        {"env": "files_written|registry_written|network|processes|injections|mutexes",
         "field": "key", "regex": "..."}
    combined with "any": [...] or "all": [...].

    python3 -m engine.analysis.signatures list
    python3 -m engine.analysis.signatures export my_sigs.json
    python3 -m engine.analysis.signatures import someone_elses.json
"""

import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SIG_DIR = os.path.join(os.path.dirname(os.path.dirname(HERE)), "signatures")

DETECTORS = []


def register_detector(fn):
    DETECTORS.append(fn)
    return fn


def finding(fid, name, attack, tactic, weight, evidence, detail):
    return {"id": fid, "name": name, "attack": attack, "tactic": tactic, "weight": weight,
            "evidence": sorted(set(e for e in evidence if e is not None))[:25], "detail": detail}


def _api_steps(ix, *names):
    return ix.apis_named(*names)


# ----------------------------------------------------------------------
# Python detectors
# ----------------------------------------------------------------------

@register_detector
def d_api_resolution(ctx):
    ix = ctx["ix"]
    out = []
    walk = ix.notes_matching(r"PEB\.Ldr|InMemoryOrderModuleList|InInitializationOrderModuleList|InLoadOrderModuleList", 5)
    exp = ix.notes_matching(r"AddressOfNames|DataDirectory\[EXPORT\]", 5)
    hashing = [l for l in ctx["loops"] if l["kind"] == "hash"]
    gpa = _api_steps(ix, "GetProcAddress", "LdrGetProcedureAddress")
    if walk and exp:
        detail = "walks the PEB loader lists and parses export tables itself"
        if hashing:
            detail += "; compares API names by hash (%s)" % hashing[0]["label"]
        out.append(finding("ST-RES-PEB", "Dynamic API resolution (PEB walk + export parsing)", "T1027.007",
                           "Defense Evasion", 1.5, walk[:2] + exp[:2] + [l["first_step"] for l in hashing[:2]], detail))
    if gpa:
        names = sorted({ix.steps[i]["api"]["args"][1]["text"] or "?" for i in gpa
                        if len(ix.steps[i]["api"]["args"]) > 1})
        out.append(finding("ST-RES-GPA", "Dynamic API resolution (GetProcAddress)", "T1027.007", "Defense Evasion",
                           0.5, gpa, "%d lookups: %s" % (len(gpa), ", ".join(names[:12]))))
    return out


@register_detector
def d_obfuscation(ctx):
    ix = ctx["ix"]
    out = []
    dec = [l for l in ctx["loops"] if l["kind"] == "decode"]
    smc = [e for e in ix.events_by_kind.get("enter_code", []) if e.get("self_written")]
    crypto = [i for i in ix.api_steps if ix.steps[i]["api"].get("category") == "crypto"]
    if dec or smc:
        ev = [l["first_step"] for l in dec] + [e["step"] for e in smc]
        bits = []
        if dec:
            bits.append(", ".join("%s (%d iterations)" % (l["label"], l["iterations"]) for l in dec[:3]))
        if smc:
            bits.append("then executes the bytes it decoded")
        out.append(finding("ST-OBF", "Encoded / self-decoding code", "T1027", "Defense Evasion", 1.5, ev,
                           "; ".join(bits)))
    if dec or crypto:
        out.append(finding("ST-DEC", "Deobfuscates data or code at runtime", "T1140", "Defense Evasion", 1,
                           [l["first_step"] for l in dec] + crypto,
                           "; ".join([l["label"] for l in dec[:3]] + [ix.steps[i]["api"]["detail"] for i in crypto[:3]])))
    getpc = ix.events_by_kind.get("getpc", [])
    callpop = ix.notes_matching(r"GetPC: call to the next", 3)
    if getpc or callpop:
        out.append(finding("ST-GETPC", "Position-independent shellcode (GetPC trick)", None, "Execution", 0.5,
                           [e["step"] for e in getpc] + callpop,
                           "fnstenv FPU-IP leak" if getpc else "call/pop of its own address"))
    return out


@register_detector
def d_evasion(ctx):
    ix = ctx["ix"]
    out = []
    checks = ctx["checks"]
    groups = {}
    for c in checks:
        if c["kind"]:
            groups.setdefault(c["kind"], []).append(c)
    dbg_apis = _api_steps(ix, "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
                          "OutputDebugStringW", "NtSetInformationThread", "ZwSetInformationThread")
    dbg_q = [i for i in _api_steps(ix, "NtQueryInformationProcess", "ZwQueryInformationProcess")
             if ix.steps[i]["api"].get("category") == "evasion"]
    int3 = [e["step"] for e in ix.events_by_kind.get("exception", []) if e.get("name") == "EXCEPTION_BREAKPOINT"]
    ad = groups.get("anti-debug", [])
    if ad or dbg_apis or dbg_q or int3:
        out.append(finding("ST-ANTIDBG", "Debugger detection", "T1622", "Defense Evasion", 2,
                           [c["step"] for c in ad] + dbg_apis + dbg_q + int3,
                           "; ".join(sorted({c["label"] for c in ad})) or "debugger-detection APIs"))
    av = groups.get("anti-vm", [])
    probes = [e["step"] for e in ix.events_by_kind.get("vm_probe", [])]
    hv = [e["step"] for e in ix.events_by_kind.get("cpuid", []) if e.get("leaf", 0) >= 0x40000000 and e["leaf"] < 0x40000100]
    if av or probes or hv:
        out.append(finding("ST-ANTIVM", "Virtual machine detection", "T1497.001", "Defense Evasion", 2,
                           [c["step"] for c in av] + probes + hv,
                           "; ".join(sorted({c["label"] for c in av})) or "VM probes"))
    sb = groups.get("sandbox", [])
    if sb:
        out.append(finding("ST-SANDBOX", "Sandbox / environment checks", "T1497.001", "Defense Evasion", 1,
                           [c["step"] for c in sb], "; ".join(sorted({c["label"] for c in sb}))))
    tm = groups.get("timing", [])
    sleeps = [i for i in _api_steps(ix, "Sleep", "SleepEx", "NtDelayExecution", "ZwDelayExecution")
              if any("long sleep" in n for n in ix.steps[i]["api"].get("notes", []))]
    if tm or sleeps:
        bits = sorted({c["label"] for c in tm})
        if sleeps:
            bits.append("long sleep (%s)" % ix.steps[sleeps[0]]["api"]["detail"])
        out.append(finding("ST-TIME", "Time-based evasion", "T1497.003", "Defense Evasion", 1.5,
                           [c["step"] for c in tm] + sleeps, "; ".join(bits)))
    og = groups.get("os-gate", [])
    if og:
        out.append(finding("ST-GATE", "Execution guardrail: OS version gate", "T1480", "Defense Evasion", 0.5,
                           [c["step"] for c in og], "behaviour depends on the Windows version"))
    sc = ix.events_by_kind.get("syscall", [])
    if sc:
        direct = [e for e in sc if e.get("origin", "direct") == "direct"]
        indirect = [e for e in sc if e.get("origin") == "indirect"]
        names = lambda evs: ", ".join(sorted({e.get("name") or "0x%X" % e["number"] for e in evs})[:6])
        if direct:
            out.append(finding("ST-SYSCALL", "Direct system calls (bypass user-mode API hooks)", "T1106", "Defense Evasion",
                               2, [e["step"] for e in direct], "%d direct syscall(s): %s" % (len(direct), names(direct))))
        if indirect:
            out.append(finding("ST-SYSCALL-IND", "Indirect system calls (syscall instruction reused inside ntdll)",
                               "T1106", "Defense Evasion", 2.5, [e["step"] for e in indirect],
                               "%d indirect syscall(s): %s -- the kernel sees a return address inside ntdll"
                               % (len(indirect), names(indirect))))
        tech = {"hells_gate": ("ST-HELLSGATE", "Hell's Gate: syscall numbers read from ntdll stubs"),
                "halos_gate": ("ST-HALOSGATE", "Halo's Gate: syscall numbers taken from neighbouring stubs"),
                "tartarus_gate": ("ST-TARTARUS", "Tartarus' Gate: hook-aware syscall number recovery"),
                "sorted_exports": ("ST-FRESHY", "Syscall numbers from sorted ntdll exports (FreshyCalls / SysWhispers2)"),
                "hardcoded": ("ST-SSN-HARD", "Hard-coded syscall numbers (build-specific, SysWhispers1 style)")}
        for res, (fid, title) in tech.items():
            hit = [e for e in sc if e.get("resolution") == res]
            if hit:
                out.append(finding(fid, title, "T1106", "Defense Evasion", 1.5 if res != "hardcoded" else 1,
                                   [e["step"] for e in hit], "; ".join(sorted({e.get("how", "") for e in hit}))[:400]))
        byp = [e for e in sc if e.get("bypassed_hook")]
        if byp:
            out.append(finding("ST-EDR-BYPASS", "Bypasses (simulated) EDR user-mode hooks", "T1562.001",
                               "Defense Evasion", 2, [e["step"] for e in byp],
                               "hooked functions reached without passing the hook: %s" % names(byp)))
    patches = ix.events_by_kind.get("dll_patch", [])
    if patches:
        for tech, fid, title in (("T1562.006", "ST-ETW", "Patches ETW in memory (event tracing blinded)"),
                                 ("T1562.001", "ST-DLLPATCH", "Patches system DLL code (unhooking / AMSI)")):
            hit = [e for e in patches if e.get("technique") == tech]
            if hit:
                out.append(finding(fid, title, tech, "Defense Evasion", 2, [e["step"] for e in hit],
                                   "; ".join(sorted({e.get("detail", "") for e in hit}))[:400]))
    return out


@register_detector
def d_execution(ctx):
    ix = ctx["ix"]
    env = ctx["env"]
    out = []
    procs = [i for i in ix.api_steps if ix.steps[i]["api"].get("category") == "process"
             and ix.steps[i]["api"]["name"] not in ("ExitProcess", "ExitThread", "RtlExitUserProcess",
                                                    "RtlExitUserThread", "TerminateProcess", "exit", "_exit",
                                                    "NtTerminateProcess", "ResumeThread")]
    spawned = env.get("processes", []) if env else []
    if spawned:
        out.append(finding("ST-EXEC", "Starts a process through a Windows API", "T1106", "Execution", 2,
                           procs, "; ".join(p.get("command_line") or "?" for p in spawned[:5])))
        cmds = " ".join((p.get("command_line") or "").lower() for p in spawned)
        if "powershell" in cmds:
            out.append(finding("ST-PS", "PowerShell", "T1059.001", "Execution", 1, procs, cmds[:200]))
        if "cmd.exe" in cmds or "cmd /c" in cmds:
            out.append(finding("ST-CMD", "Windows command shell", "T1059.003", "Execution", 1, procs, cmds[:200]))
        if any(p.get("io_redirected_to_socket") for p in spawned):
            out.append(finding("ST-SHELL", "Remote shell (process I/O over a socket)", "T1059.003", "Execution", 2.5,
                               procs, "child process stdin/stdout/stderr are a network socket"))
    return out


@register_detector
def d_injection(ctx):
    env = ctx["env"] or {}
    inj = env.get("injections", [])
    out = []
    if not inj:
        return out
    acts = {i["action"] for i in inj}
    steps = [i["step"] for i in inj]
    if "unmap" in acts or "set_context" in acts:
        out.append(finding("ST-HOLLOW", "Process hollowing", "T1055.012", "Defense Evasion", 3, steps,
                           "sequence: " + " -> ".join(i["action"] for i in inj)))
    elif "apc" in acts:
        out.append(finding("ST-APC", "APC injection", "T1055.004", "Defense Evasion", 3, steps,
                           "sequence: " + " -> ".join(i["action"] for i in inj)))
    elif "write" in acts:
        tgt = sorted({str(i.get("target")) for i in inj})
        out.append(finding("ST-INJECT", "Process injection", "T1055", "Defense Evasion", 3, steps,
                           "writes code into %s%s" % (", ".join(tgt), " and starts a remote thread"
                                                     if "remote_thread" in acts else "")))
    return out


@register_detector
def d_dll_load(ctx):
    ix = ctx["ix"]
    out = []
    loads = []
    SYS = {"kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "advapi32.dll", "ws2_32.dll",
           "wininet.dll", "ole32.dll", "oleaut32.dll", "shell32.dll", "shlwapi.dll", "msvcrt.dll",
           "winhttp.dll", "crypt32.dll", "gdi32.dll", "urlmon.dll", "wsock32.dll", "sechost.dll", "rpcrt4.dll"}
    for i in ix.api_steps:
        a = ix.steps[i]["api"]
        if a["name"] in ("LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW"):
            det = (a.get("detail") or "")
            m = re.search(r"loaded ([\w.\-]+\.dll)", det, re.I)
            name = (m.group(1).lower() if m else "")
            # a DLL the sample names explicitly that is not a core system DLL
            if name and name not in SYS and "unknown dll" in det.lower():
                loads.append((i, name))
            elif name and name not in SYS:
                loads.append((i, name))
    # drop the standard resolution set (ws2_32 etc. pulled in by stagers)
    interesting = [(i, n) for i, n in loads if n not in SYS]
    if interesting:
        out.append(finding("ST-DLL-LOAD", "Loads an additional module", "T1129", "Execution", 1.5,
                           [i for i, _ in interesting], "loads " + ", ".join(sorted({n for _, n in interesting}))))
    return out


@register_detector
def d_persistence(ctx):
    ix = ctx["ix"]
    env = ctx["env"] or {}
    out = []
    run = [i for i in ix.api_steps if ix.steps[i]["api"].get("category") == "persistence"
           and ix.steps[i]["api"]["name"].startswith("RegSetValue")]
    if run:
        out.append(finding("ST-RUNKEY", "Registry Run key persistence", "T1547.001", "Persistence", 2.5, run,
                           "; ".join(ix.steps[i]["api"]["detail"] for i in run[:3])))
    svc = _api_steps(ix, "CreateServiceA", "CreateServiceW")
    if svc:
        out.append(finding("ST-SERVICE", "Creates a Windows service", "T1543.003", "Persistence", 2.5, svc,
                           "; ".join(ix.steps[i]["api"]["detail"] for i in svc[:3])))
    svchost = _api_steps(ix, "StartServiceCtrlDispatcherA", "StartServiceCtrlDispatcherW",
                         "RegisterServiceCtrlHandlerA", "RegisterServiceCtrlHandlerExA", "RegisterServiceCtrlHandlerExW")
    if svchost and not svc:
        out.append(finding("ST-SVCHOST", "Runs as a Windows service", "T1543.003", "Persistence", 2, svchost,
                           "registers a service control dispatcher/handler (service payload)"))
    change = _api_steps(ix, "ChangeServiceConfig2A", "ChangeServiceConfig2W", "ChangeServiceConfigA")
    if change:
        out.append(finding("ST-SVC-CONFIG", "Reconfigures a Windows service", "T1543.003", "Persistence", 1.5,
                           change, "modifies an existing service's configuration"))
    startup = [f for f in env.get("files_written", []) if "\\start menu\\programs\\startup\\" in f["path"].lower()]
    if startup:
        out.append(finding("ST-STARTUP", "Startup folder persistence", "T1547.001", "Persistence", 2.5, [],
                           ", ".join(f["path"] for f in startup)))
    return out


@register_detector
def d_network(ctx):
    ix = ctx["ix"]
    env = ctx["env"] or {}
    out = []
    raw = _api_steps(ix, "connect", "WSAConnect", "sendto")
    http = _api_steps(ix, "InternetConnectA", "InternetConnectW", "InternetOpenUrlA", "InternetOpenUrlW",
                      "HttpSendRequestA", "HttpSendRequestW", "WinHttpConnect", "WinHttpSendRequest",
                      "WinHttpOpenRequest", "WinHttpReceiveResponse")
    dl = _api_steps(ix, "URLDownloadToFileA", "URLDownloadToFileW", "InternetReadFile", "WinHttpReadData")
    recv = _api_steps(ix, "recv")
    remotes = sorted({s.get("remote") for s in env.get("network", []) if s.get("remote")})
    if raw:
        out.append(finding("ST-NET-RAW", "Command and control over a raw socket", "T1095", "Command and Control",
                           1.5, raw, "connects to " + ", ".join(remotes[:5])))
    if http:
        out.append(finding("ST-NET-HTTP", "Command and control over HTTP(S)", "T1071.001", "Command and Control",
                           1.5, http, "; ".join(ix.steps[i]["api"]["detail"] for i in http[:3])))
    exec_alloc = [a for a in env.get("allocations", []) if a.get("executed")]
    if dl or (recv and exec_alloc):
        out.append(finding("ST-INGRESS", "Downloads a next stage or tool", "T1105", "Command and Control", 2,
                           dl + recv, "receives data from the network%s" % (
                               " and executes it" if exec_alloc else "")))
    binds = [s for s in env.get("network", []) if s.get("bound")]
    if binds and _api_steps(ix, "listen"):
        out.append(finding("ST-BIND", "Listens for inbound connections (bind shell)", "T1571", "Command and Control",
                           2, _api_steps(ix, "listen", "accept"), "binds " + ", ".join(str(b["bound"]) for b in binds)))
    return out


@register_detector
def d_stages(ctx):
    ix = ctx["ix"]
    env = ctx["env"] or {}
    out = []
    ex = [e for e in ix.events_by_kind.get("enter_code", []) if not e.get("self_written") and "allocated" in e.get("detail", "")]
    if ex:
        rwx = [a for a in env.get("allocations", []) if "RWX" in a.get("prot", []) or "RX" in a.get("prot", [])]
        out.append(finding("ST-STAGE", "Runs code from memory it allocated at runtime", "T1620", "Defense Evasion", 1.5,
                           [e["step"] for e in ex], "%d runtime-allocated region(s) executed%s" % (
                               len(ex), "; executable allocation (%s)" % ", ".join("/".join(a["prot"]) for a in rwx[:3])
                               if rwx else "")))
    return out


@register_detector
def d_discovery(ctx):
    ix = ctx["ix"]
    out = []
    sysinfo = _api_steps(ix, "GetComputerNameA", "GetComputerNameW", "GetComputerNameExA", "GetVersion",
                         "GetVersionExA", "GetVersionExW", "RtlGetVersion", "GetSystemInfo", "GetNativeSystemInfo",
                         "GlobalMemoryStatusEx", "GetDiskFreeSpaceExA", "GetDiskFreeSpaceExW", "IsWow64Process")
    if sysinfo or ix.notes_matching(r"PEB\.OS(Major|Minor|Build)", 1):
        out.append(finding("ST-SYSINFO", "System information discovery", "T1082", "Discovery", 0.5,
                           sysinfo + ix.notes_matching(r"PEB\.OS(Major|Minor|Build)", 3),
                           ", ".join(sorted({ix.steps[i]["api"]["name"] for i in sysinfo})) or "reads OS version from the PEB"))
    procs = _api_steps(ix, "CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "Process32Next",
                       "Process32NextW", "K32EnumProcesses")
    if procs:
        out.append(finding("ST-PROCDISC", "Process discovery", "T1057", "Discovery", 0.5, procs,
                           "enumerates running processes"))
    user = _api_steps(ix, "GetUserNameA", "GetUserNameW")
    if user:
        out.append(finding("ST-USER", "System owner/user discovery", "T1033", "Discovery", 0.5, user, "reads the user name"))
    return out


@register_detector
def d_misc(ctx):
    ix = ctx["ix"]
    env = ctx["env"] or {}
    out = []
    priv = [i for i in ix.api_steps if ix.steps[i]["api"].get("category") == "privilege"]
    if priv:
        txt = " ".join(" ".join(a.get("text") or "" for a in ix.steps[i]["api"].get("args", [])) for i in priv)
        out.append(finding("ST-PRIV", "Access token manipulation", "T1134", "Privilege Escalation",
                           1.5 if "SeDebug" in txt else 0.5, priv,
                           "enables SeDebugPrivilege" if "SeDebug" in txt else "adjusts token privileges"))
    files = [f for f in env.get("files_written", []) if not f.get("deleted")]
    if files:
        out.append(finding("ST-DROP", "Writes files to disk", None, "Execution", 1,
                           [i for i in ix.api_steps if ix.steps[i]["api"]["name"].startswith(("WriteFile", "URLDownload"))],
                           ", ".join(f["path"] for f in files[:4])))
    deleted = [f for f in env.get("files_written", []) if f.get("deleted")]
    if deleted:
        out.append(finding("ST-DEL", "Deletes files", "T1070.004", "Defense Evasion", 1,
                           _api_steps(ix, "DeleteFileA", "DeleteFileW"), ", ".join(f["path"] for f in deleted[:4])))
    if env.get("mutexes"):
        out.append(finding("ST-MUTEX", "Single-instance mutex", None, "Execution", 0.25,
                           _api_steps(ix, "CreateMutexA", "CreateMutexW", "OpenMutexA", "OpenMutexW"),
                           ", ".join(env["mutexes"][:4])))
    return out


# ----------------------------------------------------------------------
# JSON signatures
# ----------------------------------------------------------------------

def load_json_signatures(paths=None):
    files = []
    for p in (paths or [SIG_DIR]):
        if os.path.isdir(p):
            files += sorted(glob.glob(os.path.join(p, "*.json")))
        elif os.path.exists(p):
            files.append(p)
    sigs = []
    for f in files:
        with open(f) as fh:
            data = json.load(fh)
        bundle = None
        if isinstance(data, dict) and "rules" in data:        # versioned community bundle
            bundle = {"name": data.get("name"), "version": data.get("version"), "updated": data.get("updated")}
            items = data["rules"]
        else:
            items = data if isinstance(data, list) else [data]
        for s in items:
            s.setdefault("_file", os.path.basename(f))
            if bundle:
                s.setdefault("status", "vetted")
                s["_bundle"] = bundle
            sigs.append(s)
    return sigs


def _match_rule(rule, ctx):
    ix = ctx["ix"]
    hits = []
    if "api" in rule:
        rx = re.compile(rule["api"])
        arx = re.compile(rule["arg"]) if "arg" in rule else None
        for i in ix.api_steps:
            a = ix.steps[i]["api"]
            if rx.search(a["name"]):
                if arx is None or arx.search(" ".join(str(x.get("text") or x["value"]) for x in a.get("args", []))):
                    hits.append(i)
    elif "note" in rule:
        hits = ix.notes_matching(rule["note"], 25)
    elif "event" in rule:
        for e in ix.events_by_kind.get(rule["event"], []):
            if "field" in rule and e.get(rule["field"]) != rule.get("equals"):
                continue
            hits.append(e["step"])
    elif "check" in rule:
        rx = re.compile(rule["check"])
        hits = [c["step"] for c in ctx["checks"] if c.get("label") and rx.search(c["label"])]
    elif "loop" in rule:
        rx = re.compile(rule["loop"])
        hits = [l["first_step"] for l in ctx["loops"] if rx.search(l["label"])]
    elif "env" in rule:
        rx = re.compile(rule.get("regex", "."))
        for item in (ctx["env"] or {}).get(rule["env"], []):
            v = item.get(rule.get("field"), item) if isinstance(item, dict) else item
            if rx.search(json.dumps(v) if not isinstance(v, str) else v):
                hits.append(item.get("step") if isinstance(item, dict) else None)
                if hits[-1] is None:
                    hits[-1] = -1
    return hits


def run_json_signatures(ctx, sigs, include_candidates=False):
    out = []
    for s in sigs:
        if s.get("status") == "candidate" and not include_candidates:
            continue
        m = s.get("match", {})
        if "all" in m:
            parts = [_match_rule(r, ctx) for r in m["all"]]
            if not all(parts):
                continue
            hits = [h for p in parts for h in p]
        else:
            hits = []
            for r in m.get("any", [m] if m else []):
                hits += _match_rule(r, ctx)
            if not hits:
                continue
        out.append(finding(s["id"], s["name"], s.get("attack"), s.get("tactic", ""), s.get("weight", 1),
                           [h for h in hits if h is not None and h >= 0],
                           s.get("explanation", "") + " (signature %s)" % s.get("_file", "")))
    return out


def run_all(ctx, extra_sig_paths=None, include_candidates=False):
    findings = []
    for d in DETECTORS:
        findings += d(ctx)
    findings += run_json_signatures(ctx, load_json_signatures(extra_sig_paths), include_candidates)
    # one finding per id: keep the first, merge evidence
    merged = {}
    for f in findings:
        if f["id"] in merged:
            merged[f["id"]]["evidence"] = sorted(set(merged[f["id"]]["evidence"] + f["evidence"]))[:25]
        else:
            merged[f["id"]] = f
    return list(merged.values())


def _cli(argv):
    if not argv or argv[0] == "list":
        for s in load_json_signatures():
            print("%-14s %-10s %s  (%s)" % (s["id"], s.get("attack") or "-", s["name"], s["_file"]))
        print("plus %d built-in detectors" % len(DETECTORS))
    elif argv[0] == "export":
        sigs = [{k: v for k, v in s.items() if not k.startswith("_")} for s in load_json_signatures()]
        with open(argv[1], "w") as f:
            json.dump(sigs, f, indent=2)
        print("exported %d signatures to %s" % (len(sigs), argv[1]))
    elif argv[0] == "import":
        sigs = load_json_signatures([argv[1]])
        known = {s["id"] for s in load_json_signatures()}
        new = [{k: v for k, v in s.items() if not k.startswith("_")} for s in sigs if s["id"] not in known]
        dest = os.path.join(SIG_DIR, "imported_" + os.path.basename(argv[1]))
        with open(dest, "w") as f:
            json.dump(new, f, indent=2)
        print("imported %d new signatures into %s (%d skipped as duplicates)" % (len(new), dest, len(sigs) - len(new)))
    else:
        print(__doc__)


if __name__ == "__main__":
    _cli(sys.argv[1:])


@register_detector
def d_injected_children(ctx):
    """Code the sample wrote into another process and started was run in place
    (run.run_injected_inline). Surface it, and credit what it did to the
    parent -- the injected payload is the sample's real second stage."""
    kids = ctx.get("children") or []
    out = []
    for k in kids:
        t = k.get("trace") or {}
        a = t.get("analysis") or {}
        sub = [f for f in a.get("findings", []) if f.get("weight", 0) >= 1]
        where = k.get("target") or "another process"
        detail = "ran the payload written into %s at %s (%d steps): %s" % (
            where, k.get("start", "?"), k.get("steps", 0),
            "; ".join(f["name"] for f in sub[:4]) or "no high-signal behaviour")
        out.append(finding("ST-INJ-RUN", "Executed injected payload in the target", "T1055", "Defense Evasion",
                           3, [], detail))
        for f in sub[:6]:
            out.append(finding("ST-INJ/" + f["id"], "In injected payload: " + f["name"], f.get("attack"),
                               f.get("tactic", "Execution"), min(f["weight"], 2.0), [],
                               (f.get("detail") or "")[:200]))
    return out


@register_detector
def d_kernel_driver(ctx):
    """Kernel driver behaviour (from the KernelEnv): devices/symlinks, dispatch
    routines, notification callbacks and rootkit patterns."""
    env = ctx["env"] or {}
    k = env.get("kernel")
    if not k:
        return []
    ix = ctx["ix"]
    out = []
    out.append(finding("ST-DRIVER", "Kernel-mode driver", "T1014", "Defense Evasion", 1,
                       [], "DriverEntry ran; %d device(s), %d symbolic link(s), %d dispatch routine(s)" % (
                           len(k.get("devices", [])), len(k.get("symlinks", [])), len(k.get("dispatch", {})))))
    if k.get("symlinks"):
        links = [s.get("link") for s in k["symlinks"] if s.get("link")]
        out.append(finding("ST-DRV-SYMLINK", "Exposes a device to user mode", "T1014", "Defense Evasion", 1,
                           [], "symbolic link(s): %s" % ", ".join(links[:4])))
    cbtypes = sorted({c["type"] for c in k.get("callbacks", [])})
    if cbtypes:
        out.append(finding("ST-DRV-CALLBACK", "Registers kernel notification callbacks", "T1547.006",
                           "Persistence", 2.5, [], "callbacks: %s" % ", ".join(cbtypes)))
    seen = set()
    for r in k.get("rootkit", []):
        key = r["technique"]
        if key in seen:
            continue
        seen.add(key)
        out.append(finding("ST-ROOTKIT/" + key, "Rootkit behaviour: " + r["technique"],
                           r.get("attack") or "T1014", "Defense Evasion", 2, [], r["detail"]))
    if k.get("unload"):
        out.append(finding("ST-DRV-UNLOAD", "Has a DriverUnload routine (can be unloaded/reloaded)", "T1014",
                           "Defense Evasion", 0.5, [], "DriverUnload at " + k["unload"]))
    return out
