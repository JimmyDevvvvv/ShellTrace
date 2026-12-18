"""
Analysis passes over a trace. analyze() returns everything the report, the
UI's Report/Graph/Paths tabs and the batch/library tools use:

    findings     ATT&CK-mapped behaviours, each with evidence steps
    score        0-10 risk score with the contribution of every finding
    summary      plain-English paragraph
    checks       every branch site: where its value came from, a check
                 label (debugger / VM / timing / ...), solver output
    loops        labelled loops with iteration counts
    iocs         indicators from API args, end state and decoded strings
    strings      strings only present after the sample decoded them
    paths        path explorer tree (forced checks and what happens then)
    graph        story graph + control-flow graph
    yara, sigma  rule drafts
    confidence   what the trace's certainty depends on
"""

from .index import TraceIndex
from .idioms import loops as find_loops, branch_checks
from .signatures import run_all
from .iocs import extract as extract_iocs
from .rules import yara_rule, sigma_rules
from .graph import story_graph, cfg
from .explore import explore as explore_paths

LEVELS = [(8, "critical"), (6, "high"), (3, "medium"), (0.01, "low"), (0, "none")]


def score(findings):
    parts = sorted(({"id": f["id"], "name": f["name"], "attack": f.get("attack"), "points": f["weight"]}
                    for f in findings), key=lambda p: -p["points"])
    total = min(10.0, sum(p["points"] for p in parts))
    level = next(l for t, l in LEVELS if total >= t)
    return {"value": round(total, 1), "level": level, "breakdown": parts,
            "explanation": "sum of the weights of the findings below, capped at 10"}


def _join(items):
    items = [i for i in items if i]
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + " and " + items[-1]


def summary(trace, findings, loops, checks, paths, conf):
    meta = trace.get("meta", {})
    env = trace.get("env") or {}
    by = {f["id"]: f for f in findings}
    out = []
    out.append("%s (%d bytes, %s) ran for %d steps on %s (%s machine) and stopped: %s." % (
        meta.get("sample", "sample"), meta.get("size", 0), meta.get("input", "raw shellcode"),
        len(trace.get("steps", [])), meta.get("os_label", "?"), meta.get("preset", "?"),
        (trace.get("stop") or {}).get("reason", "?")))
    ev = []
    for c in checks:
        if c.get("kind") in ("anti-debug", "anti-vm", "timing", "sandbox", "os-gate") and c["label"] not in ev:
            ev.append(c["label"])
    if ev:
        out.append("It checks its environment first: %s." % _join([e.split(": ", 1)[-1] if ": " in e else e for e in ev[:5]]))
    if "ST-RES-PEB" in by:
        out.append("It finds Windows APIs itself, %s." % by["ST-RES-PEB"]["detail"])
    dec = [l for l in loops if l["kind"] == "decode"]
    if dec or "ST-OBF" in by:
        out.append("It decodes code or data at runtime (%s)%s." % (
            _join([l["label"] for l in dec[:2]]) or "self-modifying code",
            " and then executes what it decoded" if any(e.get("self_written") for e in trace.get("events", [])
                                                          if e["kind"] == "enter_code") else ""))
    acts = []
    for p in env.get("processes", [])[:3]:
        acts.append("starts %s" % (p.get("command_line") or p.get("application")))
    for n in env.get("network", [])[:2]:
        if n.get("remote"):
            acts.append("connects to %s and sends %d bytes" % (n["remote"], n.get("sent_bytes", 0)))
    for f in env.get("files_written", [])[:2]:
        acts.append("writes %s" % f["path"])
    for r in env.get("registry_written", [])[:2]:
        acts.append("sets %s" % r["key"])
    for i in env.get("injections", [])[:2]:
        acts.append("injects into %s (%s)" % (i.get("target"), i["action"]))
    if acts:
        out.append("Then it %s." % _join(acts))
    elif ev:
        out.append("On this machine it did nothing visible after those checks.")
    unlocked = []

    def walk(nodes, chain):
        for n in nodes:
            c2 = chain + [n["label"]]
            if n.get("new_effects"):
                unlocked.append((c2, n["new_effects"]))
            walk(n.get("children", []), c2)
    walk(paths or [], [])
    verbs = (("starts ", "start "), ("writes ", "write "), ("sets ", "set "), ("connects ", "connect to "),
             ("injects ", "inject "))

    def base_form(e):
        for a, b in verbs:
            if e.startswith(a):
                return b + e[len(a):]
        return e
    if unlocked:
        labels, effs = unlocked[0]
        out.append("The path explorer shows what it is gated on: forcing %s makes it %s." % (
            _join([l.split(": ", 1)[-1] for l in labels]), _join([base_form(e) for e in effs[:3]])))
    if conf.get("low_confidence_steps"):
        out.append("%d steps depend on values from APIs the emulator does not model, so read those parts with care." %
                   conf["low_confidence_steps"])
    for c in checks:
        z = c.get("z3") or {}
        if z.get("ok") and z.get("verified"):
            what = "; ".join("%s returning \"%s\"" % (x["buffer"].split("_")[2], x["text"]) for x in z.get("as_text", []))
            out.append("The z3 solver found an input that passes the check at step %d%s (verified by re-running)." % (
                c["step"], (": " + what) if what else ""))
            break
    if trace.get("_joint_note"):
        out.append("The z3 solver also found " + trace["_joint_note"] + ".")
    return " ".join(out)


def confidence(trace):
    steps = trace.get("steps", [])
    low = [i for i, s in enumerate(steps) if "cf" in s]
    reasons = {}
    for i in low:
        reasons[steps[i]["cfr"]] = reasons.get(steps[i]["cfr"], 0) + 1
    env = trace.get("env") or {}
    return {"low_confidence_steps": len(low), "first_low_step": low[0] if low else None,
            "reasons": reasons, "unmodeled_apis": env.get("unmodeled_apis", {}),
            "faked": [x for x in (
                "API return values for unmodeled APIs" if env.get("unmodeled_apis") else None,
                "system calls outside the modelled table return STATUS_INVALID_SYSTEM_SERVICE"
                if any(e["kind"] == "syscall" and not e.get("name") for e in trace.get("events", [])) else None,
            ) if x]}


def _z3_checks(make_runner, trace, chk, limit=4, time_budget=40):
    """Hand the checks the concrete solver could not flip to the z3 concolic solver."""
    try:
        from .concolic import HAVE_Z3, solve_check
    except Exception:
        return
    if not HAVE_Z3 or trace.get("meta", {}).get("arch", "x86") != "x86":
        return        # the concolic lifter models the 32-bit x86 instruction set
    import time as _t
    t0 = _t.time()
    n = 0
    labelled = [c for c in chk if c.get("kind") not in (None, "resolver")
                and (c.get("solve") or {}).get("flip_value") is None]
    # single-shot branches on data (not loop back-edges, not resolver code) that nothing labelled
    unlabelled = [c for c in chk if c.get("kind") is None and c.get("count") == 1 and not c.get("depth")
                  and any(o.get("address") or "ro" in o.get("text", "")[:3] for o in c.get("origins", []))]
    for c in labelled + unlabelled:
        if n >= limit or _t.time() - t0 > time_budget:
            break
        n += 1
        try:
            res = solve_check(make_runner, trace, c["step"], time_limit=20)
        except Exception as e:
            res = {"ok": False, "why": "solver error: %s" % e}
        c["z3"] = res
        if res.get("ok") and c.get("kind") is None:
            apis_used = sorted({x["input"].split("_")[2] for x in res["inputs_changed"]
                                if x["input"].startswith(("buf_", "ret_")) and len(x["input"].split("_")) > 2})
            c["kind"] = "guardrail"
            c["label"] = "environment-keyed check on a value derived from %s" % (", ".join(apis_used) or "the environment")
        if res.get("ok"):
            sv = c.setdefault("solve", {})
            how = "; ".join("%s = %s" % (x["buffer"], x["text"]) for x in res.get("as_text", [])) or \
                "; ".join("%s -> 0x%X" % (x["input"], x["now"]) for x in res["inputs_changed"][:4])
            sv["flip"] = "z3: %s%s" % (how, " (verified by re-running)" if res.get("verified") else "")
            sv["patch_z3"] = res["patches"]
    _z3_joint(make_runner, trace, chk)


def _z3_joint(make_runner, trace, chk, max_targets=6):
    """Beyond per-branch solving: ask z3 for ONE input assignment that flips
    several environment-keyed checks at once (joint solving across the path)."""
    try:
        from .concolic import HAVE_Z3, solve_joint
    except Exception:
        return
    if not HAVE_Z3 or trace.get("meta", {}).get("arch", "x86") != "x86":
        return
    flippable = [c["step"] for c in chk
                 if (c.get("z3") or {}).get("ok") and (c.get("z3") or {}).get("verified")]
    if len(flippable) < 2:
        # fall back: labelled environment-keyed checks on the top-level path
        cand = [c["step"] for c in chk if c.get("kind") and c["kind"] != "resolver" and not c.get("depth")]
        flippable = sorted(set(flippable) | set(cand))
    if len(flippable) < 2:
        return
    res = solve_joint(make_runner, trace, flippable[:max_targets])
    trace.setdefault("analysis_extra", {})["joint_solve"] = res
    if res.get("ok") and res.get("verified"):
        trace["_joint_note"] = ("one set of environment inputs flips %d checks at once "
                                "(verified by re-running)" % len(res["flipped_together"]))


def analyze(trace, sample_bytes=None, make_runner=None, strings=None, do_explore=True, sig_paths=None,
            explore_budget=80000, explore_depth=3, explore_forks=12, explore_time=120, children=None):
    ix = TraceIndex(trace)
    lps = find_loops(ix)
    chk = branch_checks(ix)
    env = trace.get("env")
    ctx = {"ix": ix, "loops": lps, "checks": chk, "env": env, "trace": trace, "children": children or []}
    findings = run_all(ctx, sig_paths)
    findings.sort(key=lambda f: -f["weight"])
    paths = []
    if do_explore and make_runner is not None:
        out_meta = {}
        paths = explore_paths(make_runner, chk, ix, budget_steps=explore_budget, max_depth=explore_depth,
                              max_forks=explore_forks, time_limit=explore_time, report=out_meta)
        explore_stats = out_meta.get("explore")
        _z3_checks(make_runner, trace, chk)
    conf = confidence(trace)
    iocs = extract_iocs(ix, env, strings)
    sc = score(findings)
    meta = trace.get("meta", {})
    yara = yara_rule(sample_bytes, ix, lps, findings, name="shelltrace_" + meta.get("sha256", "")[:12],
                     sha256=meta.get("sha256", "")) if sample_bytes else None
    return {
        "score": sc,
        "findings": findings,
        "summary": summary(trace, findings, lps, chk, paths, conf),
        "explore_stats": explore_stats if do_explore and make_runner is not None else None,
        "checks": chk,
        "loops": lps,
        "iocs": iocs,
        "strings": strings or {"original": [], "decoded": []},
        "paths": paths,
        "graph": {"story": story_graph(ix, lps, chk, env, paths), "cfg": cfg(ix)},
        "yara": yara,
        "sigma": sigma_rules(env, findings),
        "confidence": conf,
        "techniques": sorted({f["attack"] for f in findings if f.get("attack")}),
        "attribution": _attribution(trace, sample_bytes),
        "joint_solve": trace.pop("analysis_extra", {}).get("joint_solve"),
    }


def _attribution(trace, sample_bytes):
    try:
        from ..attribution import attribute
        return attribute(trace, sample_bytes or b"")
    except Exception:
        return []
