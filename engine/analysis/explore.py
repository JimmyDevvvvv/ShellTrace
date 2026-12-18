"""
Path explorer: for each interesting branch site, fork the run at that
branch, force the side it did not take, and run the fork for real (APIs
included) within a budget. Answers "what would this sample have done if
that check had gone the other way?" for every check at once.

Candidates, in order: labelled checks (debugger, VM, timing, sandbox,
OS-version, network results), then other top-level branches whose other
side never executed. Each fork is a light clone of one base run advanced
along the real path, so the history isn't re-executed per fork.
"""

import time

MAX_LIST = 16


def _summarize(f, fork_step):
    steps = f.steps.stored() if hasattr(f.steps, "stored") else f.steps[fork_step:]
    apis = []
    for k, s in enumerate(steps):
        a = s.get("api")
        if a and a.get("kind") == "api":
            apis.append({"step": fork_step + k, "api": a["api"], "detail": a.get("detail")})
    env = f.env.summary()
    stop = f.stop or {}
    effects = []
    for p in env["processes"]:
        effects.append("starts " + (p.get("command_line") or "?"))
    for x in env["files_written"]:
        effects.append("writes " + x["path"])
    for r in env["registry_written"]:
        effects.append("sets " + r["key"])
    for n in env["network"]:
        if n.get("remote"):
            effects.append("connects " + n["remote"])
    for inj in env["injections"]:
        effects.append("injects (%s)" % inj["action"])
    return apis, stop, effects, len(steps)


def _nested_checks(f, fork_step):
    from .index import TraceIndex
    from .idioms import branch_checks
    stored = f.steps.stored() if hasattr(f.steps, "stored") else []
    if not stored:
        return []
    sub = TraceIndex({"steps": stored, "events": []})
    out = []
    for c in branch_checks(sub, max_sites=200):
        if c.get("kind") and c["kind"] != "resolver" and c["step"] > 0:
            c = dict(c)
            c["step"] = fork_step + c["step"]
            out.append(c)
    return out


def _fork(base_at, path_steps, budget_steps):
    """base_at: runner positioned at path_steps[0]. Forces each branch in
    path_steps in turn (seeking between them) and runs to the end.
    Returns (runner, None) or (None, reason) explaining why the fork failed."""
    f = base_at.clone(light=True)
    for k, st in enumerate(path_steps):
        if k:
            f.seek(st)
            if f.done:
                return None, "the run ended before reaching this branch on the forced path"
            if len(f.steps) != st:
                return None, "the forced path diverged before this branch (its site is not reached)"
        if not f.force_other_branch():
            return None, "the other side is unreachable here (the branch always goes one way at this point)"
    f.max_steps = len(f.steps) + budget_steps
    f.run()
    return f, None


def _close(f):
    if f is not None and hasattr(f, "close"):
        try:
            f.close()
        except Exception:
            pass


def explore(make_runner, checks, ix, budget_steps=80000, max_forks=12, time_limit=120.0, max_depth=3,
            report=None):
    t0 = time.time()
    stats = {"forks_run": 0, "max_forks": max_forks, "max_depth": max_depth, "budget_steps": budget_steps,
             "time_limit": time_limit, "stopped_early": None, "unexplored": 0}
    if report is not None:
        report["explore"] = stats
    labelled = [c for c in checks if c.get("kind") and c["kind"] != "resolver"]
    others = [c for c in checks if not c.get("kind") and c.get("depth", 0) == 0 and c["alt"] not in ix.first_at]
    cands = sorted(labelled, key=lambda c: c["step"])[:max_forks]
    if len(cands) < max_forks:
        cands += sorted(others, key=lambda c: c["step"])[:max_forks - len(cands)]
    cands.sort(key=lambda c: c["step"])
    real_effects = set()
    env = ix.t.get("env") or {}
    for p in env.get("processes", []):
        real_effects.add("starts " + (p.get("command_line") or "?"))
    for x in env.get("files_written", []):
        real_effects.add("writes " + x["path"])
    for r in env.get("registry_written", []):
        real_effects.add("sets " + r["key"])
    for n in env.get("network", []):
        if n.get("remote"):
            real_effects.add("connects " + n["remote"])
    base = make_runner()
    out = []
    hard_cap = max_forks * 4
    budget = {"forks": 0}

    def node(c, path, f):
        apis, stop, effects, n = _summarize(f, path[0])
        new_effects = [e for e in effects if e not in real_effects]
        lost = sorted(real_effects - set(effects))
        names = [a["api"].split("!")[-1] for a in apis]
        short = stop.get("reason", "?")
        if names:
            short = " -> ".join(names[:4]) + (" ..." if len(names) > 4 else "") + " -> " + short
        return {"step": c["step"], "site": c["site"], "label": c.get("label") or "branch", "kind": c.get("kind"),
                "forced_to": c["alt"], "path": list(path), "steps": n, "stop": stop, "apis": apis[:MAX_LIST],
                "effects": effects[:MAX_LIST], "new_effects": new_effects[:MAX_LIST], "lost_effects": lost[:MAX_LIST],
                "differs": bool(new_effects or lost), "outcome_short": short, "children": [],
                "unexplored": [], "truncated": stop.get("reason") == "step limit"}

    def mark(rec, nc, reason):
        rec["unexplored"].append({"step": nc["step"], "site": nc.get("site"),
                                  "label": nc.get("label") or "branch", "reason": reason})
        stats["unexplored"] += 1

    def expand(rec, f, depth):
        nested = _nested_checks(f, rec["path"][0])
        if not nested:
            return
        if depth >= max_depth:
            for nc in nested:
                mark(rec, nc, "depth limit (%d) reached" % max_depth)
            return
        for nc in nested:
            if time.time() - t0 > time_limit:
                mark(rec, nc, "time budget exhausted (%ds)" % int(time_limit))
                stats["stopped_early"] = "time"
                continue
            if budget["forks"] >= hard_cap:
                mark(rec, nc, "fork budget exhausted (%d forks)" % hard_cap)
                stats["stopped_early"] = "forks"
                continue
            path = rec["path"] + [nc["step"]]
            g, why = _fork(base, path, budget_steps)
            budget["forks"] += 1
            stats["forks_run"] += 1
            if g is None:
                mark(rec, nc, why)
                continue
            child = node(nc, path, g)
            rec["children"].append(child)
            expand(child, g, depth + 1)
            _close(g)

    skipped = []
    for c in cands:
        if time.time() - t0 > time_limit:
            stats["stopped_early"] = "time"
            skipped.append(c)
            continue
        if budget["forks"] >= hard_cap:
            stats["stopped_early"] = "forks"
            skipped.append(c)
            continue
        base.seek(c["step"])
        if base.done or len(base.steps) != c["step"]:
            continue
        f, why = _fork(base, [c["step"]], budget_steps)
        budget["forks"] += 1
        stats["forks_run"] += 1
        if f is None:
            continue
        rec = node(c, [c["step"]], f)
        out.append(rec)
        if not rec["new_effects"]:
            expand(rec, f, 1)
        _close(f)
    _close(base)
    stats["top_level_candidates"] = len(cands)
    stats["unexplored"] += len(skipped)
    return out
