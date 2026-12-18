"""
Graphs for the Detection Graph view.

story_graph(): the run as a readable chain, like an EDR process tree:
    entry -> checks (with the ghost/untaken side) -> loops (xN) ->
    function calls (collapsed, expandable) -> API calls -> effects
    (processes, files, registry, network, injection) -> end
cfg():         the executed control-flow graph, basic blocks with
    execution counts (loops collapse naturally into cycles), ghost blocks
    from branch previews, and API nodes.
"""

import math

from .index import mnemonic

EFFECT_CATS = {"process": "process", "file": "file", "registry": "registry", "network": "network",
               "injection": "injection", "persistence": "registry"}
NOISY_APIS = {"GetProcAddress", "LoadLibraryA", "LoadLibraryW", "GetLastError", "SetLastError", "lstrlenA",
              "lstrlenW", "CloseHandle", "GetModuleHandleA", "GetModuleHandleW", "lstrcatA", "lstrcpyA"}


def _eff_depth(s):
    d = s.get("d", 0)
    return d - 1 if s.get("api") and d > 0 else d


def _first_unlock(nodes, depth=1):
    for n in nodes:
        if n.get("new_effects"):
            return depth, n["new_effects"]
        d = _first_unlock(n.get("children", []), depth + 1)
        if d:
            return d
    return None


def story_graph(ix, loops, checks, env, explore=None):
    nodes = []
    edges = []
    main = []

    def add(kind, label, steps, **kw):
        n = {"id": "n%d" % len(nodes), "kind": kind, "label": label, "steps": list(steps)}
        n.update(kw)
        nodes.append(n)
        return n

    loops_at = {l["first_step"]: l for l in loops}
    checks_at = {c["step"]: c for c in checks if c.get("kind") and c["kind"] != "resolver"}
    explored = {e["step"]: e for e in (explore or [])}

    entry = add("entry", "entry %s" % (ix.steps[0]["addr"] if ix.n else "?"), [0, 0])
    main.append(entry)
    i = 0
    group = None
    loop_until = -1
    while i < ix.n:
        s = ix.steps[i]
        d = _eff_depth(s)
        if d > 0:
            if group is None:
                target = s["addr"]
                caller = ix.steps[i - 1].get("text", "") if i else ""
                group = {"start": i, "target": target, "label": s.get("label"), "apis": [], "loops": [], "checks": [],
                         "caller": caller}
            if s.get("api") and s["api"].get("kind") == "api":
                group["apis"].append(i)
            if i in loops_at:
                group["loops"].append(loops_at[i])
            if i in checks_at:
                group["checks"].append(checks_at[i])
            i += 1
            continue
        if group is not None:
            main.append(_func_node(add, ix, group, i - 1))
            group = None
        if i in checks_at:
            c = checks_at[i]
            sv = c.get("solve") or {}
            n = add("check", c["label"], [i, i], severity="flag", site=c["site"],
                    detail={"compare": sv.get("compare"), "holds": sv.get("holds"), "flip": sv.get("flip"),
                            "origins": [o["text"] for o in c.get("origins", [])][:4],
                            "taken": ix.steps[i]["branch"]["taken"]})
            main.append(n)
            g = ix.steps[i]["branch"].get("ghost") or []
            ex = explored.get(i)
            glabel = "untaken side"
            if ex:
                glabel = "if forced: " + ex["outcome_short"]
                if not ex.get("new_effects"):
                    deeper = _first_unlock(ex.get("children", []))
                    if deeper:
                        glabel = "if forced (+%d more check%s): %s" % (
                            deeper[0], "s" if deeper[0] > 1 else "", ", ".join(deeper[1][:2]))
            elif c.get("ghost_api"):
                glabel = "leads to " + c["ghost_api"].replace("call ", "")
            elif g:
                gend = ix.steps[i]["branch"].get("ghostEnd") or c.get("ghost_end")
                glabel = "untaken side: " + "; ".join(r.get("text", "") for r in g[:2]) + \
                    ("; …" if len(g) > 2 else "") + (" (then %s)" % gend if gend else "")
            gn = add("ghost", glabel, [i, i], rows=g[:8], explored=ex)
            edges.append({"from": n["id"], "to": gn["id"], "kind": "ghost"})
        elif i in loops_at and i > loop_until:
            l = loops_at[i]
            n = add("loop", l["label"], [l["first_step"], l["last_step"]], count=l["iterations"],
                    detail={"body": l["body"][:12]})
            main.append(n)
            loop_until = l["last_step"]
        elif s.get("api") and s["api"].get("kind") == "api":
            a = s["api"]
            prev = main[-1] if main else None
            if prev and prev["kind"] == "api" and prev.get("api") == a["name"] and a["name"] in NOISY_APIS:
                prev["count"] = prev.get("count", 1) + 1
                prev["steps"][1] = i
                prev["detail"]["calls"].append(a.get("detail"))
            else:
                cat = a.get("category") or "misc"
                n = add("api", a["api"], [i, i], api=a["name"], category=cat,
                        severity="danger" if cat in ("process", "injection", "persistence", "network") else None,
                        detail={"calls": [a.get("detail")], "args": a.get("args", [])[:6]})
                main.append(n)
                for eff in _effects(a, env):
                    en = add("effect", eff["label"], [i, i], effect=eff["kind"], severity="danger")
                    edges.append({"from": n["id"], "to": en["id"], "kind": "effect"})
        else:
            for e in s.get("events", []) or []:
                if e["kind"] == "exception":
                    main.append(add("exception", e.get("name", "exception"), [i, i], severity="flag",
                                    detail={"text": e.get("detail")}))
                elif e["kind"] == "enter_code":
                    main.append(add("stage", "enters %s code" % ("self-decoded" if e.get("self_written") else "runtime-allocated"),
                                    [i, i], severity="flag", detail={"text": e.get("detail")}))
        i += 1
    if group is not None:
        main.append(_func_node(add, ix, group, ix.n - 1))
    stop = ix.t.get("stop") or {}
    main.append(add("end", "end: %s" % stop.get("reason", "?"), [max(ix.n - 1, 0)] * 2,
                    detail={"text": stop.get("detail")}))
    for a, b in zip(main, main[1:]):
        edges.append({"from": a["id"], "to": b["id"], "kind": "flow"})
    for k, n in enumerate(main):
        n["rank"] = k
        n["main"] = True
    return {"nodes": nodes, "edges": edges}


def _func_node(add, ix, g, end):
    loops = g["loops"]
    role = None
    if any(l["kind"] == "hash" for l in loops):
        role = "API resolver (hashing)"
    elif any(l["kind"] == "decode" for l in loops):
        role = "decoder"
    elif any(l["kind"] == "resolver" for l in loops):
        role = "export-table walker"
    name = g["label"] or "sub_%s" % g["target"][2:].lstrip("0").upper()
    result = None
    regs = ix.regs_after(end)
    eax = regs.get("EAX")
    for k in range(end + 1, min(ix.n, end + 12)):
        s = ix.steps[k]
        if s.get("api") and s["addr"] == eax:
            result = s["api"]["api"]
            break
    label = name + (" — " + role if role else "")
    children = []
    for l in loops:
        children.append({"kind": "loop", "label": l["label"], "count": l["iterations"],
                         "steps": [l["first_step"], l["last_step"]]})
    for c in g["checks"]:
        children.append({"kind": "check", "label": c["label"], "steps": [c["step"], c["step"]]})
    for k in g["apis"][:20]:
        children.append({"kind": "api", "label": ix.steps[k]["api"]["api"], "steps": [k, k]})
    children.sort(key=lambda c: c["steps"][0])
    return add("func", label, [g["start"], end], target=g["target"], role=role, children=children,
               detail={"steps": end - g["start"] + 1, "returns": result, "eax": eax})


def _effects(a, env):
    out = []
    cat = a.get("category")
    name = a["name"]
    iocs = {i["type"]: i["value"] for i in (a.get("iocs") or [])}
    if cat == "process" and iocs.get("command_line"):
        out.append({"kind": "process", "label": iocs["command_line"]})
    elif cat in ("network",) and (iocs.get("ip_port") or iocs.get("url") or iocs.get("domain")):
        out.append({"kind": "network", "label": iocs.get("ip_port") or iocs.get("url") or iocs.get("domain")})
    elif cat == "injection" and name in ("WriteProcessMemory", "NtWriteVirtualMemory", "CreateRemoteThread"):
        out.append({"kind": "injection", "label": a.get("detail")})
    elif cat in ("registry", "persistence") and name.startswith("RegSetValue"):
        out.append({"kind": "registry", "label": a.get("detail")})
    elif cat == "file" and name.startswith("CreateFile") and iocs.get("file_path"):
        out.append({"kind": "file", "label": iocs["file_path"]})
    return out


# ----------------------------------------------------------------------
# control-flow graph
# ----------------------------------------------------------------------

def cfg(ix, max_blocks=300):
    edges = {}
    prev = None
    api_names = {}
    for i, s in enumerate(ix.steps):
        if s.get("api"):
            key = "api:" + s["api"]["api"] if s["api"].get("kind") == "api" else None
        elif s.get("bytes"):
            key = s["addr"]
        else:
            key = None
        if key is None:
            prev = None
            continue
        if key.startswith("api:"):
            api_names[key] = s["api"]["api"]
        if prev is not None:
            edges[(prev, key)] = edges.get((prev, key), 0) + 1
        prev = key
    succ = {}
    pred = {}
    for (a, b) in edges:
        succ.setdefault(a, set()).add(b)
        pred.setdefault(b, set()).add(a)
    insn_addrs = set(ix.first_at)
    entry = ix.steps[0]["addr"] if ix.n else None

    def is_api(k):
        return k.startswith("api:")

    # block leaders: entry, join points, targets of APIs, and both sides of
    # every conditional branch (even one that always went the same way)
    branch_sites = set()
    alts = set()
    for i in ix.branch_steps:
        branch_sites.add(ix.steps[i]["addr"])
        alts.add(ix.steps[i]["branch"]["alt"])
    leaders = set()
    for a in insn_addrs:
        ps = pred.get(a, set())
        if a == entry or a in alts or len(ps) != 1:
            leaders.add(a)
            continue
        p0 = next(iter(ps))
        if is_api(p0) or len(succ.get(p0, ())) != 1 or p0 in branch_sites:
            leaders.add(a)
    blocks = {}
    owner = {}
    for lead in leaders:
        cur = lead
        body = []
        while True:
            body.append(cur)
            owner[cur] = lead
            ss = succ.get(cur, set())
            if len(ss) != 1 or cur in branch_sites:
                break
            nxt = next(iter(ss))
            if is_api(nxt) or nxt in leaders or nxt not in insn_addrs:
                break
            cur = nxt
        blocks[lead] = body
    nodes = []
    for lead, body in blocks.items():
        cnt = ix.addr_count.get(lead, 0)
        nodes.append({"id": lead, "kind": "block", "count": cnt, "addr": lead,
                      "lines": [[a, ix.steps[ix.first_at[a]].get("text", "")] for a in body[:14]],
                      "more": max(0, len(body) - 14), "first": ix.first_at[lead]})
    for k, nm in api_names.items():
        nodes.append({"id": k, "kind": "api", "label": nm, "count": sum(c for (a, b), c in edges.items() if b == k)})
    bedges = {}
    for (a, b), c in edges.items():
        fa = owner.get(a, a)
        tb = owner.get(b, b) if not is_api(b) else b
        if fa == tb and a != blocks.get(fa, [None])[-1]:
            continue
        if not is_api(a) and a != blocks.get(fa, [a])[-1]:
            continue
        bedges[(fa, tb)] = bedges.get((fa, tb), 0) + c
    out_edges = [{"from": a, "to": b, "count": c, "kind": "flow"} for (a, b), c in bedges.items()]
    # ghost blocks
    ghost_n = 0
    seen_sites = set()
    for i in ix.branch_steps:
        s = ix.steps[i]
        if s["addr"] in seen_sites:
            continue
        seen_sites.add(s["addr"])
        br = s["branch"]
        alt = br["alt"]
        src = owner.get(s["addr"], s["addr"])
        if alt in insn_addrs:
            if (src, owner.get(alt, alt)) not in bedges:
                out_edges.append({"from": src, "to": owner.get(alt, alt), "kind": "ghost"})
            continue
        rows = br.get("ghost") or []
        if not rows:
            continue
        gid = "ghost:%s" % alt
        if any(n["id"] == gid for n in nodes):
            out_edges.append({"from": src, "to": gid, "kind": "ghost"})
            continue
        ghost_n += 1
        lines = []
        joins = None
        for r in rows:
            if r["addr"] in insn_addrs:
                joins = owner.get(r["addr"], r["addr"])
                break
            lines.append([r["addr"], r["text"]])
        nodes.append({"id": gid, "kind": "ghost", "lines": lines, "addr": alt, "end": br.get("ghostEnd")})
        out_edges.append({"from": src, "to": gid, "kind": "ghost"})
        if joins:
            out_edges.append({"from": gid, "to": joins, "kind": "ghost"})
    truncated = False
    if len(nodes) > max_blocks:
        keep = {n["id"] for n in sorted(nodes, key=lambda n: (n["kind"] != "api", -n.get("count", 0)))[:max_blocks]}
        if entry:
            keep.add(entry)
        nodes = [n for n in nodes if n["id"] in keep]
        out_edges = [e for e in out_edges if e["from"] in keep and e["to"] in keep]
        truncated = True
    _rank(nodes, out_edges, entry)
    mx = max([n.get("count", 0) for n in nodes] + [1])
    for n in nodes:
        n["heat"] = round(math.log1p(n.get("count", 0)) / math.log1p(mx), 3) if n["kind"] == "block" else 0
    return {"nodes": nodes, "edges": out_edges, "truncated": truncated, "entry": entry}


def _rank(nodes, edges, entry):
    ids = [n["id"] for n in nodes]
    adj = {i: [] for i in ids}
    for e in edges:
        if e["from"] in adj and e["to"] in adj:
            adj[e["from"]].append(e["to"])
    # DFS to drop back edges, then longest-path ranks
    state = {}
    order = []
    back = set()
    import sys
    sys.setrecursionlimit(max(10000, len(ids) * 4))

    def dfs(u):
        state[u] = 1
        for v in adj[u]:
            if state.get(v) == 1:
                back.add((u, v))
            elif v not in state:
                dfs(v)
        state[u] = 2
        order.append(u)

    roots = ([entry] if entry in adj else []) + ids
    for r in roots:
        if r not in state:
            dfs(r)
    rank = {i: 0 for i in ids}
    for u in reversed(order):
        for v in adj[u]:
            if (u, v) not in back:
                rank[v] = max(rank[v], rank[u] + 1)
    for e in edges:
        if (e["from"], e["to"]) in back:
            e["back"] = True
    for n in nodes:
        n["rank"] = rank[n["id"]]
