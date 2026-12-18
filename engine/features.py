"""Behaviour features shared by diffing, the sample library and batch mode."""


def api_sequence(trace):
    return [s["api"]["name"] for s in trace["steps"] if s.get("api") and s["api"].get("kind") == "api"]


def effects(trace):
    env = trace.get("env") or {}
    out = []
    for p in env.get("processes", []):
        out.append("process: " + (p.get("command_line") or p.get("application") or "?"))
    for f in env.get("files_written", []):
        out.append("file: " + f["path"])
    for r in env.get("registry_written", []):
        for name, val in r["values"].items():
            out.append("registry: %s\\%s = %s" % (r["key"], name, val))
    for n in env.get("network", []):
        if n.get("remote"):
            out.append("connect: " + n["remote"])
        if n.get("bound"):
            out.append("listen: " + n["bound"])
    for i in env.get("injections", []):
        out.append("injection: %s %s" % (i["action"], i.get("target") or ""))
    for m in env.get("mutexes", []) if isinstance(env.get("mutexes"), list) else []:
        out.append("mutex: %s" % (m if isinstance(m, str) else m.get("name")))
    return out


def features(trace):
    """A set of strings describing behaviour, for Jaccard similarity."""
    a = trace.get("analysis") or {}
    apis = api_sequence(trace)
    f = set("api:" + x for x in apis)
    f |= set("bi:%s>%s" % (x, y) for x, y in zip(apis, apis[1:]))
    f |= set("tech:" + (x.get("attack") or x["id"]) for x in a.get("findings", []))
    f |= set("check:" + c["label"] for c in a.get("checks", []) if c.get("kind") and c["kind"] != "resolver")
    f |= set("loop:" + l["label"] for l in a.get("loops", []))
    f |= set("eff:" + e.split(":")[0] for e in effects(trace))
    return f


def jaccard(a, b):
    if not a and not b:
        return 1.0
    return len(a & b) / float(len(a | b))
