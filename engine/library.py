"""
Local sample library: keep analysed traces, search them, find look-alikes.

    python3 -m engine.library add web/trace.json [--tag campaign-x]
    python3 -m engine.library list
    python3 -m engine.library search calc.exe          # name, technique, IOC, API, tag, string
    python3 -m engine.library similar web/trace.json   # or a sha256 already in the library
    python3 -m engine.library remove <sha256>

Library folder: ./library (or SHELLTRACE_LIBRARY). Traces are stored gzipped.
"""

import argparse
import datetime
import gzip
import json
import os

from .features import api_sequence, effects, features, jaccard


def lib_dir(path=None):
    d = path or os.environ.get("SHELLTRACE_LIBRARY") or os.path.join(os.getcwd(), "library")
    os.makedirs(d, exist_ok=True)
    return d


class Library:
    def __init__(self, path=None):
        self.dir = lib_dir(path)
        self.index_path = os.path.join(self.dir, "index.json")
        self.entries = {}
        if os.path.exists(self.index_path):
            with open(self.index_path) as f:
                self.entries = {e["key"]: e for e in json.load(f)}

    def save(self):
        with open(self.index_path, "w") as f:
            json.dump(sorted(self.entries.values(), key=lambda e: e["added"]), f, indent=1)

    @staticmethod
    def key_of(trace):
        m = trace["meta"]
        return "%s_%s_%s" % (m.get("sha256", "")[:16], m.get("profile", "?"), m.get("preset", "?"))

    def add(self, trace, tags=()):
        a = trace.get("analysis") or {}
        m = trace["meta"]
        key = self.key_of(trace)
        fn = key + ".json.gz"
        with gzip.open(os.path.join(self.dir, fn), "wt") as f:
            json.dump(trace, f, separators=(",", ":"))
        e = {
            "key": key, "file": fn, "sha256": m.get("sha256"), "name": m.get("sample"), "size": m.get("size"),
            "profile": m.get("os_label"), "preset": m.get("preset"),
            "added": datetime.datetime.now().isoformat(timespec="seconds"),
            "score": a.get("score", {}).get("value"), "level": a.get("score", {}).get("level"),
            "summary": a.get("summary"), "techniques": sorted(set(f.get("attack") or f["id"] for f in a.get("findings", []))),
            "findings": [f["name"] for f in a.get("findings", [])],
            "apis": list(dict.fromkeys(api_sequence(trace))), "effects": effects(trace),
            "iocs": [i["value"] for i in a.get("iocs", [])],
            "strings": [d["string"] for d in (a.get("strings") or {}).get("decoded", [])][:50],
            "checks": [c["label"] for c in a.get("checks", []) if c.get("kind") and c["kind"] != "resolver"],
            "features": sorted(features(trace)),
            "tags": sorted(set(tags) | set(self.entries.get(key, {}).get("tags", []))),
        }
        self.entries[key] = e
        self.save()
        return e

    def get_trace(self, key):
        e = self.entries[key]
        with gzip.open(os.path.join(self.dir, e["file"]), "rt") as f:
            return json.load(f)

    def find(self, key_or_sha):
        if key_or_sha in self.entries:
            return self.entries[key_or_sha]
        for e in self.entries.values():
            if e["sha256"] and e["sha256"].startswith(key_or_sha.lower()):
                return e
        return None

    def remove(self, key_or_sha):
        e = self.find(key_or_sha)
        if not e:
            return False
        try:
            os.remove(os.path.join(self.dir, e["file"]))
        except OSError:
            pass
        del self.entries[e["key"]]
        self.save()
        return True

    def search(self, query):
        q = query.lower()
        hits = []
        for e in self.entries.values():
            fields = {"name": [e["name"] or ""], "sha256": [e["sha256"] or ""], "technique": e["techniques"],
                      "finding": e["findings"], "api": e["apis"], "ioc": e["iocs"], "string": e["strings"],
                      "effect": e["effects"], "check": e["checks"], "tag": e["tags"]}
            where = [k for k, vals in fields.items() if any(q in (v or "").lower() for v in vals)]
            if where:
                hits.append({"entry": public(e), "matched": where})
        return hits

    def similar(self, trace_or_key, top=10):
        if isinstance(trace_or_key, dict):
            fs, own = features(trace_or_key), self.key_of(trace_or_key)
        else:
            e = self.find(trace_or_key)
            if not e:
                return []
            fs, own = set(e["features"]), e["key"]
        out = []
        for e in self.entries.values():
            if e["key"] == own:
                continue
            ef = set(e["features"])
            s = jaccard(fs, ef)
            shared = sorted(x for x in fs & ef if not x.startswith("bi:"))
            out.append({"entry": public(e), "similarity": round(s, 3), "shared": shared[:12]})
        out.sort(key=lambda x: -x["similarity"])
        return out[:top]


def public(e):
    return {k: v for k, v in e.items() if k != "features"}


def main(argv=None):
    ap = argparse.ArgumentParser(description="ShellTrace sample library")
    ap.add_argument("--library", default=None)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("add"); p.add_argument("traces", nargs="+"); p.add_argument("--tag", action="append", default=[])
    sub.add_parser("list")
    p = sub.add_parser("search"); p.add_argument("query")
    p = sub.add_parser("similar"); p.add_argument("what"); p.add_argument("--top", type=int, default=10)
    p = sub.add_parser("remove"); p.add_argument("key")
    a = ap.parse_args(argv)
    lib = Library(a.library)
    if a.cmd == "add":
        for t in a.traces:
            with open(t) as f:
                e = lib.add(json.load(f), a.tag)
            print("added %s (%s, score %s)" % (e["name"], e["key"], e["score"]))
    elif a.cmd == "list":
        for e in sorted(lib.entries.values(), key=lambda e: -(e["score"] or 0)):
            print("%-5s %-28s %-24s %s" % (e["score"], e["name"], e["preset"], ", ".join(e["techniques"])))
    elif a.cmd == "search":
        for h in lib.search(a.query):
            print("%-28s %-12s matched: %s" % (h["entry"]["name"], h["entry"]["preset"], ", ".join(h["matched"])))
    elif a.cmd == "similar":
        if os.path.exists(a.what):
            with open(a.what) as f:
                res = lib.similar(json.load(f), a.top)
        else:
            res = lib.similar(a.what, a.top)
        for r in res:
            print("%5.0f%%  %-28s %-12s shared: %s" % (r["similarity"] * 100, r["entry"]["name"], r["entry"]["preset"],
                                                     ", ".join(r["shared"][:6])))
    elif a.cmd == "remove":
        print("removed" if lib.remove(a.key) else "not found")
    return lib


if __name__ == "__main__":
    main()
