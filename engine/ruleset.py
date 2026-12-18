"""
The shared, versioned community ruleset (signatures/community.json).

Rules carry provenance (who added it, when), a status (vetted | candidate),
votes, and references. vetted rules run by default; candidate rules run only
when asked (--candidates, or the server's analyst toggle). Importing someone
else's bundle merges by id and bumps the version, so a team can share and
track a single vetted set.

    python3 -m engine.ruleset list
    python3 -m engine.ruleset add new_rule.json --by alice     # adds as candidate
    python3 -m engine.ruleset vet COMM-0001                     # candidate -> vetted (bumps minor)
    python3 -m engine.ruleset vote COMM-0001 up
    python3 -m engine.ruleset import teammate_bundle.json --by bob
    python3 -m engine.ruleset export shared.json
"""
import argparse
import datetime
import json
import os

BUNDLE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "signatures", "community.json")


def load(path=BUNDLE):
    with open(path) as f:
        return json.load(f)


def save(b, path=BUNDLE):
    b["updated"] = datetime.date.today().isoformat()
    with open(path, "w") as f:
        json.dump(b, f, indent=1)


def bump(b, part="patch"):
    major, minor, patch = (int(x) for x in b.get("version", "1.0.0").split("."))
    if part == "minor":
        minor, patch = minor + 1, 0
    elif part == "major":
        major, minor, patch = major + 1, 0, 0
    else:
        patch += 1
    b["version"] = "%d.%d.%d" % (major, minor, patch)
    return b["version"]


def add_rule(b, rule, by="unknown", status="candidate"):
    ids = {r["id"] for r in b["rules"]}
    if rule["id"] in ids:
        raise ValueError("rule id %s already present (use import to merge)" % rule["id"])
    rule.setdefault("status", status)
    rule["contributed_by"] = by
    rule["added"] = datetime.date.today().isoformat()
    rule.setdefault("votes", {"up": 0, "down": 0})
    b["rules"].append(rule)
    bump(b, "minor")
    return rule


def import_bundle(b, other, by="unknown"):
    ids = {r["id"] for r in b["rules"]}
    rules = other["rules"] if isinstance(other, dict) and "rules" in other else other
    added = 0
    for r in rules:
        if r["id"] in ids:
            continue
        r = dict(r)
        r.setdefault("status", "candidate")      # someone else's rules arrive unvetted
        r["contributed_by"] = r.get("contributed_by", by)
        r.setdefault("votes", {"up": 0, "down": 0})
        b["rules"].append(r)
        ids.add(r["id"])
        added += 1
    if added:
        bump(b, "minor")
    return added


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    p = sub.add_parser("add"); p.add_argument("file"); p.add_argument("--by", default="unknown")
    p = sub.add_parser("vet"); p.add_argument("id")
    p = sub.add_parser("unvet"); p.add_argument("id")
    p = sub.add_parser("vote"); p.add_argument("id"); p.add_argument("dir", choices=["up", "down"])
    p = sub.add_parser("remove"); p.add_argument("id")
    p = sub.add_parser("import"); p.add_argument("file"); p.add_argument("--by", default="unknown")
    p = sub.add_parser("export"); p.add_argument("file")
    a = ap.parse_args(argv)
    b = load()
    if a.cmd == "list":
        print("ruleset '%s' v%s (updated %s), %d rules" % (b.get("name"), b.get("version"), b.get("updated"), len(b["rules"])))
        for r in b["rules"]:
            v = r.get("votes", {})
            print("  %-12s %-9s %-9s +%d/-%d  %s" % (r["id"], r.get("status"), r.get("attack") or "-",
                  v.get("up", 0), v.get("down", 0), r["name"]))
        return
    if a.cmd == "add":
        r = add_rule(b, load(a.file) if not isinstance(load(a.file), dict) or "match" in load(a.file) else load(a.file), a.by)
        save(b); print("added %s as candidate; version now %s" % (r["id"], b["version"]))
        return
    if a.cmd in ("vet", "unvet", "vote", "remove"):
        r = next((x for x in b["rules"] if x["id"] == a.id), None)
        if not r:
            print("no such rule %s" % a.id); return
        if a.cmd == "vet":
            r["status"] = "vetted"; bump(b, "minor"); print("%s vetted; version now %s" % (a.id, b["version"]))
        elif a.cmd == "unvet":
            r["status"] = "candidate"; print("%s set back to candidate" % a.id)
        elif a.cmd == "vote":
            r.setdefault("votes", {"up": 0, "down": 0})[a.dir] += 1; print("%s votes: %s" % (a.id, r["votes"]))
        else:
            b["rules"].remove(r); bump(b, "minor"); print("removed %s" % a.id)
        save(b); return
    if a.cmd == "import":
        n = import_bundle(b, load(a.file), a.by)
        save(b); print("imported %d new rules (as candidates); version now %s" % (n, b["version"]))
        return
    if a.cmd == "export":
        save(b, a.file); print("exported ruleset v%s to %s" % (b["version"], a.file))


if __name__ == "__main__":
    main()
