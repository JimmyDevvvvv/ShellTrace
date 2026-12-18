"""
Batch mode: analyse a whole folder, write one trace + report per sample and
a results table (CSV, JSON and an HTML index sorted by risk).

    python3 -m engine.batch samples/ -o batch_out/ [--jobs 2] [--preset sandbox] [--library]
"""

import argparse
import csv
import html
import json
import os
import time
from concurrent.futures import ProcessPoolExecutor

SKIP_EXT = {".asm", ".inc", ".py", ".pyc", ".md", ".json", ".html", ".yar", ".yml", ".csv"}


def _one(args):
    path, out_dir, opts = args
    from .run import build
    from . import report
    from .plugins import load_plugins
    load_plugins(opts.get("plugins") or [])
    name = os.path.basename(path)
    t0 = time.time()
    try:
        with open(path, "rb") as f:
            data = f.read()
        trace, _, _ = build(data, name=name, os_name=opts["os"], preset=opts["preset"], max_steps=opts["max_steps"],
                            explore=opts["explore"], explore_budget=opts["explore_budget"])
    except Exception as e:  # keep going: one broken sample must not stop the batch
        return {"sample": name, "error": "%s: %s" % (type(e).__name__, e)}
    stem = name.replace(" ", "_")
    tpath = os.path.join(out_dir, stem + ".trace.json")
    with open(tpath, "w") as f:
        json.dump(trace, f, separators=(",", ":"))
    rpath = os.path.join(out_dir, stem + ".report.html")
    report.write_html(trace, rpath)
    a = trace["analysis"]
    return {
        "sample": name, "sha256": trace["meta"]["sha256"], "size": trace["meta"]["size"], "input": trace["meta"]["input"],
        "score": a["score"]["value"], "level": a["score"]["level"], "steps": len(trace["steps"]),
        "stop": trace["stop"]["reason"] if trace["stop"] else "", "techniques": " ".join(
            sorted(set(f.get("attack") or f["id"] for f in a["findings"]))),
        "effects": "; ".join(_effects(trace)), "iocs": "; ".join(i["value"] for i in a["iocs"][:10]),
        "summary": a["summary"], "trace": os.path.basename(tpath), "report": os.path.basename(rpath),
        "seconds": round(time.time() - t0, 2),
    }


def _effects(trace):
    from .features import effects
    return effects(trace)


def index_html(rows):
    out = ["""<!DOCTYPE html><html><head><meta charset="utf-8"><title>ShellTrace batch</title><style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;margin:24px;color:#111827}table{border-collapse:collapse;width:100%;font-size:13px}
td,th{border-bottom:1px solid #e5e7eb;padding:6px 8px;text-align:left;vertical-align:top}th{background:#f9fafb}
.critical{color:#b91c1c;font-weight:700}.high{color:#dc2626;font-weight:700}.medium{color:#d97706}.low{color:#2563eb}.none{color:#6b7280}
</style></head><body><h1>ShellTrace batch results</h1><table><tr><th>Score</th><th>Sample</th><th>Techniques</th><th>Effects</th><th>Summary</th><th></th></tr>"""]
    for r in rows:
        if r.get("error"):
            out.append("<tr><td>-</td><td>%s</td><td colspan=4>error: %s</td></tr>" % (html.escape(r["sample"]), html.escape(r["error"])))
            continue
        out.append("<tr><td class='%s'>%s</td><td>%s<br><small>%s</small></td><td>%s</td><td>%s</td><td>%s</td><td><a href='%s'>report</a></td></tr>" % (
            r["level"], r["score"], html.escape(r["sample"]), r["sha256"][:16], html.escape(r["techniques"]),
            html.escape(r["effects"]), html.escape(r["summary"][:400]), html.escape(r["report"])))
    out.append("</table></body></html>")
    return "\n".join(out)


def collect(folder):
    files = []
    for root, dirs, names in os.walk(folder):
        dirs[:] = [d for d in dirs if d != "__pycache__" and not d.startswith(".")]
        for n in sorted(names):
            if os.path.splitext(n)[1].lower() in SKIP_EXT or n.startswith("."):
                continue
            files.append(os.path.join(root, n))
    return files


def run_batch(folder, out_dir, os_name="win10", preset="workstation", jobs=1, explore=True, max_steps=300000,
              explore_budget=40000, plugins=(), add_to_library=False, library_path=None):
    os.makedirs(out_dir, exist_ok=True)
    files = collect(folder) if os.path.isdir(folder) else [folder]
    opts = {"os": os_name, "preset": preset, "explore": explore, "max_steps": max_steps,
            "explore_budget": explore_budget, "plugins": list(plugins)}
    work = [(p, out_dir, opts) for p in files]
    if jobs > 1:
        with ProcessPoolExecutor(jobs) as ex:
            rows = list(ex.map(_one, work))
    else:
        rows = [_one(w) for w in work]
    rows.sort(key=lambda r: -(r.get("score") or -1))
    with open(os.path.join(out_dir, "results.json"), "w") as f:
        json.dump(rows, f, indent=1)
    cols = ["sample", "sha256", "size", "input", "score", "level", "steps", "stop", "techniques", "effects", "iocs",
            "summary", "trace", "report", "seconds", "error"]
    with open(os.path.join(out_dir, "results.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            w.writerow({k: r.get(k, "") for k in cols})
    with open(os.path.join(out_dir, "index.html"), "w") as f:
        f.write(index_html(rows))
    if add_to_library:
        from .library import Library
        lib = Library(library_path)
        for r in rows:
            if not r.get("error"):
                with open(os.path.join(out_dir, r["trace"])) as f:
                    lib.add(json.load(f))
    return rows


def main(argv=None):
    ap = argparse.ArgumentParser(description="Analyse a folder of samples.")
    ap.add_argument("folder")
    ap.add_argument("-o", "--out", default="batch_out")
    ap.add_argument("--os", default="win10", choices=["winxp", "win7", "win10", "win11"])
    ap.add_argument("--preset", default="workstation", choices=["workstation", "sandbox", "debugged"])
    ap.add_argument("--jobs", type=int, default=1)
    ap.add_argument("--no-explore", action="store_true")
    ap.add_argument("--max-steps", type=int, default=300000)
    ap.add_argument("--plugin", action="append", default=[])
    ap.add_argument("--library", action="store_true", help="also add every result to the sample library")
    a = ap.parse_args(argv)
    rows = run_batch(a.folder, a.out, a.os, a.preset, a.jobs, not a.no_explore, a.max_steps, plugins=a.plugin,
                     add_to_library=a.library)
    for r in rows:
        print("%-6s %-28s %s" % (r.get("score", "-"), r["sample"], r.get("error") or r["techniques"]))
    print("-> %s/index.html" % a.out)
    return rows


if __name__ == "__main__":
    main()
