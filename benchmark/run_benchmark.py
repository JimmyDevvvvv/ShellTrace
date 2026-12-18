"""
Accuracy benchmark for ShellTrace against an independent corpus.

The corpus is real shellcode nobody here wrote: Metasploit's x86 and x64
payloads (assembled from their sources), the SkyLined/Ferrie calc
shellcodes, and a Donut loader. Ground truth (benchmark/ground_truth.py)
comes from what each payload is known to do, not from ShellTrace.

For each sample we run ShellTrace, map its findings to the coarse
capability classes in the ground truth, and compare. A capability counts as
detected if the straight run shows it OR the path explorer reaches it when a
gate is forced (reported separately as "after forcing"). Benign blobs
measure false positives.

    python3 benchmark/run_benchmark.py --corpus benchmark/corpus --benign benchmark/benign \\
        -o benchmark/results.json --report benchmark/report.md

Needs the staging payloads present (stage_shell.bin, single_exec.bin) in the
corpus to drive the stagers; they are part of the same corpus.
"""

import argparse
import json
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine.run import build                      # noqa: E402
from benchmark import ground_truth as GT          # noqa: E402

RISK_THRESHOLD = 5          # risk >= this is "flagged malicious" for the FP/FN study


def caps_from_analysis(a):
    techs = {f.get("attack") for f in a.get("findings", []) if f.get("attack")}
    caps = set()
    for cap, ids in GT.CAP_TECHNIQUES.items():
        if techs & ids:
            caps.add(cap)
    # effect-based backstops (a finding may be phrased differently than its ATT&CK id)
    return caps, techs


def caps_from_effects(trace):
    env = trace.get("env") or {}
    caps = set()
    if env.get("processes"):
        caps.add("process_exec")
        if any("cmd" in (p.get("command_line") or "") for p in env["processes"]):
            caps.add("shell")
    if env.get("network"):
        caps.add("network")
    if env.get("files_written"):
        caps.add("staging")
    if env.get("registry_written"):
        caps.add("persistence")
    if env.get("injections"):
        caps.add("injection")
    if len(trace.get("stages", [])) > 1:
        caps.add("staging")
    for kid in trace.get("children", []):
        caps.add("injection")
        caps |= caps_from_effects(kid.get("trace", {}))     # what the injected payload itself did
    return caps


def explored_caps(a):
    caps = set()

    def walk(ns):
        for n in ns:
            for e in n.get("new_effects", []):
                if "calc" in e or "process" in e or e.startswith("starts"):
                    caps.add("process_exec")
                if "connect" in e:
                    caps.add("network")
                if "inject" in e:
                    caps.add("injection")
                if e.startswith("writes"):
                    caps.add("staging")
                if e.startswith("sets"):
                    caps.add("persistence")
            walk(n.get("children", []))
    walk(a.get("paths") or [])
    return caps


def run_one(path, spec, corpus_dir):
    with open(path, "rb") as f:
        data = f.read()
    if spec.get("append"):
        data += spec["append"]
    overrides = {}
    if spec.get("net"):
        net = json.loads(json.dumps(spec["net"]))     # resolve relative data_file against corpus
        for rule in net.get("tcp", []) + net.get("accept", []) + net.get("http", []):
            for k in ("data_file", "body_file"):
                if rule.get(k) and not os.path.isabs(rule[k]):
                    rule[k] = os.path.join(corpus_dir, rule[k])
        overrides["net"] = net
    t0 = time.time()
    trace = build(data, name=os.path.basename(path), arch=spec.get("arch", "auto"),
                  overrides=overrides or None, explore=True, max_steps=2000000, fold=2000,
                  explore_depth=4)[0]
    a = trace["analysis"]
    straight = caps_from_analysis(a)[0] | caps_from_effects(trace)
    forced = explored_caps(a) - straight
    return {
        "straight": straight, "forced": forced, "seconds": round(time.time() - t0, 1),
        "score": a["score"]["value"], "grade": trace["trust"]["grade"], "stop": trace["stop"]["reason"],
        "techniques": sorted(caps_from_analysis(a)[1]),
    }


def _worker(task):
    """Run one sample in a worker process (so native emulator memory is
    reclaimed when the process is recycled). Returns (name, result-or-error)."""
    name, path, spec, corpus = task
    try:
        return name, run_one(path, spec, corpus)
    except Exception as e:
        return name, {"error": "%s: %s" % (type(e).__name__, e)}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[1])
    ap.add_argument("--corpus", default=os.path.join(HERE, "corpus"))
    ap.add_argument("--benign", default=os.path.join(HERE, "benign"))
    ap.add_argument("-o", "--out", default=os.path.join(HERE, "results.json"))
    ap.add_argument("--report", default=os.path.join(HERE, "report.md"))
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--jobs", type=int, default=2, help="worker processes (each recycled per sample so the "
                    "emulator's native memory is reclaimed); 1 or --inproc runs in this process")
    ap.add_argument("--inproc", action="store_true", help="run every sample in this process (no isolation)")
    a = ap.parse_args(argv)

    stage_x86 = os.path.join(a.corpus, "stage_shell.bin")
    stage_x64 = os.path.join(a.corpus, "x64_stage_shell.bin")
    body = os.path.join(a.corpus, "single_exec.bin")
    body64 = os.path.join(a.corpus, "x64_single_exec.bin")
    gt = GT.build(stage_x86, stage_x64, body, body64)

    rows = []
    agg = {"samples": 0, "cap_tp": 0, "cap_fn": 0, "cap_tp_forced": 0, "ran_to_effect": 0, "flagged": 0,
           "arch": {}}
    present = set(os.listdir(a.corpus))
    items = [(n, s) for n, s in gt.items() if n in present]
    if a.limit:
        items = items[:a.limit]
    tasks = [(name, os.path.join(a.corpus, name), spec, a.corpus) for name, spec in sorted(items)]
    specmap = dict(sorted(items))
    results = []
    if a.inproc or a.jobs <= 1:
        import gc as _gc
        for t in tasks:
            results.append(_worker(t))
            _gc.collect()
    else:
        import concurrent.futures as _cf
        import multiprocessing as _mp
        ctx = _mp.get_context("spawn")
        # recycle each worker after one sample, reclaiming the emulator's native
        # (Unicorn) memory so a long corpus can't exhaust it (py3.11+); on older
        # Python, fall back to a pool without recycling
        try:
            ex = _cf.ProcessPoolExecutor(max_workers=a.jobs, mp_context=ctx, max_tasks_per_child=1)
        except TypeError:
            ex = _cf.ProcessPoolExecutor(max_workers=a.jobs, mp_context=ctx)
        with ex:
            for name, r in ex.map(_worker, tasks):
                results.append((name, r))
    for name, r in results:
        spec = specmap[name]
        if r.get("error"):
            rows.append({"sample": name, "error": r["error"], "expected": sorted(spec["caps"])})
            continue
        exp = spec["caps"]
        got = r["straight"]
        forced = r["forced"]
        tp = exp & got
        tp_forced = (exp & forced) - got
        fn = exp - got - forced
        agg["samples"] += 1
        agg["cap_tp"] += len(tp)
        agg["cap_tp_forced"] += len(tp_forced)
        agg["cap_fn"] += len(fn)
        agg["arch"].setdefault(spec["arch"], [0, 0])
        agg["arch"][spec["arch"]][0] += len(tp | tp_forced)
        agg["arch"][spec["arch"]][1] += len(exp)
        if got & {"process_exec", "network", "injection", "staging", "shell", "service"}:
            agg["ran_to_effect"] += 1
        if r["score"] >= RISK_THRESHOLD:
            agg["flagged"] += 1
        rows.append({"sample": name, "arch": spec["arch"], "note": spec["note"], "expected": sorted(exp),
                     "detected": sorted(got), "after_forcing": sorted(tp_forced), "missed": sorted(fn),
                     "score": r["score"], "grade": r["grade"], "stop": r["stop"], "seconds": r["seconds"],
                     "techniques": r["techniques"]})

    benign_rows = []
    fp = 0
    bpresent = sorted(n for n in os.listdir(a.benign) if n in GT.BENIGN)
    for name in bpresent:
        try:
            trace = build(open(os.path.join(a.benign, name), "rb").read(), name=name, explore=True,
                          max_steps=200000, fold=2000)[0]
            a2 = trace["analysis"]
            flagged = a2["score"]["value"] >= RISK_THRESHOLD
            fp += 1 if flagged else 0
            benign_rows.append({"sample": name, "score": a2["score"]["value"], "flagged": flagged,
                                "findings": [f["name"] for f in a2["findings"]], "stop": trace["stop"]["reason"]})
        except Exception as e:
            benign_rows.append({"sample": name, "error": "%s: %s" % (type(e).__name__, e)})

    total_caps = agg["cap_tp"] + agg["cap_tp_forced"] + agg["cap_fn"]
    summary = {
        "corpus_samples": agg["samples"], "errors": sum(1 for r in rows if r.get("error")),
        "capability_recall_straight": round(agg["cap_tp"] / total_caps, 3) if total_caps else None,
        "capability_recall_with_forcing": round((agg["cap_tp"] + agg["cap_tp_forced"]) / total_caps, 3)
        if total_caps else None,
        "capabilities_total": total_caps, "capabilities_missed": agg["cap_fn"],
        "ran_to_a_malicious_effect": agg["ran_to_effect"],
        "flagged_malicious_at_risk_%d" % RISK_THRESHOLD: agg["flagged"],
        "per_arch_recall": {k: round(v[0] / v[1], 3) if v[1] else None for k, v in agg["arch"].items()},
        "benign_samples": len(benign_rows), "benign_false_positives": fp,
        "false_positive_rate": round(fp / len(benign_rows), 3) if benign_rows else None,
    }
    result = {"summary": summary, "risk_threshold": RISK_THRESHOLD, "malicious": rows, "benign": benign_rows}
    with open(a.out, "w") as f:
        json.dump(result, f, indent=1)
    write_report(result, a.report)
    print(json.dumps(summary, indent=1))
    print("-> %s, %s" % (a.out, a.report))
    return result


def write_report(result, path):
    s = result["summary"]
    L = ["# ShellTrace accuracy benchmark", "",
         "Independent corpus: Metasploit x86/x64 payloads, SkyLined/Ferrie calc shellcodes, a Donut loader. "
         "Ground truth is from what each payload is known to do, not from ShellTrace. "
         "A *capability* (process_exec, network, injection, staging, shell, service, persistence, dll_load, "
         "api_hashing, discovery) counts as detected if the straight run shows it, or *after forcing* if the "
         "path explorer reaches it once a gate is flipped.", "",
         "## Results", "",
         "| metric | value |", "| --- | --- |",
         "| corpus samples | %d (%d errored) |" % (s["corpus_samples"], s["errors"]),
         "| capability recall, straight run | %s |" % _pct(s["capability_recall_straight"]),
         "| capability recall, with path forcing | %s |" % _pct(s["capability_recall_with_forcing"]),
         "| capabilities expected / missed | %d / %d |" % (s["capabilities_total"], s["capabilities_missed"]),
         "| samples reaching a malicious effect | %d / %d |" % (s["ran_to_a_malicious_effect"], s["corpus_samples"]),
         "| flagged malicious (risk ≥ %d) | %d / %d |" % (result["risk_threshold"], s["flagged_malicious_at_risk_5"], s["corpus_samples"]),
         "| benign blobs | %d |" % s["benign_samples"],
         "| benign false positives (risk ≥ %d) | %d (FPR %s) |" % (result["risk_threshold"], s["benign_false_positives"], _pct(s["false_positive_rate"])),
         ""]
    L.append("Per-arch capability recall (with forcing): " +
             ", ".join("%s %s" % (k, _pct(v)) for k, v in s["per_arch_recall"].items()) + "\n")
    L += ["## Misses and why", ""]
    any_miss = False
    for r in result["malicious"]:
        if r.get("error"):
            L.append("- **%s**: error — %s" % (r["sample"], r["error"]))
            any_miss = True
        elif r.get("missed"):
            any_miss = True
            L.append("- **%s** (%s): missed %s (expected %s, detected %s%s)" % (
                r["sample"], r["arch"], ", ".join(r["missed"]), ", ".join(r["expected"]),
                ", ".join(r["detected"]) or "nothing",
                "; after forcing " + ", ".join(r["after_forcing"]) if r["after_forcing"] else ""))
    if not any_miss:
        L.append("None — every expected capability was detected (some only after forcing a gate).")
    L += ["", "## Benign blobs (false-positive study)", "",
          "| blob | risk | flagged | findings |", "| --- | --- | --- | --- |"]
    for b in result["benign"]:
        if b.get("error"):
            L.append("| %s | - | error | %s |" % (b["sample"], b["error"]))
        else:
            L.append("| %s | %s | %s | %s |" % (b["sample"], b["score"], "YES" if b["flagged"] else "no",
                                                ", ".join(b["findings"]) or "—"))
    L += ["", "## Every sample", "",
          "| sample | arch | expected | detected | after forcing | risk | trust | stop |",
          "| --- | --- | --- | --- | --- | --- | --- | --- |"]
    for r in result["malicious"]:
        if r.get("error"):
            continue
        L.append("| %s | %s | %s | %s | %s | %s | %s | %s |" % (
            r["sample"], r["arch"], ", ".join(r["expected"]), ", ".join(r["detected"]) or "—",
            ", ".join(r["after_forcing"]) or "—", r["score"], r["grade"], r["stop"]))
    with open(path, "w") as f:
        f.write("\n".join(L) + "\n")


def _pct(x):
    return "n/a" if x is None else "%.0f%%" % (x * 100)


if __name__ == "__main__":
    main()
