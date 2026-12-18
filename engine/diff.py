"""
Behaviour diff: what changes between two runs.

    python3 -m engine.diff a.json b.json                         # two traces
    python3 -m engine.diff sample.bin --profiles win10:workstation win10:sandbox
    python3 -m engine.diff old.bin new.bin                       # two samples, same profile
"""

import argparse
import difflib
import json
import os

from .features import api_sequence, effects, features, jaccard


def _set_diff(a, b):
    sa, sb = list(dict.fromkeys(a)), list(dict.fromkeys(b))
    return {"only_a": [x for x in sa if x not in sb], "only_b": [x for x in sb if x not in sa],
            "both": [x for x in sa if x in sb]}


def diff(ta, tb, label_a="A", label_b="B"):
    aa, ab = ta.get("analysis") or {}, tb.get("analysis") or {}
    sa, sb = api_sequence(ta), api_sequence(tb)
    ops = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=sa, b=sb, autojunk=False).get_opcodes():
        ops.append({"op": tag, "a": sa[i1:i2], "b": sb[j1:j2]})
    first_div = None
    for i, (x, y) in enumerate(zip(ta["steps"], tb["steps"])):
        if x.get("addr") != y.get("addr"):
            first_div = {"step": i, "a": "%s %s" % (x.get("addr"), x.get("text")),
                         "b": "%s %s" % (y.get("addr"), y.get("text"))}
            break
    if first_div is None and len(ta["steps"]) != len(tb["steps"]):
        n = min(len(ta["steps"]), len(tb["steps"]))
        first_div = {"step": n, "a": "ends" if n == len(ta["steps"]) else ta["steps"][n].get("text"),
                     "b": "ends" if n == len(tb["steps"]) else tb["steps"][n].get("text")}
    if first_div:
        i = first_div["step"] - 1
        prev = ta["steps"][i] if 0 <= i < len(ta["steps"]) else None
        if prev and prev.get("branch"):
            first_div["branch"] = prev["text"]
            ck = next((c for c in aa.get("checks", []) if c["step"] == i), None)
            if ck:
                first_div["check"] = ck["label"]
    fa = [f["name"] for f in aa.get("findings", [])]
    fb = [f["name"] for f in ab.get("findings", [])]
    ma, mb = ta["meta"], tb["meta"]
    res = {
        "a": {"label": label_a, "sample": ma.get("sample"), "sha256": ma.get("sha256"), "profile": ma.get("os_label"),
              "preset": ma.get("preset"), "steps": len(ta["steps"]), "stop": ta.get("stop"),
              "score": aa.get("score", {}).get("value")},
        "b": {"label": label_b, "sample": mb.get("sample"), "sha256": mb.get("sha256"), "profile": mb.get("os_label"),
              "preset": mb.get("preset"), "steps": len(tb["steps"]), "stop": tb.get("stop"),
              "score": ab.get("score", {}).get("value")},
        "same_sample": ma.get("sha256") == mb.get("sha256"),
        "similarity": round(jaccard(features(ta), features(tb)), 3),
        "first_divergence": first_div,
        "effects": _set_diff(effects(ta), effects(tb)),
        "findings": _set_diff(fa, fb),
        "apis": ops,
        "decoded_strings": _set_diff([d["string"] for d in (aa.get("strings") or {}).get("decoded", [])],
                                     [d["string"] for d in (ab.get("strings") or {}).get("decoded", [])]),
    }
    res["headline"] = headline(res)
    return res


def headline(d):
    a, b = d["a"], d["b"]
    e = d["effects"]
    parts = []
    if d["same_sample"]:
        parts.append("Same sample, %s/%s vs %s/%s." % (a["profile"], a["preset"], b["profile"], b["preset"]))
    else:
        parts.append("%s vs %s: %.0f%% behaviour overlap." % (a["sample"], b["sample"], d["similarity"] * 100))
    if d["first_divergence"]:
        fd = d["first_divergence"]
        parts.append("Runs split at step %d%s." % (fd["step"], (" (" + fd["check"] + ")") if fd.get("check") else ""))
    if e["only_a"]:
        parts.append("Only %s: %s." % (a["label"], "; ".join(e["only_a"][:4])))
    if e["only_b"]:
        parts.append("Only %s: %s." % (b["label"], "; ".join(e["only_b"][:4])))
    if not e["only_a"] and not e["only_b"]:
        parts.append("Same visible effects.")
    return " ".join(parts)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Behaviour diff of two traces / samples / profiles.")
    ap.add_argument("inputs", nargs="+")
    ap.add_argument("--profiles", nargs=2, metavar="OS:PRESET", help="one sample, two environments")
    ap.add_argument("-o", "--out", default=None, help="write the diff as JSON")
    a = ap.parse_args(argv)

    def get(path, prof=None):
        if path.endswith((".json", ".json.gz")):
            from .run import read_trace
            return read_trace(path)
        from .run import build
        os_name, preset = (prof or "win10:workstation").split(":")
        with open(path, "rb") as f:
            data = f.read()
        return build(data, name=os.path.basename(path), os_name=os_name, preset=preset, explore=False)[0]
    if a.profiles:
        ta, tb = get(a.inputs[0], a.profiles[0]), get(a.inputs[0], a.profiles[1])
        la, lb = a.profiles
    else:
        if len(a.inputs) != 2:
            ap.error("give two inputs, or one sample with --profiles")
        ta, tb = get(a.inputs[0]), get(a.inputs[1])
        la, lb = os.path.basename(a.inputs[0]), os.path.basename(a.inputs[1])
    d = diff(ta, tb, la, lb)
    if a.out:
        with open(a.out, "w") as f:
            json.dump(d, f, indent=1)
    print(d["headline"])
    for k in ("only_a", "only_b"):
        for e in d["effects"][k]:
            print("  %s %s" % ("-" if k == "only_a" else "+", e))
    return d


if __name__ == "__main__":
    main()
