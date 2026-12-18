"""
LLM-assisted triage. Builds a grounded prompt from the trace (facts only:
findings with step numbers, checks, path-explorer results, IOCs, API
timeline) so a model can write a narrative without inventing behaviour.

    python3 -m engine.triage web/trace.json               # print the prompt
    python3 -m engine.triage web/trace.json --call        # send it (needs ANTHROPIC_API_KEY)

The --call path uses only the standard library. It was NOT exercised while
building ShellTrace (no network in the build environment).
"""

import argparse
import json
import os
import urllib.request

MODEL = "claude-sonnet-5-5"

INSTRUCTIONS = """You are helping a SOC analyst triage a shellcode sample. Below are facts recorded by
an emulator (ShellTrace). Use ONLY these facts. Cite step numbers like [step 948] for every claim.
If something is not in the facts, say it is unknown. Write:
1. What it does (3-5 sentences, plain language).
2. Why it behaves differently on different machines (the environment checks and what they gate).
3. Indicators to hunt for, as a list.
4. Suggested next steps for the analyst (max 4).
5. Anything in the facts that looks inconsistent or low-confidence."""


def facts(trace, max_apis=60):
    a = trace.get("analysis") or {}
    m = trace["meta"]
    out = {
        "sample": {"name": m.get("sample"), "sha256": m.get("sha256"), "size": m.get("size"),
                   "emulated_as": "%s, %s machine" % (m.get("os_label"), m.get("preset"))},
        "stop": trace.get("stop"),
        "score": a.get("score", {}).get("value"),
        "findings": [{"attack": f.get("attack"), "name": f["name"], "detail": f["detail"],
                      "steps": f["evidence"][:6]} for f in a.get("findings", [])],
        "checks": [{"step": c["step"], "what": c["label"],
                    "condition": (c.get("solve") or {}).get("holds"),
                    "to_flip": (c.get("solve") or {}).get("flip")}
                   for c in a.get("checks", []) if c.get("kind") and c["kind"] != "resolver"],
        "loops": [{"step": l["first_step"], "what": l["label"], "iterations": l["iterations"]}
                  for l in a.get("loops", [])],
        "api_calls": [],
        "decoded_strings": [d["string"] for d in (a.get("strings") or {}).get("decoded", [])[:30]],
        "iocs": a.get("iocs", []),
        "low_confidence_steps": (a.get("confidence") or {}).get("low_confidence_steps"),
        "unmodeled_apis": (a.get("confidence") or {}).get("unmodeled_apis"),
    }

    def flat(nodes, chain=()):
        for n in nodes:
            c = chain + (n["label"],)
            yield {"forced": list(c), "result": n["outcome_short"], "new_effects": n.get("new_effects")}
            yield from flat(n.get("children", []), c)
    out["path_explorer"] = list(flat(a.get("paths") or []))
    for i, s in enumerate(trace["steps"]):
        api = s.get("api")
        if api and api.get("kind") == "api":
            out["api_calls"].append({"step": i, "call": s["text"][:200], "result": api.get("detail")})
            if len(out["api_calls"]) >= max_apis:
                break
    return out


def build_prompt(trace):
    return INSTRUCTIONS + "\n\nFACTS (JSON):\n" + json.dumps(facts(trace), indent=1)


def call(prompt, model=MODEL, api_key=None, max_tokens=1500):
    key = api_key or os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        raise RuntimeError("set ANTHROPIC_API_KEY to call the API, or paste the printed prompt into Claude")
    body = json.dumps({"model": model, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://api.anthropic.com/v1/messages", data=body, method="POST", headers={
        "content-type": "application/json", "x-api-key": key, "anthropic-version": "2023-06-01"})
    with urllib.request.urlopen(req, timeout=120) as r:
        data = json.load(r)
    return "".join(b.get("text", "") for b in data.get("content", []))


def check_grounding(trace, answer):
    """Validate an LLM triage answer against the facts: every [step N] it cites
    must exist, and every ATT&CK id it names must be one the trace actually
    found. Returns {ok, cited_steps, bad_steps, techniques_ok, techniques_unknown}.
    Lets a reviewer catch a model that invented behaviour."""
    import re as _re
    nsteps = len(trace.get("steps", []))
    found = {f.get("attack") for f in (trace.get("analysis") or {}).get("findings", []) if f.get("attack")}
    cited = sorted({int(x) for x in _re.findall(r"\[step\s+(\d+)\]", answer)})
    bad = [s for s in cited if s < 0 or s >= nsteps]
    techs = sorted(set(_re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", answer)))
    unknown = [t for t in techs if t not in found]
    return {"ok": not bad and not unknown, "cited_steps": cited, "bad_steps": bad,
            "techniques_cited": techs, "techniques_unknown": unknown,
            "note": "every cited step exists and every technique was actually found"
            if not bad and not unknown else "answer cites steps or techniques not in the facts -- verify by hand"}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build (and optionally send) a grounded triage prompt.")
    ap.add_argument("trace")
    ap.add_argument("--call", action="store_true")
    ap.add_argument("--check", metavar="ANSWER.txt", default=None,
                    help="validate a saved model answer against the trace facts (citations and techniques)")
    ap.add_argument("--model", default=MODEL)
    a = ap.parse_args(argv)
    from .run import read_trace
    trace = read_trace(a.trace)
    if a.check:
        with open(a.check) as f:
            rep = check_grounding(trace, f.read())
        print(json.dumps(rep, indent=1))
        return rep
    p = build_prompt(trace)
    if a.call:
        print(call(p, a.model))
    else:
        print(p)
    return p


if __name__ == "__main__":
    main()
