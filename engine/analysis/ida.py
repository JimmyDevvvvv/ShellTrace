"""
Turn a trace + analysis into annotations for IDA (or any disassembler):
comments, colours and function names keyed by address.

The output is plain JSON, read by ida_bridge/import_to_ida.py. Addresses
are the emulator's addresses; the import script rebases them if the
database was loaded at a different base.
"""

import re

# Colours are RGB (0xRRGGBB) -- the intuitive form, and what Ghidra's
# java.awt.Color wants. IDA's set_color takes BGR, so the IDA import script
# converts (rgb_to_bgr below); the annotation JSON always carries RGB and
# names the format, so no consumer has to guess.
COLORS = {
    "executed": 0xE8F5E8,     # pale green: ran
    "hot": 0xB8E6B8,          # stronger green: hot/looped
    "check": 0xB0D0FF,        # blue: an environment check
    "api": 0xFFD8B0,          # peach: an API call site
    "ghost": 0xE0E0E0,        # grey: a path seen only as a ghost
}


def rgb_to_bgr(rgb):
    """IDA's colours are BGR; ours are RGB. Swap R and B."""
    return ((rgb & 0xFF) << 16) | (rgb & 0x00FF00) | ((rgb >> 16) & 0xFF)

ROLE_NAMES = {
    "API resolver (hashing)": "resolve_api_by_hash",
    "API resolver": "resolve_api",
    "decoder": "decode_payload",
    "copy": "copy_bytes",
}


def _safe(s):
    s = re.sub(r"[^A-Za-z0-9_]", "_", s).strip("_")
    return s[:60] or "func"


def annotations(trace):
    a = trace.get("analysis") or {}
    steps = trace["steps"]
    comments = {}
    colors = {}
    names = {}
    counts = {}

    def cm(addr, text):
        if not addr:
            return
        lst = comments.setdefault(addr, [])
        if text not in lst and len(lst) < 4:
            lst.append(text)

    for i, s in enumerate(steps):
        addr = s.get("addr")
        if not addr or s.get("kind") == "stub":
            continue
        counts[addr] = counts.get(addr, 0) + 1
        api = s.get("api")
        if api and api.get("kind") == "api":
            prev = steps[i - 1] if i else {}
            if prev.get("text", "").startswith("call"):
                site, what = prev.get("addr"), "calls"
            elif api.get("caller"):
                site, what = "0x%08X" % api["caller"], "returns here from"
            else:
                continue
            cm(site, "ShellTrace: %s %s -> %s" % (what, api.get("name"), api.get("detail") or ""))
            colors[site] = COLORS["api"]
    for addr, n in counts.items():
        colors.setdefault(addr, COLORS["hot"] if n >= 50 else COLORS["executed"])
    for c in a.get("checks", []):
        if not c.get("kind") or c["kind"] == "resolver":
            continue
        sv = c.get("solve") or {}
        cm(c["site"], "ShellTrace check: %s. %s" % (c["label"], sv.get("flip") or ""))
        colors[c["site"]] = COLORS["check"]
    for s in steps:
        br = s.get("branch")
        if br and br.get("ghost"):
            for row in br["ghost"]:
                ad = row.get("addr")
                if ad and ad not in counts:
                    colors.setdefault(ad, COLORS["ghost"])
    for l in a.get("loops", []):
        cm(l["site"], "ShellTrace loop: %s, %d iterations" % (l["label"], l["iterations"]))
    for n in (a.get("graph") or {}).get("story", {}).get("nodes", []):
        if n["kind"] == "func" and n.get("target"):
            role = n.get("role")
            if role:
                names[n["target"]] = ROLE_NAMES.get(role, _safe(role.lower()))
            ret = (n.get("detail") or {}).get("returns")
            if ret:
                cm(n["target"], "ShellTrace: returns %s" % ret)
    for st in trace.get("stages", [])[1:]:
        cm(st["address"], "ShellTrace: stage %d (%s) entered here at step %d" % (st["n"], st["kind"], st["step"]))
    dec = (a.get("strings") or {}).get("decoded", [])
    return {
        "format": "shelltrace-ida-annotations",
        "version": 1,
        "sample": trace["meta"].get("sample"),
        "sha256": trace["meta"].get("sha256"),
        "base": trace["meta"].get("base"),
        "color_format": "rgb",
        "comments": {k: " | ".join(v) for k, v in comments.items()},
        "colors": colors,
        "names": names,
        "decoded_strings": [d["string"] for d in dec[:50]],
        "summary": a.get("summary"),
    }
