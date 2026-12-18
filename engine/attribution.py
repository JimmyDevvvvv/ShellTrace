"""
Family / toolkit attribution.

Fingerprints a trace against known shellcode and loader families, the way
engine/library.py matches whole samples by Jaccard similarity, but keyed to
*families* rather than one prior sample. Each fingerprint scores three
independent kinds of evidence and combines them:

  behaviour  API sequence, resolution style, effects, ATT&CK techniques
             (e.g. Metasploit's block_api ror13 hashing + WSASocket/connect)
  bytes      signature byte patterns (egg hunters, the block_api prologue,
             known GetPC stubs, Donut's loader header)
  hashes     the exact API-hash constants a family's stub resolves, taken
             from the api-hash scan (a Cobalt Strike beacon loader resolves a
             specific, recognisable set)

A match lists the evidence that fired, so the attribution is explainable and
never a bare label. Confidence is the combined score; several families can be
reported (a Donut loader that carries an MSF stage matches both).

This is a natural crossover from Persistence-Hunter's behaviour->APT mapping:
there, host persistence behaviours map to actor playbooks; here, in-memory
execution behaviours map to the offensive toolkit that generated them.
"""

import re

from .features import api_sequence, effects


def _hashes(trace):
    return set((h.get("name"), h.get("dll")) for h in trace.get("api_hashes", []))


def _hash_algos(trace):
    return set(h.get("algo") for h in trace.get("api_hashes", []))


# ---------------------------------------------------------------------------
# family fingerprints
# ---------------------------------------------------------------------------
# Each: behaviour predicates, byte regexes (on the original sample), and
# API-name sets whose hashes, if resolved, are strong evidence.

FAMILIES = [
    {
        "name": "Metasploit (block_api stager/stage)",
        "kind": "framework",
        "refs": ["Metasploit Framework block_api.asm"],
        "apis_any": [{"WSASocketA", "WSAStartup"}, {"InternetOpenA", "InternetConnectA"},
                     {"WinHttpOpen", "WinHttpConnect"}],
        "bytes": [rb"\xfc\xe8", rb"\x68\x8e\x4e\x0e\xec", rb"\x68\x02\xd9\xc8\x5f", rb"\x68\xaa\xfc\x0d\x7c"],
        "hash_algos": {"ror13_msf", "ror13_msf_seeded"},
        "hash_apis": {"LoadLibraryA", "GetProcAddress", "WSAStartup", "WSASocketA", "connect", "recv",
                      "VirtualAlloc", "WinExec", "ExitProcess", "ExitThread"},
        "weight": 1.0,
    },
    {
        "name": "Cobalt Strike (beacon reflective loader)",
        "kind": "toolkit",
        "refs": ["Cobalt Strike beacon / reflective DLL loader"],
        "apis_all": [{"VirtualAlloc", "LoadLibraryA", "GetProcAddress"}],
        "apis_any": [{"VirtualProtect"}],
        "bytes": [rb"ReflectiveLoader", rb"\x4d\x5a\xe8",            # MZ + call (RDI stub)
                  rb"\x48\x89\xe5\x48\x83\xe4\xf0"],
        "hash_algos": {"ror13", "ror13_nul"},
        "hash_apis": {"VirtualAlloc", "VirtualProtect", "LoadLibraryA", "GetProcAddress", "VirtualFree"},
        "strings": [r"beacon", r"%s\\%s", r"\\\\%s\\pipe\\"],
        "weight": 0.9,
    },
    {
        "name": "Donut (in-memory PE/.NET loader)",
        "kind": "loader",
        "refs": ["TheWover/donut"],
        "apis_all": [{"VirtualAlloc"}],
        "apis_any": [{"RtlMoveMemory"}, {"CLRCreateInstance"}, {"CorBindToRuntime"}],
        "bytes": [rb"\xe8....\x5e", rb"amsi.dll", rb"clr.dll"],
        "strong_bytes": [rb"\A\xe8(....)\1"],      # Donut call-over-instance: disp == instance length
        "hash_apis": {"VirtualAlloc", "RtlMoveMemory", "LoadLibraryA", "GetProcAddress"},
        "strings": [r"amsi\.dll", r"clr\.dll", r"\.NET", r"AmsiScanBuffer"],
        "weight": 0.8,
    },
    {
        "name": "Sliver (implant shellcode stage)",
        "kind": "toolkit",
        "refs": ["BishopFox/sliver"],
        "apis_all": [{"VirtualAlloc"}],
        "apis_any": [{"CreateThread"}, {"VirtualProtect"}],
        "hash_algos": {"ror13", "crc32"},
        "hash_apis": {"VirtualAlloc", "VirtualProtect", "CreateThread"},
        "strings": [r"sliver", r"wireguard", r"mtls"],
        "weight": 0.5,
    },
    {
        "name": "SkyLined / Ferrie calc (classic PoC)",
        "kind": "poc",
        "refs": ["SkyLined / Peter Ferrie calc.exe shellcode"],
        "apis_all": [{"WinExec"}],
        "apis_absent": {"WSASocketA", "InternetOpenA"},
        "bytes": [rb"calc", rb"\x31\xc9\x64\x8b"],
        "effects_any": [r"^process: .*calc"],
        "hash_apis": {"WinExec", "LoadLibraryA", "GetProcAddress"},
        "weight": 0.75,
    },
    {
        "name": "Syscall-evasion loader (Hell's/Halo's Gate family)",
        "kind": "technique",
        "refs": ["am0nsec/HellsGate", "Halo's/Tartarus' Gate", "SysWhispers"],
        "needs_syscalls": True,
        "strong_resolution": {"hells_gate", "halos_gate", "tartarus_gate", "sorted_exports"},
        "weight": 0.8,
    },
]


def _match_bytes(patterns, data):
    return [p for p in patterns if re.search(p, data)]


def _match_strings(patterns, strings):
    blob = "\n".join(strings).lower()
    return [p for p in patterns if re.search(p, blob, re.I)]


def attribute(trace, sample_bytes=b""):
    """Return a sorted list of family matches, each with a 0-1 confidence and
    the evidence that fired."""
    apis = set(api_sequence(trace))
    hashes = {n for n, _ in _hashes(trace) if n}
    algos = _hash_algos(trace)
    eff = effects(trace)
    strings = []
    a = trace.get("analysis") or {}
    for s in (a.get("strings") or {}).get("decoded", []):
        strings.append(s.get("string", "") if isinstance(s, dict) else str(s))
    strings += (a.get("strings") or {}).get("original", [])
    syscalls = trace.get("env", {}).get("syscalls", {}) if trace.get("env") else {}
    sys_res = set(syscalls.get("resolution", []))

    out = []
    for fam in FAMILIES:
        ev = []
        score = 0.0

        if fam.get("needs_syscalls"):
            n = syscalls.get("count", 0)
            if not n:
                continue                       # this family is defined purely by syscall use
            direct = syscalls.get("direct", 0)
            indirect = syscalls.get("indirect", 0)
            ev.append("%d system call(s) (direct %d, indirect %d)" % (n, direct, indirect))
            score += 0.45
            hit = fam.get("strong_resolution", set()) & sys_res
            if hit:
                ev.append("dynamic SSN resolution: " + ", ".join(sorted(hit)))
                score += 0.4
            if indirect:
                score += 0.1

        for req in fam.get("apis_all", []):
            if req <= apis:
                ev.append("calls " + ", ".join(sorted(req)))
                score += 0.25
            elif apis:                         # only a contradiction if the sample actually ran APIs
                score -= 0.1
        for grp in fam.get("apis_any", []):
            if grp & apis:
                ev.append("calls " + " / ".join(sorted(grp & apis)))
                score += 0.2
        if fam.get("apis_absent") and (fam["apis_absent"] & apis):
            score -= 0.4                       # behaviour contradicts this family

        if fam.get("hash_algos") and (fam["hash_algos"] & algos):
            ev.append("API-hash algorithm: " + ", ".join(sorted(fam["hash_algos"] & algos)))
            score += 0.3
        if fam.get("hash_apis"):
            hit = fam["hash_apis"] & hashes
            if len(hit) >= 3:
                ev.append("resolves a matching API-hash set (%d: %s%s)" % (
                    len(hit), ", ".join(sorted(hit)[:5]), " ..." if len(hit) > 5 else ""))
                score += min(0.1 * len(hit), 0.4)

        bmatch = _match_bytes(fam.get("bytes", []), sample_bytes)
        if bmatch:
            ev.append("%d signature byte pattern(s)" % len(bmatch))
            score += min(0.15 * len(bmatch), 0.3)
        if _match_bytes(fam.get("strong_bytes", []), sample_bytes):
            ev.append("distinctive loader header")
            score += 0.6
        if fam.get("effects_any"):
            emat = [p for p in fam["effects_any"] if any(re.search(p, e, re.I) for e in eff)]
            if emat:
                ev.append("effect: spawns " + ", ".join("calc" if "calc" in p else p for p in emat))
                score += 0.25
        smatch = _match_strings(fam.get("strings", []), strings)
        if smatch:
            ev.append("strings: " + ", ".join(p.strip("\\") for p in smatch[:4]))
            score += min(0.15 * len(smatch), 0.3)

        score *= fam.get("weight", 1.0)
        if score >= 0.35 and ev:
            conf = max(0.0, min(score, 1.0))
            out.append({"family": fam["name"], "kind": fam["kind"], "confidence": round(conf, 2),
                        "label": _band(conf), "evidence": ev, "refs": fam.get("refs", [])})
    out.sort(key=lambda m: -m["confidence"])
    return out


def _band(c):
    return "strong" if c >= 0.7 else "likely" if c >= 0.5 else "possible"
