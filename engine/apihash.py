"""
API-hash database: every export of ~55 real Windows DLLs (names from Wine's
.spec files) hashed with the algorithms shellcode commonly uses.

Two uses:
- static: find the 32-bit constants in a sample that are API hashes, and
  name them ("0x876F8B31 = kernel32.dll!WinExec, ror13 Metasploit")
  before anything runs;
- dynamic: make sure the fake DLLs export every API the sample hashes, so
  hash-walking resolvers (Metasploit block_api and friends) find them
  instead of walking off the end of the module list.

    python3 -m engine.apihash sample.bin
"""

import argparse
import json
import os
import struct
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
_WINE = None
_DB = None
M = 0xFFFFFFFF


def wine():
    global _WINE
    if _WINE is None:
        with open(os.path.join(HERE, "winenv", "wine_exports.json")) as f:
            _WINE = json.load(f)["dlls"]
    return _WINE


def wine_argc(dll, name):
    """(convention, dwords) from Wine, or None."""
    e = wine().get(dll, {}).get(name)
    return tuple(e) if e else None


def _ror(v, n):
    return ((v >> n) | (v << (32 - n))) & M


def _rol(v, n):
    return ((v << n) | (v >> (32 - n))) & M


def _ror13_bytes(data, h=0):
    for c in data:
        h = (_ror(h, 13) + c) & M
    return h


def _mod_bytes(dll, nul=True):
    b = dll.upper().encode("utf-16-le")
    return b + (b"\x00\x00" if nul else b"")


# name -> function(dll, func) -> hash. "mod" algorithms depend on the DLL name.
ALGOS = {
    # Metasploit block_api 2009-2020 (x86 and x64): ror13(module UTF-16 upper + NUL) + ror13(func + NUL)
    "ror13_msf": lambda d, f: (_ror13_bytes(_mod_bytes(d)) + _ror13_bytes(f.encode() + b"\x00")) & M,
    # Metasploit block_api after 2020 with IV 0: module hash over Length (no NUL) seeds the function hash
    "ror13_msf_seeded": lambda d, f: _ror13_bytes(f.encode() + b"\x00", _ror13_bytes(_mod_bytes(d, False))),
    "ror13": lambda d, f: _ror13_bytes(f.encode()),
    "ror13_nul": lambda d, f: _ror13_bytes(f.encode() + b"\x00"),
    "ror7_add": lambda d, f: _ror7(f),
    "rol5_xor": lambda d, f: _rol5_xor(f),
    "crc32": lambda d, f: zlib.crc32(f.encode()) & M,
    "djb2": lambda d, f: _djb2(f),
    "sdbm": lambda d, f: _sdbm(f),
    "fnv1a_32": lambda d, f: _fnv1a(f),
}


def _ror7(f):
    h = 0
    for c in f.encode():
        h = (_ror(h, 7) + c) & M
    return h


def _rol5_xor(f):
    h = 0
    for c in f.encode():
        h = _rol(h, 5) ^ c
    return h


def _djb2(f):
    h = 5381
    for c in f.encode():
        h = (h * 33 + c) & M
    return h


def _sdbm(f):
    h = 0
    for c in f.encode():
        h = (c + (h << 6) + (h << 16) - h) & M
    return h


def _fnv1a(f):
    h = 0x811C9DC5
    for c in f.encode():
        h = ((h ^ c) * 0x01000193) & M
    return h


def db():
    """{hash: [(dll, name, algo), ...]} over all Wine exports and algorithms."""
    global _DB
    if _DB is not None:
        return _DB
    cache = os.path.join(HERE, "winenv", ".apihash_cache.json")
    try:
        if os.path.getmtime(cache) > os.path.getmtime(os.path.join(HERE, "winenv", "wine_exports.json")):
            with open(cache) as f:
                _DB = {int(k): [tuple(x) for x in v] for k, v in json.load(f).items()}
            return _DB
    except (OSError, ValueError):
        pass
    out = {}
    for dll, exports in wine().items():
        for name in exports:
            if not name.isidentifier():
                continue
            for algo, fn in ALGOS.items():
                h = fn(dll, name)
                if h < 0x10000:
                    continue          # too collision-prone to mean anything
                out.setdefault(h, []).append((dll, name, algo))
    _DB = out
    try:
        with open(cache, "w") as f:
            json.dump({str(k): v for k, v in out.items()}, f, separators=(",", ":"))
    except OSError:
        pass
    return out


def scan(data, algos=None):
    """Find API-hash constants in raw bytes. Returns a list of
    {offset, hash, dll, name, algo} (unambiguous or best guess first)."""
    d = db()
    hits = []
    seen = set()
    for off in range(0, max(len(data) - 3, 0)):
        h = struct.unpack_from("<I", data, off)[0]
        cands = d.get(h)
        if not cands:
            continue
        if algos:
            cands = [c for c in cands if c[2] in algos]
            if not cands:
                continue
        # prefer the classic algorithms and the common DLLs on collisions
        cands = sorted(cands, key=lambda c: (c[2] not in ("ror13_msf", "ror13_msf_seeded", "ror13"),
                                              c[0] not in ("kernel32.dll", "ntdll.dll", "ws2_32.dll",
                                                           "wininet.dll", "advapi32.dll", "user32.dll")))
        key = (h, cands[0][0], cands[0][1])
        if key in seen:
            continue
        seen.add(key)
        hits.append({"offset": off, "hash": "0x%08X" % h, "dll": cands[0][0], "name": cands[0][1],
                     "algo": cands[0][2], "alternatives": ["%s!%s (%s)" % c for c in cands[1:4]]})
    # one algorithm family dominating means the rest are likely coincidences
    if len(hits) >= 3:
        from collections import Counter
        top, n = Counter(h["algo"] for h in hits).most_common(1)[0]
        if n >= 2:
            hits = [h for h in hits if h["algo"] == top or h["algo"].startswith(top.split("_")[0])]
    return hits


def main(argv=None):
    ap = argparse.ArgumentParser(description="Name the API hashes in a sample")
    ap.add_argument("sample")
    a = ap.parse_args(argv)
    with open(a.sample, "rb") as f:
        data = f.read()
    for h in scan(data):
        print("+0x%04X  %s  %-14s %s!%s%s" % (h["offset"], h["hash"], h["algo"], h["dll"], h["name"],
                                              ("   (or " + ", ".join(h["alternatives"]) + ")") if h["alternatives"] else ""))


if __name__ == "__main__":
    main()
