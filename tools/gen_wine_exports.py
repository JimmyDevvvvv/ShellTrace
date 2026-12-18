"""
Build engine/winenv/wine_exports.json from Wine's .spec files: the export
names of real Windows DLLs and, for each, its calling convention and
argument size in dwords. Used for API-hash lookups, export injection and
the argument counts of APIs ShellTrace does not model.

    git clone --depth 1 --filter=blob:none --sparse https://github.com/wine-mirror/wine
    (cd wine && git sparse-checkout set --no-cone '/dlls/*/*.spec')
    python3 tools/gen_wine_exports.py wine > engine/winenv/wine_exports.json

Wine is LGPL-2.1; only names and argument counts (facts about the Windows
ABI) are taken from it.
"""
import json
import os
import re
import subprocess
import sys

DLLS = ["kernel32", "kernelbase", "ntdll", "advapi32", "ws2_32", "wsock32", "wininet", "winhttp", "urlmon",
        "user32", "gdi32", "shell32", "shlwapi", "ole32", "oleaut32", "crypt32", "bcrypt", "msvcrt",
        "iphlpapi", "netapi32", "psapi", "dnsapi", "secur32", "rpcrt4", "mpr", "wtsapi32", "userenv",
        "version", "dbghelp", "amsi", "winmm", "comctl32", "sechost", "mscoree", "ucrtbase", "imagehlp",
        "setupapi", "wintrust", "cabinet", "winspool.drv", "msi", "mswsock", "rasapi32", "samlib", "srvcli",
        "taskschd", "wevtapi", "activeds", "credui", "cryptsp", "ntdsapi", "powrprof", "wlanapi", "winscard"]

SIZES = {"double": 2, "int64": 2, "int128": 4, "float": 1}
LINE = re.compile(r"^\s*(@|\d+)\s+(stdcall|cdecl|varargs|thiscall|fastcall|stub|extern)\s+((?:-\S+\s+)*)(\S+?)(?:\((.*?)\))?(?:\s+(\S+))?\s*$")


def parse(path):
    out = {}
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = raw.split("#", 1)[0].rstrip()
        m = LINE.match(line)
        if not m:
            continue
        _ord, conv, flags, name, args, _target = m.groups()
        if "-noname" in flags or "-private" in flags:
            continue
        archm = re.search(r"-arch=(\S+)", flags)
        if archm:
            arches = archm.group(1).split(",")
            if not any(a in ("win32", "i386", "!x86_64", "!win64") for a in arches) and \
                    not any(a.startswith("!") and a not in ("!i386", "!win32") for a in arches):
                continue
        if name.startswith("_") and conv == "extern":
            pass
        if conv == "stub" or args is None:
            out[name] = [conv, None]
            continue
        n = 0
        for a in args.split():
            n += SIZES.get(a, 1)
        out[name] = [conv, n]
    return out


def main(wine):
    data = {}
    for d in DLLS:
        folder = os.path.join(wine, "dlls", d)
        spec = os.path.join(folder, d.split(".")[0] + ".spec")
        if not os.path.exists(spec):
            cands = [f for f in os.listdir(folder)] if os.path.isdir(folder) else []
            cands = [f for f in cands if f.endswith(".spec")]
            if not cands:
                continue
            spec = os.path.join(folder, cands[0])
        name = d if "." in d else d + ".dll"
        data[name] = parse(spec)
    try:
        commit = subprocess.check_output(["git", "-C", wine, "rev-parse", "HEAD"], text=True).strip()
    except Exception:
        commit = "unknown"
    json.dump({"source": "wine-mirror/wine dlls/*/*.spec", "commit": commit, "dlls": data},
              sys.stdout, separators=(",", ":"), sort_keys=True)


if __name__ == "__main__":
    main(sys.argv[1])
