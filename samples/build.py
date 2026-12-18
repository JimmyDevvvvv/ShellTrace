"""
Builds the test samples with nasm (raw 32-bit binaries).

    python3 samples/build.py

API hashes are computed here and passed to nasm, so the .asm files show
the algorithm and this file shows the constants it produces.
"""

import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
M32 = 0xFFFFFFFF


def ror(v, n):
    return ((v >> n) | (v << (32 - n))) & M32


def module_hash(name):
    h = 0
    for b in name.encode("utf-16-le") + b"\x00\x00":
        if 0x61 <= b <= 0x7A:
            b -= 0x20
        h = (ror(h, 13) + b) & M32
    return h


def name_hash(name):
    h = 0
    for b in name.encode("ascii") + b"\x00":
        h = (ror(h, 13) + b) & M32
    return h


def api_hash(module, func):
    return (module_hash(module) + name_hash(func)) & M32


K32 = "kernel32.dll"
HASHES = {
    "HASH_WINEXEC": api_hash(K32, "WinExec"),
    "HASH_EXITPROCESS": api_hash(K32, "ExitProcess"),
    "HASH_LOADLIBRARYA": api_hash(K32, "LoadLibraryA"),
    "HASH_GETPROCADDRESS": api_hash(K32, "GetProcAddress"),
    "HASH_CREATEMUTEXA": api_hash(K32, "CreateMutexA"),
    "HASH_SLEEP": api_hash(K32, "Sleep"),
    "HASH_VIRTUALALLOC": api_hash(K32, "VirtualAlloc"),
    "HASH_GETCOMPUTERNAMEA": api_hash(K32, "GetComputerNameA"),
    "HASH_GETSYSTEMINFO": api_hash(K32, "GetSystemInfo"),
}


def ror13_str(s):
    h = 0
    for c in s.encode():
        h = (((h >> 13) | (h << 19)) & 0xFFFFFFFF) + c & 0xFFFFFFFF
    return h


def nasm(src, defines):
    out = tempfile.mktemp(suffix=".bin")
    cmd = ["nasm", "-f", "bin", "-I", HERE + os.sep, "-o", out]
    for k, v in defines.items():
        cmd.append("-D%s=%s" % (k, v))
    cmd.append(os.path.join(HERE, src))
    subprocess.run(cmd, check=True)
    data = open(out, "rb").read()
    os.unlink(out)
    return data


def build_all(out_dir=HERE):
    defs = {k: "0x%08X" % v for k, v in HASHES.items()}
    built = {}

    cmd = b"calc.exe\x00"
    key = 0x41
    d = dict(defs, CMD_LEN=len(cmd), XOR_KEY="0x%02X" % key,
             ENCODED_CMD=",".join("0x%02X" % (b ^ key) for b in cmd))
    built["stager_hash.bin"] = nasm("stager_hash.asm", d)

    body = nasm("seh_body.asm", defs)
    dkey = 0x5A
    enc = bytes(b ^ dkey for b in body)
    dec = nasm("seh_decoder.asm", {"BODY_LEN": len(body), "DEC_KEY": "0x%02X" % dkey})
    built["encoded_seh.bin"] = dec + enc

    built["reverse_connect.bin"] = nasm("reverse_connect.asm", defs)
    built["persist_drop.bin"] = nasm("persist_drop.asm", defs)
    built["legacy_initorder.bin"] = nasm("legacy_initorder.asm", {})

    # base64-carried second stage (decoded by CryptStringToBinaryA, i.e. the crypt32 plugin)
    import base64
    with open(os.path.join(HERE, "inc", "_b64_payload.inc"), "w") as f:
        f.write('db "%s", 0\n' % base64.b64encode(built["stager_hash.bin"]).decode())
    built["b64_stager.bin"] = nasm("b64_stager.asm", defs)

    # checks the z3 solver is for: a hostname-hash guardrail and an arithmetic CPU-count check
    built["keyed_host.bin"] = nasm("keyed_host.asm", dict(defs, TARGET_HASH="0x%08X" % ror13_str("FINANCE-PC07")))
    built["cpu_formula.bin"] = nasm("cpu_formula.asm", defs)

    for name, data in built.items():
        with open(os.path.join(out_dir, name), "wb") as f:
            f.write(data)
    return built


if __name__ == "__main__":
    for name, data in build_all().items():
        print("%-22s %5d bytes" % (name, len(data)))
