"""
Example plugin: crypt32!CryptStringToBinaryA/W.

Loaders often keep their next stage base64-encoded and decode it with this
API. Registering the export makes it resolvable (by name or hash), and the
handler really decodes, so the decoded bytes land in emulated memory.
"""

import base64
import binascii

from engine.winenv.apis import api
from engine.winenv.dlls import register_exports

register_exports("crypt32.dll", {"CryptStringToBinaryA": 7, "CryptStringToBinaryW": 7,
                                  "CryptBinaryToStringA": 5})

CRYPT_STRING_BASE64 = 1
CRYPT_STRING_HEX = 4


@api("CryptStringToBinaryA CryptStringToBinaryW",
     "s:pszString i:cchString x:dwFlags p:pbBinary p:pcbBinary p:pdwSkip p:pdwFlags")
def CryptStringToBinary(env, c):
    c.category = "crypto"
    text = c.str(0) or ""
    if c[1]:
        text = text[:c[1]]
    try:
        if c[2] == CRYPT_STRING_HEX:
            data = bytes.fromhex("".join(text.split()))
        else:
            data = base64.b64decode("".join(text.split()))
    except (binascii.Error, ValueError):
        env.set_last_error(13)
        return 0
    size = env.mem.u32(c[4]) if c[4] else 0
    env.mem.w32(c[4], len(data))
    if not c[3]:
        c.detail = "size query: %d bytes" % len(data)
        return 1
    if size < len(data):
        env.set_last_error(234)
        return 0
    env.mem.write(c[3], data)
    c.detail = "decodes %d %s characters into %d bytes at 0x%08X" % (
        len(text), "hex" if c[2] == CRYPT_STRING_HEX else "base64", len(data), c[3])
    c.notes.append("decoded data written to memory: watch for it being executed")
    return 1
