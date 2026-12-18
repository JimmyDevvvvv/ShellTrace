"""
Example plugin: ntdll!RtlDecompressBuffer with a real LZNT1 decompressor.

Compressed next stages are common; with this the decompressed bytes really
appear in memory and the trace can follow execution into them.
"""

import struct

from engine.winenv.apis import api


def lznt1_decompress(data):
    out = bytearray()
    pos = 0
    while pos + 2 <= len(data):
        header = struct.unpack_from("<H", data, pos)[0]
        pos += 2
        if header == 0:
            break
        size = (header & 0x0FFF) + 1
        chunk = data[pos:pos + size]
        pos += size
        if not header & 0x8000:
            out += chunk
            continue
        start = len(out)
        i = 0
        while i < len(chunk):
            flags = chunk[i]
            i += 1
            for bit in range(8):
                if i >= len(chunk):
                    break
                if not (flags >> bit) & 1:
                    out.append(chunk[i])
                    i += 1
                    continue
                token = struct.unpack_from("<H", chunk, i)[0]
                i += 2
                pos_in_chunk = len(out) - start
                shift = 12
                while pos_in_chunk > (1 << (16 - shift)) and shift > 4:
                    shift -= 1
                # displacement bits = 16 - shift, length bits = shift
                length = (token & ((1 << shift) - 1)) + 3
                disp = (token >> shift) + 1
                for _ in range(length):
                    out.append(out[-disp])
    return bytes(out)


def lznt1_compress_literal(data):
    """Valid LZNT1 without any back-references, for tests: full 4 KiB chunks
    are stored uncompressed, the last chunk as literal tokens."""
    out = bytearray()
    for c in range(0, len(data), 4096):
        chunk = data[c:c + 4096]
        if len(chunk) == 4096:
            out += struct.pack("<H", 0x3FFF) + chunk
            continue
        body = bytearray()
        for g in range(0, len(chunk), 8):
            body.append(0)
            body += chunk[g:g + 8]
        out += struct.pack("<H", 0xB000 | (len(body) - 1)) + body
    return bytes(out)


@api("RtlDecompressBuffer",
     "x:CompressionFormat p:UncompressedBuffer x:UncompressedBufferSize p:CompressedBuffer "
     "x:CompressedBufferSize p:FinalUncompressedSize")
def RtlDecompressBuffer(env, c):
    c.category = "crypto"
    if (c[0] & 0xFF) != 2:
        c.detail = "compression format %d not implemented (only LZNT1)" % c[0]
        return 0xC0000002
    data = lznt1_decompress(env.mem.read(c[3], c[4]))
    data = data[:c[2]]
    env.mem.write(c[1], data)
    if c[5]:
        env.mem.w32(c[5], len(data))
    c.detail = "LZNT1-decompresses %d bytes into %d at 0x%08X" % (c[4], len(data), c[1])
    return 0
