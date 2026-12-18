"""
Turn whatever the analyst has into something the emulator can run.

Formats (auto-detected, or forced with --format):
  raw      the bytes as-is
  hex      "fc e8 82 00", "fce88200", "\\xfc\\xe8", "0xfc,0xe8,..."
  base64   base64 text
  array    source-code byte arrays: C/C#/PowerShell ([Byte[]] $b = 0xfc,...),
           Python b"..." literals, VBA Array(252, 232, -126, ...)
  pe       a 32-bit PE (.exe/.dll): sections mapped at ImageBase, imports
           bound to the fake DLLs, starts at the entry point (or --entry RVA)
  pcap     classic libpcap capture: TCP streams are reassembled and the
           largest one (or --stream N) is carved; a 4-byte length prefix
           (Metasploit-style staging) is stripped

Every loader returns a dict:
  {"format", "code" (bytes for blob formats), "image" (for PE), "notes": [...]}
"""

import base64
import binascii
import re
import struct


class InputError(Exception):
    def __init__(self, *args, static=None):
        super().__init__(*args)
        self.static = static       # optional static findings (e.g. XLM/embedded objects)


def _printable_ratio(data):
    if not data:
        return 0
    sample = data[:4096]
    good = sum(1 for b in sample if 32 <= b < 127 or b in (9, 10, 13))
    return good / float(len(sample))


# ----------------------------------------------------------------------
# text formats
# ----------------------------------------------------------------------

def parse_array(text):
    """Byte arrays in source code. Returns bytes or None."""
    # VBA Array(...) with decimal values (possibly negative, line continuations)
    m = re.search(r"Array\s*\(([-\d\s,_\r\n]+)\)", text, re.I)
    if m:
        nums = [int(x) for x in re.findall(r"-?\d+", m.group(1))]
        if len(nums) >= 8:
            return bytes(n & 0xFF for n in nums)
    # 0x.. lists (C, C#, PowerShell, Python lists)
    hexes = re.findall(r"0x([0-9a-fA-F]{1,2})\b", text)
    if len(hexes) >= 8:
        return bytes(int(h, 16) for h in hexes)
    # Python/C string literals with \x escapes
    esc = re.findall(r"\\x([0-9a-fA-F]{2})", text)
    if len(esc) >= 8:
        return bytes(int(h, 16) for h in esc)
    return None


def parse_hex(text):
    t = re.sub(r"(?i)0x|\\x|[\s,;:'\"{}\[\]]", "", text)
    if len(t) < 16 or len(t) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", t):
        return None
    return bytes.fromhex(t)


def parse_base64(text):
    t = re.sub(r"\s+", "", text)
    if len(t) < 16 or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", t):
        return None
    try:
        out = base64.b64decode(t + "=" * (-len(t) % 4), altchars=b"-_" if ("-" in t or "_" in t) else None,
                               validate=False)
    except (binascii.Error, ValueError):
        return None
    return out if len(out) >= 8 else None


# ----------------------------------------------------------------------
# PE
# ----------------------------------------------------------------------

def is_pe(data):
    if len(data) < 0x40 or data[:2] != b"MZ":
        return False
    off = struct.unpack_from("<I", data, 0x3C)[0]
    return off + 4 <= len(data) and data[off:off + 4] == b"PE\x00\x00"


def _relocate(img, rva, size, delta):
    pos, end = rva, rva + size
    while pos + 8 <= end:
        page, blk = struct.unpack_from("<II", img, pos)
        if blk < 8:
            break
        for k in range((blk - 8) // 2):
            ent = struct.unpack_from("<H", img, pos + 8 + 2 * k)[0]
            typ, off = ent >> 12, ent & 0xFFF
            a = page + off
            if typ == 10 and a + 8 <= len(img):          # IMAGE_REL_BASED_DIR64
                v = struct.unpack_from("<Q", img, a)[0]
                struct.pack_into("<Q", img, a, (v + delta) & 0xFFFFFFFFFFFFFFFF)
            elif typ == 3 and a + 4 <= len(img):         # HIGHLOW
                v = struct.unpack_from("<I", img, a)[0]
                struct.pack_into("<I", img, a, (v + delta) & 0xFFFFFFFF)
        pos += blk


def load_pe(data, name="sample.exe", entry_rva=None):
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    machine, nsec, _ts, _p, _n, opt_size, chars = struct.unpack_from("<HHIIIHH", data, pe + 4)
    arch = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64"}.get(machine)
    if arch is None:
        raise InputError("unsupported PE machine 0x%X (x86, x64 and ARM64 are supported)" % machine)
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    pe64 = magic == 0x20B
    if magic not in (0x10B, 0x20B) or pe64 != (arch != "x86"):
        raise InputError("optional header magic 0x%X does not match machine %s" % (magic, arch))
    ep = struct.unpack_from("<I", data, opt + 16)[0]
    image_base = struct.unpack_from("<Q" if pe64 else "<I", data, opt + 24 if pe64 else opt + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
    ndirs = struct.unpack_from("<I", data, opt + (108 if pe64 else 92))[0]
    dirs = [struct.unpack_from("<II", data, opt + (112 if pe64 else 96) + 8 * i) for i in range(min(ndirs, 16))]
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        o = sec_off + 40 * i
        sname = data[o:o + 8].rstrip(b"\x00").decode("latin-1")
        vsize, va, rsize, rptr = struct.unpack_from("<IIII", data, o + 8)
        sections.append((sname, va, vsize, rptr, rsize))
    img = bytearray(max(size_of_image, 0x1000))
    img[:min(size_of_headers, len(data))] = data[:min(size_of_headers, len(data))]
    for sname, va, vsize, rptr, rsize in sections:
        raw = data[rptr:rptr + rsize]
        img[va:va + len(raw)] = raw

    def rva_str(rva):
        end = img.index(b"\x00", rva)
        return bytes(img[rva:end]).decode("latin-1")

    notes = []
    # the emulator keeps everything below 4 GB: rebase high x64 images using .reloc
    if image_base > 0x7FFFFFFF or image_base + len(img) > 0x7FFF0000:
        new_base = 0x01400000
        if len(dirs) > 5 and dirs[5][0]:
            _relocate(img, dirs[5][0], dirs[5][1], new_base - image_base)
            notes.append("rebased from 0x%X to 0x%08X using its relocations (the emulator lives below 4 GB)"
                         % (image_base, new_base))
        else:
            notes.append("image base 0x%X is above 4 GB and has no relocations: loaded at 0x%08X anyway, "
                         "absolute addresses inside it will be wrong" % (image_base, new_base))
        image_base = new_base
    imports = {}
    imported_dlls = set()
    tsz = 8 if pe64 else 4
    ordflag = (1 << 63) if pe64 else 0x80000000
    if len(dirs) > 1 and dirs[1][0]:
        d = dirs[1][0]
        while True:
            oft, _t, _f, name_rva, ft = struct.unpack_from("<IIIII", img, d)
            if not (oft or name_rva or ft):
                break
            dll = rva_str(name_rva)
            lookup = oft or ft
            i = 0
            while True:
                v = struct.unpack_from("<Q" if pe64 else "<I", img, lookup + tsz * i)[0]
                if not v:
                    break
                if v & ordflag:
                    fn = "#%d" % (v & 0xFFFF)
                else:
                    fn = rva_str((v & 0x7FFFFFFF) + 2)
                imports[image_base + ft + tsz * i] = (dll, fn)
                i += 1
            imported_dlls.add(dll.lower())
            d += 20
    if dirs and len(dirs) > 5 and dirs[5][0] and not any(n.startswith("rebased") for n in notes):
        notes.append("relocations present but not needed: image loaded at its preferred base 0x%08X" % image_base)
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    is_dll = bool(chars & 0x2000)
    entry = image_base + (ep if entry_rva is None else entry_rva)
    notes.append("%s, %d sections, %d imports, entry 0x%08X" % ("DLL" if is_dll else "EXE", nsec, len(imports), entry))
    ordinal_imports = [k for k, v in imports.items() if v[1].startswith("#")]
    if ordinal_imports:
        notes.append("%d imports by ordinal are bound to placeholder stubs" % len(ordinal_imports))
    is_driver = (subsystem == 1 and arch == "x64" and
                 bool(imported_dlls & {"ntoskrnl.exe", "hal.dll", "ntoskrnl.exe", "fltmgr.sys", "wdfldr.sys",
                                       "ndis.sys", "storport.sys"}))
    if is_driver:
        notes.append("native-subsystem x64 driver (imports %s): emulated in kernel mode"
                     % ", ".join(sorted(imported_dlls & {"ntoskrnl.exe", "hal.dll"})))
    return {
        "format": "pe",
        "image": {"base": image_base, "size": len(img), "entry": entry, "maps": [(image_base, bytes(img), name)],
                  "imports": {k: (dll, fn if not fn.startswith("#") else fn) for k, (dll, fn) in imports.items()},
                  "is_dll": is_dll, "name": name, "format": "pe", "arch": arch, "subsystem": subsystem,
                  "is_driver": is_driver,
                  "sections": [{"name": s[0], "rva": "0x%X" % s[1], "size": s[2]} for s in sections]},
        "notes": notes,
    }


# ----------------------------------------------------------------------
# PCAP
# ----------------------------------------------------------------------

def is_office(data):
    if data[:8] == bytes.fromhex("D0CF11E0A1B11AE1"):
        return True
    if data[:2] == b"PK" and b"vbaProject.bin" in data[:4000] + data[-400000:]:
        return True
    if data[:2] == b"PK":
        try:
            import zipfile, io
            return any(n.lower().endswith("vbaproject.bin") for n in zipfile.ZipFile(io.BytesIO(data)).namelist())
        except Exception:
            return False
    return False


def is_pcap(data):
    return len(data) >= 24 and data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4")


def pcap_streams(data):
    endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
    linktype = struct.unpack_from(endian + "I", data, 20)[0]
    pos = 24
    flows = {}
    while pos + 16 <= len(data):
        _s, _us, incl, _orig = struct.unpack_from(endian + "IIII", data, pos)
        pkt = data[pos + 16:pos + 16 + incl]
        pos += 16 + incl
        if linktype == 1:
            if len(pkt) < 14 or pkt[12:14] != b"\x08\x00":
                continue
            ip = pkt[14:]
        elif linktype == 101:
            ip = pkt
        elif linktype == 113:
            if len(pkt) < 16 or pkt[14:16] != b"\x08\x00":
                continue
            ip = pkt[16:]
        else:
            raise InputError("unsupported pcap link type %d" % linktype)
        if len(ip) < 20 or ip[0] >> 4 != 4 or ip[9] != 6:
            continue
        ihl = (ip[0] & 0xF) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        src = ".".join(str(b) for b in ip[12:16])
        dst = ".".join(str(b) for b in ip[16:20])
        tcp = ip[ihl:total]
        if len(tcp) < 20:
            continue
        sport, dport, seq = struct.unpack(">HHI", tcp[:8])
        off = (tcp[12] >> 4) * 4
        payload = tcp[off:]
        key = (src, sport, dst, dport)
        flows.setdefault(key, {})
        if payload:
            flows[key].setdefault(seq, payload)
    streams = []
    for (src, sport, dst, dport), segs in flows.items():
        if not segs:
            continue
        seqs = sorted(segs)
        buf = bytearray()
        base = seqs[0]
        for s in seqs:
            off = (s - base) & 0xFFFFFFFF
            p = segs[s]
            if off > len(buf):
                buf.extend(b"\x00" * (off - len(buf)))
            buf[off:off + len(p)] = p
        streams.append({"src": "%s:%d" % (src, sport), "dst": "%s:%d" % (dst, dport), "data": bytes(buf)})
    streams.sort(key=lambda s: -len(s["data"]))
    return streams


def load_pcap(data, stream=None):
    streams = pcap_streams(data)
    if not streams:
        raise InputError("no TCP payload found in the capture")
    notes = ["%d TCP streams: %s" % (len(streams), ", ".join("#%d %s->%s %dB" % (i, s["src"], s["dst"], len(s["data"]))
                                                             for i, s in enumerate(streams[:8])))]
    s = streams[stream or 0]
    payload = s["data"]
    if len(payload) > 8:
        n = struct.unpack("<I", payload[:4])[0]
        if 16 <= n <= len(payload) - 4 and n >= len(payload) - 4 - 64:
            notes.append("stream starts with a 4-byte length (%d): treated as a staged payload" % n)
            payload = payload[4:4 + n]
    notes.append("carved %d bytes from stream #%d (%s -> %s)" % (len(payload), stream or 0, s["src"], s["dst"]))
    return {"format": "pcap", "code": payload, "notes": notes}


# ----------------------------------------------------------------------
# entry point
# ----------------------------------------------------------------------

def load_sample(data, fmt="auto", name="sample.bin", entry_rva=None, stream=None):
    if fmt == "auto":
        if is_pe(data):
            fmt = "pe"
        elif is_pcap(data):
            fmt = "pcap"
        elif is_office(data):
            from .office import load_office
            return load_office(data, name)
        elif _printable_ratio(data) > 0.97:
            text = data.decode("latin-1")
            for f, parser in (("array", parse_array), ("hex", parse_hex), ("base64", parse_base64)):
                out = parser(text)
                if out:
                    return {"format": f, "code": out, "notes": ["decoded %d bytes from %s text" % (len(out), f)]}
            fmt = "raw"
        else:
            fmt = "raw"
    if fmt == "raw":
        return {"format": "raw", "code": data, "notes": []}
    if fmt == "pe":
        return load_pe(data, name, entry_rva)
    if fmt == "pcap":
        return load_pcap(data, stream)
    if fmt == "office":
        from .office import load_office
        return load_office(data, name)
    text = data.decode("latin-1")
    parser = {"hex": parse_hex, "base64": parse_base64, "array": parse_array}.get(fmt)
    if parser is None:
        raise InputError("unknown format %r" % fmt)
    out = parser(text)
    if not out:
        raise InputError("could not decode the input as %s" % fmt)
    return {"format": fmt, "code": out, "notes": ["decoded %d bytes from %s text" % (len(out), fmt)]}
