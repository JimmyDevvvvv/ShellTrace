"""
Office document unpacking: pull the shellcode out of a macro document so
the emulator can run it.

This is the extraction (defensive) side only. It parses the container,
recovers the VBA macro source, and finds the shellcode a loader macro
carries -- a byte array (``Array(252, 232, ...)``), a hex string, or a
base64 blob -- plus the Win32 calls the macro uses to run it
(VirtualAlloc / RtlMoveMemory / CreateThread / Enum*). It never executes
VBA and never builds a document.

Containers handled:
  - OLE/CFB (.doc .xls .ppt, and vbaProject.bin): the VBA project streams
  - OOXML (.docm .xlsm .pptm ...): the zip's word/vbaProject.bin etc.
  - Word 2003 flat XML / MHTML: the VBA is base64 inside the XML

VBA source decompression uses oletools.olevba when installed; otherwise a
built-in MS-OVBA decompressor and CFB reader (olefile when present) are
used, so extraction works with no third-party packages.

    python3 -m engine.office sample.docm            # show what's inside
    python3 -m engine.run sample.docm               # extract and emulate
"""

import re
import struct
import zipfile
import zlib

OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")

from .inputs import InputError, parse_array, parse_hex, parse_base64

LOADER_APIS = ["VirtualAlloc", "VirtualProtect", "RtlMoveMemory", "CreateThread", "CreateRemoteThread",
               "WriteProcessMemory", "CreateUserThread", "QueueUserAPC", "EnumWindows", "EnumSystemLocales",
               "EnumChildWindows", "CallWindowProc", "DispatchMessage", "SetTimer", "memcpy", "ShellExecute",
               "WinExec", "URLDownloadToFile", "memset", "NtAllocateVirtualMemory"]
AUTOSTART = ["AutoOpen", "Auto_Open", "AutoExec", "AutoClose", "Document_Open", "Workbook_Open",
             "Document_Close", "Auto_Close", "Workbook_Activate", "Document_New"]


# --------------------------------------------------------------------------
# MS-OVBA decompression (MS-OVBA 2.4.1) and a tiny CFB reader
# --------------------------------------------------------------------------

def decompress(buf):
    """Decompress an MS-OVBA CompressedContainer (used by VBA module streams)."""
    if not buf or buf[0] != 0x01:
        return buf
    out = bytearray()
    i = 1
    n = len(buf)
    while i < n:
        header = struct.unpack_from("<H", buf, i)[0]
        i += 2
        size = (header & 0x0FFF) + 3
        compressed = (header & 0x8000) != 0
        end = i + size - 2
        if not compressed:
            out += buf[i:i + 4096]
            i += 4096
            continue
        start = len(out)
        while i < end and i < n:
            flags = buf[i]
            i += 1
            for bit in range(8):
                if i >= end or i >= n:
                    break
                if not (flags >> bit) & 1:
                    out.append(buf[i])
                    i += 1
                else:
                    token = struct.unpack_from("<H", buf, i)[0]
                    i += 2
                    pos = len(out) - start
                    bit_count = max(4, (pos - 1).bit_length())
                    length_mask = 0xFFFF >> bit_count
                    offset = (token >> (16 - bit_count)) + 1
                    length = (token & length_mask) + 3
                    src = len(out) - offset
                    for k in range(length):
                        out.append(out[src + k])
    return bytes(out)


class _MiniCFB(object):
    """Minimal read-only Compound File Binary reader (fallback when olefile is absent)."""

    def __init__(self, data):
        if data[:8] != bytes.fromhex("D0CF11E0A1B11AE1"):
            raise InputError("not an OLE compound file")
        self.data = data
        self.sector_shift = struct.unpack_from("<H", data, 30)[0]
        self.mini_shift = struct.unpack_from("<H", data, 32)[0]
        self.sector = 1 << self.sector_shift
        self.mini = 1 << self.mini_shift
        self.n_fat, self.first_dir, _, self.mini_cutoff, self.first_minifat, self.n_minifat, \
            self.first_difat, self.n_difat = struct.unpack_from("<IIIIIIII", data, 44)
        self._load_difat()
        self.fat = self._chain_array(self.difat)
        self._load_dir()
        self.minifat = self._chain_array(self._follow(self.first_minifat))

    def _sect(self, n):
        off = 512 + n * self.sector
        return self.data[off:off + self.sector]

    def _load_difat(self):
        self.difat = list(struct.unpack_from("<109I", self.data, 76))
        s = self.first_difat
        per = self.sector // 4 - 1
        while s not in (0xFFFFFFFE, 0xFFFFFFFF) and len(self.difat) < self.n_fat + 1000:
            blk = self._sect(s)
            vals = struct.unpack_from("<%dI" % (self.sector // 4), blk, 0)
            self.difat += list(vals[:per])
            s = vals[-1]
        self.difat = [d for d in self.difat if d not in (0xFFFFFFFF, 0xFFFFFFFE)][:self.n_fat]

    def _chain_array(self, sectors):
        out = []
        for s in sectors:
            out += list(struct.unpack_from("<%dI" % (self.sector // 4), self._sect(s), 0))
        return out

    def _follow(self, start):
        out = []
        s = start
        seen = set()
        while s not in (0xFFFFFFFE, 0xFFFFFFFF) and s not in seen:
            seen.add(s)
            out.append(s)
            s = self.fat[s] if s < len(self.fat) else 0xFFFFFFFE
        return out

    def _read_chain(self, start, size, mini=False):
        if mini:
            data = bytearray()
            s = start
            seen = set()
            while s not in (0xFFFFFFFE, 0xFFFFFFFF) and s not in seen:
                seen.add(s)
                off = s * self.mini
                data += self.mini_stream[off:off + self.mini]
                s = self.minifat[s] if s < len(self.minifat) else 0xFFFFFFFE
            return bytes(data[:size])
        out = bytearray()
        for s in self._follow(start):
            out += self._sect(s)
        return bytes(out[:size])

    def _load_dir(self):
        raw = b"".join(self._sect(s) for s in self._follow(self.first_dir))
        self.entries = []
        for off in range(0, len(raw), 128):
            e = raw[off:off + 128]
            if len(e) < 128:
                break
            nlen = struct.unpack_from("<H", e, 64)[0]
            if nlen == 0:
                self.entries.append(None)
                continue
            name = e[:nlen - 2].decode("utf-16-le", "replace")
            kind = e[66]
            start, = struct.unpack_from("<I", e, 116)
            size, = struct.unpack_from("<Q", e, 120)
            self.entries.append({"name": name, "kind": kind, "start": start, "size": size})
        root = next(x for x in self.entries if x and x["kind"] == 5)
        self.mini_stream = self._read_chain(root["start"], root["size"])
        self._paths()

    def _paths(self):
        # reconstruct paths via the red-black sibling/child tree
        root = next(i for i, x in enumerate(self.entries) if x and x["kind"] == 5)
        self.streams = {}

        def walk(idx, prefix):
            raw = b"".join(self._sect(s) for s in self._follow(self.first_dir))
            e = raw[idx * 128:idx * 128 + 128]
            left, right, child = struct.unpack_from("<III", e, 68)
            ent = self.entries[idx]
            for sib in (left, right):
                if sib != 0xFFFFFFFF and sib < len(self.entries):
                    walk(sib, prefix)
            if ent["kind"] == 2:
                self.streams["/".join(prefix + [ent["name"]])] = ent
            if child != 0xFFFFFFFF and child < len(self.entries):
                walk(child, prefix + ([ent["name"]] if ent["kind"] == 1 else []))
        rawroot = b"".join(self._sect(s) for s in self._follow(self.first_dir))
        child = struct.unpack_from("<I", rawroot, root * 128 + 76)[0]
        if child != 0xFFFFFFFF:
            walk(child, [])

    def read(self, path):
        e = self.streams[path]
        mini = e["size"] < self.mini_cutoff
        return self._read_chain(e["start"], e["size"], mini=mini)

    def list(self):
        return list(self.streams)


# --------------------------------------------------------------------------
# VBA extraction
# --------------------------------------------------------------------------

def _module_names_from_dir(dir_data):
    """(stream_name, text_offset) for each module, read from the VBA 'dir' stream."""
    mods = []
    cur = None
    i = 0
    n = len(dir_data)
    while i + 6 <= n:
        rid, size = struct.unpack_from("<HI", dir_data, i)
        if rid == 0x09:
            # PROJECTVERSION: Reserved field reads 4, but the record carries
            # 6 bytes (u32 major + u16 minor) per MS-OVBA 2.3.4.2.1.11.
            size = 6
        i += 6
        val = dir_data[i:i + size]
        i += size
        if rid == 0x1A:                                   # MODULESTREAMNAME
            cur = val.decode("latin-1", "replace")
        elif rid == 0x31 and cur is not None:             # MODULEOFFSET
            mods.append((cur, struct.unpack_from("<I", val, 0)[0]))
            cur = None
        elif rid == 0x10:
            break
    return mods


def _open_cfb(data):
    """(stream_paths, read_fn) using olefile when present, else the built-in reader."""
    try:
        import olefile
        ole = olefile.OleFileIO(data)
        return ["/".join(p) for p in ole.listdir()], lambda p: ole.openstream(p.split("/")).read()
    except ImportError:
        cfb = _MiniCFB(data)
        return cfb.list(), cfb.read


def _ppt_vba_storages(ppt_stream):
    """PowerPoint 97-2003 keeps the VBA project inside the 'PowerPoint Document'
    stream: an ExOleObjStg record (type 0x1011) holding a zlib-compressed OLE
    file (instance 1) or a raw one (instance 0). Yield each embedded OLE."""
    d = ppt_stream
    i = 0
    n = len(d)
    while i + 8 <= n:
        ver_inst, rtype, rlen = struct.unpack_from("<HHI", d, i)
        if rtype == 0x1011 and 4 < rlen <= n - i - 8:
            body = d[i + 8:i + 8 + rlen]
            inner = None
            if ver_inst >> 4 == 1:
                try:
                    # PowerPoint omits the zlib checksum: decompress leniently
                    inner = zlib.decompressobj().decompress(body[4:])
                except zlib.error:
                    inner = None
            else:
                inner = body
            if inner and inner[:8] == OLE_MAGIC:
                yield inner
        i += 1


def _vba_from_cfb(data, depth=0):
    """Return {module_name: source} from an OLE container that holds a VBA project."""
    streams, read = _open_cfb(data)
    dir_path = next((s for s in streams if s.lower().endswith("vba/dir")), None)
    if dir_path is None:
        # PowerPoint 97-2003: the project is compressed inside the document stream
        if depth == 0:
            ppt = next((s for s in streams if s.lower() == "powerpoint document"), None)
            if ppt is not None:
                out = {}
                for inner in _ppt_vba_storages(read(ppt)):
                    try:
                        out.update(_vba_from_cfb(inner, depth + 1))
                    except Exception:
                        continue
                return out
        return {}
    root = dir_path[:-3]
    dir_data = decompress(read(dir_path))
    out = {}
    for name, offset in _module_names_from_dir(dir_data):
        path = next((s for s in streams if s.lower() == (root + name).lower()), None) or \
            next((s for s in streams if s.split("/")[-1].lower() == name.lower()), None)
        if path is None:
            continue
        raw = read(path)
        out[name] = decompress(raw[offset:]).decode("latin-1", "replace")
    return out


def _vba_from_text_xml(data):
    """Word 2003 flat XML / MHTML: VBA project is base64 inside a macrosPresent doc."""
    text = data.decode("latin-1", "replace")
    out = {}
    for m in re.finditer(r"<w:binData[^>]*w:name=\"[^\"]*vbaProject\.bin\"[^>]*>([A-Za-z0-9+/=\s]+)</w:binData>", text):
        import base64
        try:
            out.update(_vba_from_cfb(base64.b64decode(re.sub(r"\s+", "", m.group(1)))))
        except Exception:
            pass
    return out


def extract_vba(data):
    """{module_name: source} for any supported container, or {}."""
    if data[:8] == bytes.fromhex("D0CF11E0A1B11AE1"):
        try:
            from oletools.olevba import VBA_Parser
            vp = VBA_Parser("x", data=data)
            out = {}
            if vp.detect_vba_macros():
                for _f, _s, name, code in vp.extract_macros():
                    out[name or "module"] = code
            vp.close()
            if out:
                return out
        except Exception:
            pass
        return _vba_from_cfb(data)
    if data[:2] == b"PK":
        try:
            from oletools.olevba import VBA_Parser
            vp = VBA_Parser("x", data=data)
            out = {}
            if vp.detect_vba_macros():
                for _f, _s, name, code in vp.extract_macros():
                    out[name or "module"] = code
            vp.close()
            if out:
                return out
        except Exception:
            pass
        zf = zipfile.ZipFile(__import__("io").BytesIO(data))
        for n in zf.namelist():
            if n.lower().endswith("vbaproject.bin"):
                try:
                    return _vba_from_cfb(zf.read(n))
                except Exception:
                    continue
        return {}
    if b"vbaProject.bin" in data[:200000] and (b"<?xml" in data[:200] or b"MIME" in data[:200]):
        return _vba_from_text_xml(data)
    return {}


# --------------------------------------------------------------------------
# Excel 4.0 / XLM macros and embedded objects
# --------------------------------------------------------------------------

# BOUNDSHEET sheet types (high byte of grbit) and visibility (low byte)
_SHEET_TYPE = {0: "worksheet", 1: "Excel 4.0 macro", 2: "chart", 6: "VBA module"}
_VIS = {0: "visible", 1: "hidden", 2: "very hidden"}
# Excel 4.0 macro functions that do something dangerous, by readable name
_XLM_DANGER = ["EXEC", "CALL", "REGISTER", "FOPEN", "FWRITE", "FWRITELN", "HALT", "RUN", "WORKBOOK.HIDE",
               "GET.WORKSPACE", "FILE.DELETE", "WAIT"]


def _biff_records(stream):
    """Yield (rectype, data) from a BIFF stream, merging CONTINUE records."""
    i = 0
    n = len(stream)
    last = None
    while i + 4 <= n:
        rt, ln = struct.unpack_from("<HH", stream, i)
        body = stream[i + 4:i + 4 + ln]
        i += 4 + ln
        if rt == 0x003C and last is not None:        # CONTINUE: extend the previous record
            last[1].extend(body)
            continue
        if last is not None:
            yield last[0], bytes(last[1])
        last = (rt, bytearray(body))
    if last is not None:
        yield last[0], bytes(last[1])


def _biff_sheets(stream):
    """BOUNDSHEET records -> [{name, type, visibility, macro}]."""
    out = []
    for rt, body in _biff_records(stream):
        if rt != 0x0085 or len(body) < 8:            # BOUNDSHEET
            continue
        grbit = struct.unpack_from("<H", body, 4)[0]
        vis = _VIS.get(grbit & 0xFF, "0x%X" % (grbit & 0xFF))
        stype = _SHEET_TYPE.get((grbit >> 8) & 0xFF, "0x%X" % ((grbit >> 8) & 0xFF))
        name = _biff_shortstring(body, 6)
        out.append({"name": name, "type": stype, "visibility": vis, "macro": stype == "Excel 4.0 macro"})
    return out


def _biff_shortstring(body, off):
    if off >= len(body):
        return ""
    ln = body[off]
    flags = body[off + 1] if off + 1 < len(body) else 0
    raw = body[off + 2:]
    try:
        if flags & 1:
            return raw[:ln * 2].decode("utf-16-le", "replace")
        return raw[:ln].decode("latin-1", "replace")
    except Exception:
        return ""


def _biff_strings(stream):
    """Readable strings from the SST (shared string table) and LABEL cells --
    XLM payloads (URLs, commands) usually sit here as string constants."""
    out = []
    for rt, body in _biff_records(stream):
        if rt == 0x00FC:                              # SST
            try:
                cnt = struct.unpack_from("<I", body, 4)[0]
                pos = 8
                for _ in range(min(cnt, 100000)):
                    if pos + 3 > len(body):
                        break
                    clen = struct.unpack_from("<H", body, pos)[0]
                    flags = body[pos + 2]
                    pos += 3
                    wide = flags & 1
                    nb = clen * 2 if wide else clen
                    s = body[pos:pos + nb].decode("utf-16-le" if wide else "latin-1", "replace")
                    out.append(s)
                    pos += nb
            except Exception:
                pass
        elif rt in (0x0204, 0x00D6):                  # LABEL, RSTRING
            s = _biff_shortstring(body, 6)
            if s:
                out.append(s)
    return [s for s in out if s and any(32 <= ord(c) < 127 for c in s)]


def extract_xlm(data):
    """Detect and summarise Excel 4.0 (XLM) macros in a .xls/.xlsm.

    Returns {} if none, else {macro_sheets, hidden_macro_sheets, auto_exec,
    strings, suspicious, decoded (if oletools), source}. ShellTrace does not
    evaluate XLM formulas; it reports the macro sheets (hidden ones especially),
    the auto-exec entry points, the dangerous functions present, and the string
    constants the formulas draw on -- which is where URLs and commands live."""
    if data[:8] != OLE_MAGIC:
        return {}
    streams, read = _open_cfb(data)
    wb = next((s for s in streams if s.lower() in ("workbook", "book")), None)
    if wb is None:
        return {}
    try:
        stream = read(wb)
    except Exception:
        return {}
    sheets = _biff_sheets(stream)
    macro_sheets = [s for s in sheets if s["macro"]]
    if not macro_sheets:
        # a workbook with no Excel-4 macro sheet has no XLM
        return {}
    strings = _biff_strings(stream)
    auto = sorted({s for s in strings if re.match(r"auto_(open|close|activate|deactivate)", s, re.I)})
    blob = "\n".join(strings)
    suspicious = sorted({fn for fn in _XLM_DANGER if re.search(r"\b" + re.escape(fn) + r"\b", blob, re.I)})
    out = {"macro_sheets": [{"name": s["name"], "visibility": s["visibility"]} for s in macro_sheets],
           "hidden_macro_sheets": [s["name"] for s in macro_sheets if s["visibility"] != "visible"],
           "auto_exec": auto, "strings": strings[:400], "suspicious": suspicious, "source": "biff"}
    try:                                              # richer decode if oletools is installed
        from oletools.olevba import VBA_Parser
        vp = VBA_Parser("x", data=data)
        dec = []
        if vp.detect_xlm_macros():
            for _t, _f, _n, code in vp.xlm_macros_iter() if hasattr(vp, "xlm_macros_iter") else []:
                dec.append(code)
        vp.close()
        if dec:
            out["decoded"] = dec[:400]
            out["source"] = "oletools"
    except Exception:
        pass
    return out


def embedded_objects(data):
    """Non-VBA embedded objects in an OLE container: an OLE Package or an
    embedded executable (the 'double-click to run' / packager technique)."""
    if data[:8] != OLE_MAGIC:
        return []
    streams, read = _open_cfb(data)
    out = []
    for s in streams:
        base = s.split("/")[-1].lower()
        if base in ("\x01ole10native", "ole10native", "package") or "objectpool" in s.lower():
            try:
                blob = read(s)
            except Exception:
                continue
            kind = "OLE Package / packaged object"
            mz = blob.find(b"MZ")
            if 0 <= mz < 4096 and b"PE\x00\x00" in blob[mz:mz + 4096]:
                kind = "embedded Windows executable (PE)"
            out.append({"stream": s, "bytes": len(blob), "kind": kind})
        elif base not in ("worddocument", "workbook", "book") and not base.startswith("__"):
            try:
                blob = read(s)
            except Exception:
                continue
            if blob[:2] == b"MZ" and b"PE\x00\x00" in blob[:8192]:
                out.append({"stream": s, "bytes": len(blob), "kind": "embedded Windows executable (PE)"})
    return out


# --------------------------------------------------------------------------
# shellcode out of the macro source
# --------------------------------------------------------------------------

def _strip_vba(src):
    """Join line continuations and drop comments and string concatenation noise."""
    src = re.sub(r"\s_\r?\n", " ", src)
    lines = []
    for line in src.splitlines():
        line = re.sub(r"^\s*'.*$", "", line)
        line = re.sub(r"\bRem\s.*$", "", line, flags=re.I)
        lines.append(line)
    text = "\n".join(lines)
    # VBA string concatenation of hex/base64 literals: "AB" & "CD" -> "ABCD"
    text = re.sub(r"\"\s*&\s*(Chr\$?\()?\s*\"", "", text)
    return text


def _shellcode_from_vba(sources):
    """Find the shellcode a loader macro carries. Returns (bytes, how, notes)."""
    joined = "\n".join(sources.values())
    text = _strip_vba(joined)
    candidates = []

    # 1) byte arrays: Array(252, 232, ...), possibly built across several statements
    arr = parse_array(text)
    if arr and len(arr) >= 16:
        candidates.append((arr, "VBA byte array (%d bytes)" % len(arr)))

    # 2) a long hex string literal
    for m in re.finditer(r"\"([0-9A-Fa-f]{32,})\"", text):
        out = parse_hex(m.group(1))
        if out and len(out) >= 16:
            candidates.append((out, "hex string literal (%d bytes)" % len(out)))

    # 3) a long base64 string literal
    for m in re.finditer(r"\"([A-Za-z0-9+/]{40,}={0,2})\"", text):
        out = parse_base64(m.group(1))
        if out and len(out) >= 16 and (out[0] in (0xFC, 0xE8, 0x90, 0x55, 0x48, 0x31) or len(out) > 200):
            candidates.append((out, "base64 string literal (%d bytes)" % len(out)))

    candidates.sort(key=lambda c: -len(c[0]))
    apis = sorted({a for a in LOADER_APIS if re.search(r"\b%s\b" % re.escape(a), joined)})
    autos = sorted({a for a in AUTOSTART if re.search(r"\b%s\b" % re.escape(a), joined, re.I)})
    notes = []
    if autos:
        notes.append("autostart macro(s): " + ", ".join(autos))
    if apis:
        notes.append("loader calls: " + ", ".join(apis))
    if not candidates:
        return None, None, notes
    return candidates[0][0], candidates[0][1], notes


def _xlm_summary_line(xlm):
    bits = ["Excel 4.0 / XLM macro"]
    if xlm.get("hidden_macro_sheets"):
        bits.append("hidden macro sheet(s): " + ", ".join(xlm["hidden_macro_sheets"]))
    if xlm.get("auto_exec"):
        bits.append("auto-exec: " + ", ".join(xlm["auto_exec"]))
    if xlm.get("suspicious"):
        bits.append("functions: " + ", ".join(xlm["suspicious"]))
    return "; ".join(bits)


def office_report(data):
    """Static view of an Office document: VBA modules, XLM macros, embedded
    objects. Does not emulate; safe to call on any Office file."""
    try:
        vba = extract_vba(data)
    except Exception:
        vba = {}
    try:
        xlm = extract_xlm(data)
    except Exception:
        xlm = {}
    try:
        emb = embedded_objects(data)
    except Exception:
        emb = []
    return {"vba": vba, "xlm": xlm, "embedded": emb}


def load_office(data, name="sample"):
    sources = extract_vba(data)
    xlm = extract_xlm(data)
    emb = embedded_objects(data)
    extra_notes = []
    if xlm:
        extra_notes.append(_xlm_summary_line(xlm))
    for e in emb:
        extra_notes.append("embedded object in %s: %s (%d bytes)" % (e["stream"], e["kind"], e["bytes"]))
    if not sources:
        detail = ("no VBA macros found in this document" if not (xlm or emb)
                  else "no VBA shellcode, but found: " + "; ".join(extra_notes))
        raise InputError(detail + (" (it may be clean, encrypted, use Excel4/XLM macros, or embed "
                                   "an object rather than VBA)" if not (xlm or emb) else
                                   ". XLM formulas are reported, not emulated."),
                         static={"xlm": xlm, "embedded": emb} if (xlm or emb) else None)
    code, how, notes = _shellcode_from_vba(sources)
    pre = ["VBA project: %d module(s) [%s]" % (len(sources), ", ".join(sorted(sources)))] + notes + extra_notes
    if code is None:
        raise InputError("found VBA macros but no embedded shellcode (array/hex/base64). "
                         "Modules: %s. %s" % (", ".join(sorted(sources)), "; ".join(notes + extra_notes)),
                         static={"vba": sources, "xlm": xlm, "embedded": emb})
    return {"format": "office", "code": bytes(code), "notes": pre + ["extracted shellcode: " + how],
            "vba": sources, "xlm": xlm, "embedded": emb}


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Show the VBA and any shellcode inside an Office document.")
    ap.add_argument("doc")
    ap.add_argument("--source", action="store_true", help="print the macro source")
    a = ap.parse_args(argv)
    with open(a.doc, "rb") as f:
        data = f.read()
    rep = office_report(data)
    sources = rep["vba"]
    if sources:
        print("%d VBA module(s): %s" % (len(sources), ", ".join(sorted(sources))))
        code, how, notes = _shellcode_from_vba(sources)
        for n in notes:
            print("  " + n)
        if code:
            print("  shellcode: %s -> %d bytes, starts %s" % (how, len(code), code[:8].hex()))
        if a.source:
            for nm, src in sources.items():
                print("\n==== %s ====\n%s" % (nm, src))
    xlm = rep["xlm"]
    if xlm:
        print("XLM / Excel 4.0 macros: " + _xlm_summary_line(xlm))
        for s in xlm.get("macro_sheets", []):
            print("  macro sheet: %s (%s)" % (s["name"], s["visibility"]))
        if xlm.get("decoded"):
            print("  decoded %d XLM formula chunk(s) (oletools)" % len(xlm["decoded"]))
    for e in rep["embedded"]:
        print("embedded object: %s in %s (%d bytes)" % (e["kind"], e["stream"], e["bytes"]))
    if not (sources or xlm or rep["embedded"]):
        print("no VBA, XLM, or embedded objects found")


if __name__ == "__main__":
    main()
