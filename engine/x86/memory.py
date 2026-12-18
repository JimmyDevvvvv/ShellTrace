"""
Sparse, page-based memory for the x86-32 emulator.

- Pages are 4 KiB bytearrays keyed by page number, so mapping large,
  mostly-empty regions (stack, heap, fake DLL images) costs nothing until
  something is written there.
- Every mapped range is also kept as a named region (for memory-map views,
  multi-stage detection, and "what is at this address" lookups).
- A write journal can be switched on to record old bytes before each write;
  rollback() restores them. Ghost-path previews use this so they can run
  real code down an untaken branch and then undo every side effect.
- A per-step write log records (addr, old, new) so the trace can show what
  an instruction changed.
"""

PAGE = 0x1000
PAGE_MASK = ~(PAGE - 1) & 0xFFFFFFFF


class MemFault(Exception):
    def __init__(self, addr, access):
        self.addr = addr & 0xFFFFFFFF
        self.access = access  # 'read' | 'write' | 'exec'
        Exception.__init__(self, "unmapped %s at 0x%08X" % (access, self.addr))


class Region(object):
    __slots__ = ("base", "size", "name", "perms", "kind")

    def __init__(self, base, size, name, perms, kind):
        self.base = base
        self.size = size
        self.name = name
        self.perms = perms
        self.kind = kind

    @property
    def end(self):
        return self.base + self.size

    def contains(self, addr):
        return self.base <= addr < self.base + self.size

    def as_dict(self):
        return {"base": "0x%08X" % self.base, "size": self.size, "name": self.name,
                "perms": self.perms, "kind": self.kind}


class Memory(object):
    def __init__(self):
        self.pages = {}
        self.regions = []
        self.journal = None
        self.write_log = []
        self.log_writes = True
        # Pages that received a write after being mapped; with executable
        # regions this is how a later phase spots freshly-unpacked code.
        self.dirty_pages = set()
        # Change counters so a mirror (the Unicorn backend) can resync only
        # the pages that changed since it last looked.
        self.gen = 0
        self.page_gen = {}

    # -- mapping -------------------------------------------------------

    def map(self, base, size, name="", perms="rwx", kind="data", data=None):
        base &= 0xFFFFFFFF
        start = base & PAGE_MASK
        end = (base + max(size, 1) + PAGE - 1) & PAGE_MASK
        self.gen += 1
        for p in range(start >> 12, end >> 12):
            if p not in self.pages:
                self.pages[p] = bytearray(PAGE)
                self.page_gen[p] = self.gen
        region = Region(base, size, name, perms, kind)
        self.regions.append(region)
        if data:
            self._raw_write(base, bytes(data))
        return region

    def is_mapped(self, addr):
        return ((addr & 0xFFFFFFFF) >> 12) in self.pages

    def region_at(self, addr):
        for r in reversed(self.regions):
            if r.contains(addr):
                return r
        return None

    def find_free(self, size, start=0x00500000, align=0x10000, limit=0x7FFE0000):
        size = (size + PAGE - 1) & PAGE_MASK
        addr = (start + align - 1) & ~(align - 1)
        while addr + size < limit:
            if all(((addr + off) >> 12) not in self.pages for off in range(0, size, PAGE)):
                return addr
            addr += align
        raise MemFault(start, "alloc")

    # -- raw access ----------------------------------------------------

    def _raw_write(self, addr, data):
        pages = self.pages
        self.gen += 1
        gen = self.gen
        pg = self.page_gen
        i = 0
        n = len(data)
        while i < n:
            a = (addr + i) & 0xFFFFFFFF
            page = pages.get(a >> 12)
            if page is None:
                raise MemFault(a, "write")
            off = a & 0xFFF
            chunk = min(n - i, PAGE - off)
            page[off:off + chunk] = data[i:i + chunk]
            pg[a >> 12] = gen
            i += chunk

    def read(self, addr, n):
        addr &= 0xFFFFFFFF
        off = addr & 0xFFF
        if off + n <= PAGE:
            page = self.pages.get(addr >> 12)
            if page is None:
                raise MemFault(addr, "read")
            return bytes(page[off:off + n])
        out = bytearray()
        i = 0
        while i < n:
            a = (addr + i) & 0xFFFFFFFF
            page = self.pages.get(a >> 12)
            if page is None:
                raise MemFault(a, "read")
            o = a & 0xFFF
            chunk = min(n - i, PAGE - o)
            out += page[o:o + chunk]
            i += chunk
        return bytes(out)

    def read_avail(self, addr, n):
        """Up to n bytes starting at addr, stopping at the first unmapped page."""
        addr &= 0xFFFFFFFF
        out = bytearray()
        i = 0
        while i < n:
            a = (addr + i) & 0xFFFFFFFF
            page = self.pages.get(a >> 12)
            if page is None:
                break
            o = a & 0xFFF
            chunk = min(n - i, PAGE - o)
            out += page[o:o + chunk]
            i += chunk
        if not out:
            raise MemFault(addr, "exec")
        return bytes(out)

    def write(self, addr, data):
        addr &= 0xFFFFFFFF
        data = bytes(data)
        if self.journal is not None or self.log_writes:
            old = self.read(addr, len(data))
            if self.journal is not None:
                self.journal.append((addr, old))
            if self.log_writes:
                self.write_log.append((addr, old, data))
        self._raw_write(addr, data)
        for p in range(addr >> 12, ((addr + len(data) - 1) >> 12) + 1):
            self.dirty_pages.add(p)

    # -- typed helpers -------------------------------------------------

    def u8(self, addr):
        return self.read(addr, 1)[0]

    def u16(self, addr):
        b = self.read(addr, 2)
        return b[0] | (b[1] << 8)

    def u32(self, addr):
        return int.from_bytes(self.read(addr, 4), "little")

    def read_int(self, addr, size):
        return int.from_bytes(self.read(addr, size), "little")

    def write_int(self, addr, value, size):
        self.write(addr, (value & ((1 << (size * 8)) - 1)).to_bytes(size, "little"))

    def w32(self, addr, value):
        self.write_int(addr, value, 4)

    def cstring(self, addr, max_len=1024):
        out = bytearray()
        for i in range(max_len):
            try:
                b = self.u8(addr + i)
            except MemFault:
                break
            if b == 0:
                break
            out.append(b)
        return out.decode("latin-1")

    def wstring(self, addr, max_len=1024):
        out = []
        for i in range(max_len):
            try:
                c = self.u16(addr + 2 * i)
            except MemFault:
                break
            if c == 0:
                break
            out.append(chr(c))
        return "".join(out)

    # -- journal (undo) for ghost previews -----------------------------

    def begin_journal(self):
        self.journal = []

    def rollback(self):
        journal, self.journal = self.journal, None
        if journal:
            for addr, old in reversed(journal):
                self._raw_write(addr, old)

    def end_journal(self):
        self.journal = None

    def take_write_log(self):
        log, self.write_log = self.write_log, []
        return log
