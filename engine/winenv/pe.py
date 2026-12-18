"""
Builds minimal but structurally real PE32 images for the fake DLLs.

Shellcode that resolves APIs itself (PEB walk -> DllBase -> e_lfanew ->
export directory -> AddressOfNames/AddressOfNameOrdinals/AddressOfFunctions)
needs those structures to exist at the right offsets with the right
contents. These images have:

  - an MZ header with e_lfanew
  - PE signature, COFF file header, PE32 optional header (DataDirectory[0]
    = export directory, so [PE+0x78] is the export RVA as shellcode expects)
  - one section header
  - an export directory with sorted names, ordinals and function RVAs
  - a 16-byte code slot per export, filled with an ordinary hot-patchable
    prologue (mov edi,edi / push ebp / mov ebp,esp), so code that peeks at
    an API's first bytes (hook detection) sees what it would on Windows.

The emulator intercepts execution when EIP reaches a slot; the bytes there
are never actually run.
"""

import struct

SLOT = 16
CODE_RVA = 0x10000
PROLOGUE = bytes([0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x5D, 0xC3]) + b"\xCC" * (SLOT - 7)


PROLOGUE64 = bytes([0x48, 0x89, 0x5C, 0x24, 0x08, 0x57, 0x48, 0x83, 0xEC, 0x20, 0xC3]) + b"\xCC" * (SLOT - 11)
PROLOGUE_ARM64 = bytes.fromhex("fd7bbfa9fd030091c0035fd6") + b"\x00" * (SLOT - 12)


def _canon(nm):
    return "Nt" + nm[2:] if nm.startswith("Zw") else nm


def build_image(dll_name, base, export_names, internal_names=(), is_dll=True, machine="x86", syscalls=None,
                sys_argc=None, wow64=True):
    """machine: x86 (PE32), x64 or arm64 (PE32+: export directory at [PE+0x88]).
    syscalls: {NtName: ssn} -- those exports (and their Zw aliases) point at
    real syscall stubs laid out in SSN order (see syscalls.py).
    Returns (image_bytes, size_of_image, {name: addr}, {internal_name: addr}, layout)."""
    syscalls = syscalls or {}
    names = sorted(set(export_names))
    n = len(names)
    regular = [nm for nm in names if _canon(nm) not in syscalls]
    reg_index = {nm: i for i, nm in enumerate(regular)}
    exp_rva = 0x1000
    # export directory layout
    dir_size = 40
    funcs_rva = exp_rva + dir_size
    names_rva = funcs_rva + 4 * n
    ords_rva = names_rva + 4 * n
    strings_rva = ords_rva + 2 * n
    strings = bytearray()
    name_rvas = []
    for nm in names:
        name_rvas.append(strings_rva + len(strings))
        strings += nm.encode("ascii") + b"\x00"
    dllname_rva = strings_rva + len(strings)
    strings += dll_name.encode("ascii") + b"\x00"
    exp_end = strings_rva + len(strings)
    if exp_end > CODE_RVA:
        raise ValueError("export table too large")

    total_slots = len(regular) + len(internal_names)
    code_size = total_slots * SLOT
    sys_rva = sys_stride = sys_count = 0
    if syscalls:
        from .syscalls import stub_stride
        sys_stride = stub_stride(machine)
        sys_rva = (CODE_RVA + code_size + 0xFF) & ~0xFF
        sys_count = max(syscalls.values()) + 1
        code_size = sys_rva + sys_stride * sys_count - CODE_RVA
    size_of_image = (CODE_RVA + code_size + 0xFFF) & ~0xFFF
    img = bytearray(size_of_image)

    # DOS header
    img[0:2] = b"MZ"
    struct.pack_into("<I", img, 0x3C, 0x80)
    img[0x40:0x40 + 39] = b"This program cannot be run in DOS mode.\r"[:39]
    # PE header
    pe = 0x80
    img[pe:pe + 4] = b"PE\x00\x00"
    characteristics = 0x2102 if is_dll else 0x0102
    pe64 = machine != "x86"
    mcode = {"x86": 0x14C, "x64": 0x8664, "arm64": 0xAA64}[machine]
    opt_size = 0xF0 if pe64 else 0xE0
    struct.pack_into("<HHIIIHH", img, pe + 4, mcode, 1, 0x5F3A1C20, 0, 0, opt_size,
                     characteristics | (0x20 if pe64 else 0))
    opt = pe + 24
    struct.pack_into("<HBB", img, opt, 0x20B if pe64 else 0x10B, 14, 0)   # Magic, linker version
    struct.pack_into("<III", img, opt + 4, code_size, 0x1000, 0)  # SizeOfCode, init, uninit
    struct.pack_into("<I", img, opt + 16, 0)                     # AddressOfEntryPoint
    struct.pack_into("<I", img, opt + 20, CODE_RVA)              # BaseOfCode
    if pe64:
        struct.pack_into("<Q", img, opt + 24, base)              # ImageBase (8 bytes, no BaseOfData)
    else:
        struct.pack_into("<I", img, opt + 24, 0x1000)            # BaseOfData
        struct.pack_into("<I", img, opt + 28, base)              # ImageBase
    struct.pack_into("<II", img, opt + 32, 0x1000, 0x200)        # Section/File alignment
    struct.pack_into("<HHHHHH", img, opt + 40, 10, 0, 10, 0, 6, 1)
    struct.pack_into("<I", img, opt + 56, size_of_image)         # SizeOfImage
    struct.pack_into("<I", img, opt + 60, 0x400)                 # SizeOfHeaders
    struct.pack_into("<HH", img, opt + 68, 3 if is_dll else 2, 0x4140)
    if pe64:
        struct.pack_into("<QQQQ", img, opt + 72, 0x40000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<I", img, opt + 108, 16)               # NumberOfRvaAndSizes
        dd = opt + 112
    else:
        struct.pack_into("<IIII", img, opt + 72, 0x40000, 0x1000, 0x100000, 0x1000)
        struct.pack_into("<I", img, opt + 92, 16)                # NumberOfRvaAndSizes
        dd = opt + 96
    if n:
        struct.pack_into("<II", img, dd, exp_rva, exp_end - exp_rva)  # DataDirectory[0]
    # section header
    sh = opt + opt_size
    img[sh:sh + 8] = b".text\x00\x00\x00"
    struct.pack_into("<IIII", img, sh + 8, size_of_image - 0x1000, 0x1000, size_of_image - 0x1000, 0x400)
    struct.pack_into("<I", img, sh + 36, 0x60000020)

    prologue = {"x86": PROLOGUE, "x64": PROLOGUE64, "arm64": PROLOGUE_ARM64}[machine]
    exports = {}
    if n:
        struct.pack_into("<IIHHIIIIIII", img, exp_rva, 0, 0x5F3A1C20, 0, 0, dllname_rva,
                         1, n, n, funcs_rva, names_rva, ords_rva)
        for i, nm in enumerate(names):
            if nm in reg_index:
                slot_rva = CODE_RVA + reg_index[nm] * SLOT
                img[slot_rva:slot_rva + SLOT] = prologue
            else:
                slot_rva = sys_rva + sys_stride * syscalls[_canon(nm)]
            struct.pack_into("<I", img, funcs_rva + 4 * i, slot_rva)
            struct.pack_into("<I", img, names_rva + 4 * i, name_rvas[i])
            struct.pack_into("<H", img, ords_rva + 2 * i, i)
            exports[nm] = base + slot_rva
        img[strings_rva:strings_rva + len(strings)] = strings

    internals = {}
    for j, nm in enumerate(internal_names):
        slot_rva = CODE_RVA + (len(regular) + j) * SLOT
        img[slot_rva:slot_rva + SLOT] = prologue
        internals[nm] = base + slot_rva
    if syscalls:
        from .syscalls import stub_bytes
        gate = internals.get("Wow64Transition", 0) if (machine == "x86" and wow64) else 0
        argc = sys_argc or {}
        for ssn in range(sys_count):
            nm = None
            for k, v in syscalls.items():
                if v == ssn:
                    nm = k
                    break
            off = sys_rva + sys_stride * ssn
            img[off:off + sys_stride] = stub_bytes(machine, ssn, argc.get(nm, 0) if nm else 0, gate)[:sys_stride]
    layout = {"pe": pe, "exp_rva": exp_rva, "exp_end": exp_end, "n": n, "funcs_rva": funcs_rva,
              "names_rva": names_rva, "ords_rva": ords_rva, "names": names,
              "name_rvas": name_rvas, "code_rva": CODE_RVA, "sys_rva": sys_rva, "sys_stride": sys_stride,
              "sys_count": sys_count}
    return bytes(img), size_of_image, exports, internals, layout
