import sys, struct, re; import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import keystone

def make_driver(asm_fn, funcs, base=0x10000000):
    """Build a PE32+ native-subsystem driver importing `funcs` from ntoskrnl.exe.
    asm_fn(iat) -> asm source; iat maps func name -> absolute IAT VA."""
    falign, salign = 0x200, 0x1000
    text_rva = 0x1000
    idata_rva = 0x3000
    n = len(funcs)
    desc = idata_rva
    ilt = idata_rva + 40
    iat = ilt + 8 * (n + 1)
    names = iat + 8 * (n + 1)
    blob = bytearray()
    name_rvas = {}
    cur = names
    for f in funcs:
        name_rvas[f] = cur
        entry = struct.pack("<H", 0) + f.encode() + b"\x00"
        if len(entry) % 2: entry += b"\x00"
        blob += entry
        cur += len(entry)
    dllname_rva = cur
    blob += b"ntoskrnl.exe\x00"
    cur += 13
    idata = bytearray()
    idata += struct.pack("<IIIII", ilt, 0, 0, dllname_rva, iat)   # descriptor
    idata += struct.pack("<IIIII", 0, 0, 0, 0, 0)                 # null descriptor
    for f in funcs: idata += struct.pack("<Q", name_rvas[f])
    idata += struct.pack("<Q", 0)
    for f in funcs: idata += struct.pack("<Q", name_rvas[f])
    idata += struct.pack("<Q", 0)
    idata += blob
    iat_va = {f: base + iat + 8 * i for i, f in enumerate(funcs)}
    code = bytes(keystone.Ks(keystone.KS_ARCH_X86, keystone.KS_MODE_64).asm(
        "\n".join(re.sub(r"\s#.*$","",l) for l in asm_fn(iat_va).splitlines()), base + text_rva)[0])
    text_raw = code + b"\x00" * (-len(code) % falign)
    idata_raw = bytes(idata) + b"\x00" * (-len(idata) % falign)
    size_img = (idata_rva + len(idata_raw) + salign - 1) & ~(salign - 1)
    dos = b"MZ" + b"\x00"*58 + struct.pack("<I", 0x40)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)   # 2 sections, DLL|driver chars
    opt = struct.pack("<HBBIIIII", 0x20B, 0, 0, len(text_raw), len(idata_raw), 0, text_rva, text_rva)
    opt += struct.pack("<QII", base, salign, falign)
    opt += struct.pack("<HHHHHHIIIIHH", 6,0,0,0,6,0, 0, size_img, 0x400, 0, 1, 0)   # Subsystem=1 (native)
    opt += struct.pack("<QQQQII", 0x100000,0x1000,0x100000,0x1000, 0, 16)
    dirs = [(0,0)]*16
    dirs[1] = (idata_rva, len(idata))                 # import
    dirs[12] = (iat, 8*(n+1))                          # IAT
    for d in dirs: opt += struct.pack("<II", *d)
    sec = b".text\x00\x00\x00" + struct.pack("<IIIIIIHHI", len(code), text_rva, len(text_raw), 0x400, 0,0,0,0, 0x60000020)
    sec += b".idata\x00\x00" + struct.pack("<IIIIIIHHI", len(idata), idata_rva, len(idata_raw), 0x400+len(text_raw), 0,0,0,0, 0xC0000040)
    hdr = dos + b"PE\x00\x00" + coff + opt + sec
    hdr += b"\x00" * (0x400 - len(hdr))
    return bytes(hdr) + text_raw + idata_raw

def sample_driver():
    def asm(iat):
        return f"""
          # DriverEntry(rcx=DriverObject, rdx=RegistryPath)
          push rsi
          push rdi
          mov rsi, rcx                    # DriverObject
          sub rsp, 0x40
          # ExAllocatePoolWithTag(NonPagedPool=0, 0x1000, 'tag1')
          xor ecx, ecx
          mov edx, 0x1000
          mov r8d, 0x31676174
          mov rax, {iat['ExAllocatePoolWithTag']}
          call qword ptr [rax]
          mov rdi, rax
          # PsSetCreateProcessNotifyRoutine(cb, FALSE)
          lea rcx, [rip+notify_cb]
          xor edx, edx
          mov rax, {iat['PsSetCreateProcessNotifyRoutine']}
          call qword ptr [rax]
          # set DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] and DriverUnload
          lea rax, [rip+dispatch]
          mov qword ptr [rsi+0x70+14*8], rax
          lea rax, [rip+unload]
          mov qword ptr [rsi+0x68], rax
          add rsp, 0x40
          pop rdi
          pop rsi
          xor eax, eax                    # STATUS_SUCCESS
          ret
        dispatch:
          # DeviceControl(rcx=DeviceObject, rdx=Irp): resolve a kernel routine, then DbgPrint
          sub rsp, 0x28
          mov rax, {iat['DbgPrint']}
          lea rcx, [rip+msg]
          call qword ptr [rax]
          add rsp, 0x28
          xor eax, eax
          ret
        unload:
          xor eax, eax
          ret
        notify_cb:
          # (rcx=parent, rdx=pid, r8=create): just return
          ret
        msg: .byte 0x68,0x69,0x00
        """
    funcs = ["ExAllocatePoolWithTag","PsSetCreateProcessNotifyRoutine","DbgPrint"]
    return make_driver(asm, funcs)

