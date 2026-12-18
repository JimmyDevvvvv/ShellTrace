"""
Builds the ShellTrace demo sample: an 8086-era-simple XOR-decoder stub,
gated by a PEB!BeingDebugged anti-emulation check, that decodes the
string "calc.exe\\0" in place and hands it to WinExec().

This mirrors real shellcode technique at a beginner-friendly scale:
  1. zero a counter, point ESI at an encoded blob
  2. read the classic PEB.BeingDebugged byte (0x7FFDF002 on 32-bit
     Windows) and bail out quietly if a debugger/emulator is detected
  3. single-byte XOR-decode the blob in place
  4. jump into the now-decoded buffer
  5. "resolve" kernel32!WinExec (abstracted behind one call -- see
     README for why a full PEB/export-table walk is out of scope for v1)
  6. call WinExec(decoded_string, 0)

Everything here is just-built, inert bytes: no real syscalls happen,
nothing leaves the emulator's fake address space, and the two APIs
referenced (WinExec / ExitProcess) are simulated in stubs.py.
"""

from .asm import Assembler, EAX, ECX, ESI

CODE_BASE = 0x00401000
DATA_BASE = 0x00402000          # the encoded blob lives here
BEINGDEBUGGED_ADDR = 0x7FFDF002  # classic 32-bit Windows PEB.BeingDebugged

# fake kernel32 stub addresses -- see engine/stubs.py for behavior
RESOLVE_API_STUB = 0x77E10000
WINEXEC_STUB = 0x77E10010
EXITPROCESS_STUB = 0x77E10020

PLAINTEXT = b"calc.exe\x00"   # 9 bytes, trailing NUL included
XOR_KEY = 0x41


def encoded_blob():
    return bytes(b ^ XOR_KEY for b in PLAINTEXT)


def _build_code_page():
    """The code page: decode loop + anti-debug gate. Lives at CODE_BASE."""
    a = Assembler(CODE_BASE)
    # Pre-seed labels for the two targets that live outside this page --
    # our mini-assembler only computes displacements between known labels,
    # so seeding these lets jmp_rel32/call_rel32 resolve them like any
    # other label, no manual byte-patching required.
    a.labels["payload"] = DATA_BASE + len(PLAINTEXT)  # payload code starts right after the 9-byte string buffer
    a.labels["exitprocess_stub"] = EXITPROCESS_STUB

    a.xor_r32_r32(ECX, ECX)                      # xor ecx, ecx
    a.mov_r8_imm8(1, len(PLAINTEXT))              # mov cl, 0x09   (1 == CL encoding)
    a.mov_r32_imm32(ESI, DATA_BASE)               # mov esi, DATA_BASE
    a.mov_al_moffs32(BEINGDEBUGGED_ADDR)          # mov al, [0x7FFDF002]
    a.test_r8_r8(0, 0)                            # test al, al    (0 == AL encoding)
    a.jnz_rel8("evasion")                         # jnz evasion

    a.label("decode_loop")
    a.xor_byte_ptr_esi_imm8(XOR_KEY)              # xor byte [esi], 0x41
    a.inc_r32(ESI)                                # inc esi
    a.loop_rel8("decode_loop")                    # loop decode_loop

    a.jmp_rel32("payload")                        # jmp DATA_BASE

    a.label("evasion")
    a.push_imm32(0)                               # push 0
    a.call_rel32("exitprocess_stub")              # call ExitProcess
    a.hlt()

    return a.assemble()


def _build_payload_page():
    """The bytes that live AT DATA_BASE once the blob decodes itself in
    place. Assembled separately since it's a different page/base address;
    the caller glues both pages into the emulator's memory map."""
    b = Assembler(DATA_BASE + len(PLAINTEXT))
    b.labels["resolve_stub"] = RESOLVE_API_STUB

    b.call_rel32("resolve_stub")               # call resolve_api -> eax = WinExec stub addr
    b.push_imm32(0)                            # push 0            (uCmdShow)
    b.push_imm32(DATA_BASE)                    # push DATA_BASE    (lpCmdLine -> decoded "calc.exe")
    b.call_eax()                               # call eax          (WinExec)
    b.hlt()

    return b.assemble()


def memory_image():
    """
    Returns a dict describing everything the engine needs to map:
      code: (CODE_BASE, bytes)
      data: (DATA_BASE, encoded_blob + payload_code)  -- one contiguous page
      being_debugged: (address, initial_byte)
    """
    code, code_labels = _build_code_page()
    payload_code, payload_labels = _build_payload_page()
    data_page = bytearray(encoded_blob()) + bytearray(payload_code)

    labels = dict(code_labels)
    labels.update(payload_labels)
    labels["payload"] = DATA_BASE + len(PLAINTEXT)

    return {
        "code": (CODE_BASE, code),
        "data": (DATA_BASE, bytes(data_page)),
        "being_debugged": (BEINGDEBUGGED_ADDR, 0x00),
        "labels": labels,
        "entry": CODE_BASE,
        "stubs": {
            RESOLVE_API_STUB: "resolve_api",
            WINEXEC_STUB: "WinExec",
            EXITPROCESS_STUB: "ExitProcess",
        },
    }
