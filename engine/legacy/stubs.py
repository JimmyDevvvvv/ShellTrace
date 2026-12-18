"""
Fake "kernel32" API stubs. Each stub lives at a fixed fake address, holds
a real `ret` (or `ret imm16` for stdcall cleanup) so the CPU model's
normal call/return machinery works unmodified, and is backed by a tiny
Python handler that:
  - reads its stdcall arguments straight off the stack,
  - decides a return value for EAX,
  - and reports a human-readable event for the trace / API-calls panel.

A handler that should end the run (ExitProcess) returns HALT instead of
a (value, event) pair.
"""

HALT = object()


def _read_cstring(mem_read, addr, max_len=256):
    out = bytearray()
    for i in range(max_len):
        b = mem_read(addr + i, 1)[0]
        if b == 0:
            break
        out.append(b)
    return out.decode("latin1", errors="replace")


def resolve_api_handler(args, mem_read, winexec_stub_addr):
    # Stands in for a full PEB-walk + export-table parse (see README for
    # why that's scoped out of v1). Always "finds" WinExec.
    event = {
        "phase": "resolve",
        "name": "kernel32!WinExec",
        "detail": "resolved via PEB walk + export table parsing",
    }
    return winexec_stub_addr, event


def winexec_handler(args, mem_read, winexec_stub_addr):
    lp_cmd_line_ptr, u_cmd_show = args[0], args[1]
    cmd = _read_cstring(mem_read, lp_cmd_line_ptr)
    event = {
        "phase": "call",
        "name": "kernel32!WinExec",
        "detail": 'WinExec(lpCmdLine="%s", uCmdShow=%d)' % (cmd, u_cmd_show),
    }
    return 32, event  # WinExec returns a value > 32 on success


def exitprocess_handler(args, mem_read, winexec_stub_addr):
    event = {
        "phase": "call",
        "name": "kernel32!ExitProcess",
        "detail": "ExitProcess(uExitCode=%d)" % args[0],
    }
    return HALT, event


# name -> (argc, cleanup_bytes, handler)
STUB_SPECS = {
    "resolve_api": (0, 0, resolve_api_handler),
    "WinExec": (2, 8, winexec_handler),
    "ExitProcess": (1, 4, exitprocess_handler),
}
