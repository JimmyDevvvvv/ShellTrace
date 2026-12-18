; ---------------------------------------------------------------------
; find_api(hash) -> eax   (stdcall, 1 argument)
;
; Resolves an API by hash the way most position-independent shellcode
; does: walk PEB->Ldr->InMemoryOrderModuleList, hash each module's
; BaseDllName (UTF-16, uppercased, MaximumLength bytes, ROR13), walk the
; module's export table hashing each name (ROR13, including the NUL),
; and compare module_hash + name_hash with the argument.
; Returns the function address, or 0 if nothing matched.
; Written for ShellTrace's test samples.
; ---------------------------------------------------------------------
find_api:
    push ebp
    mov ebp, esp
    sub esp, 16                 ; [ebp-4] list head, [ebp-8] module hash, [ebp-12] export dir
    push ebx
    push esi
    push edi
    xor eax, eax
    mov edx, [fs:eax+0x30]      ; PEB
    mov edx, [edx+0x0C]         ; PEB->Ldr
    lea ecx, [edx+0x14]         ; &InMemoryOrderModuleList (list head)
    mov [ebp-4], ecx
    mov edx, [ecx]              ; first module (InMemoryOrderLinks)
.next_module:
    cmp edx, [ebp-4]
    je .not_found
    mov esi, [edx+0x28]         ; BaseDllName.Buffer
    movzx ecx, word [edx+0x26]  ; BaseDllName.MaximumLength
    xor edi, edi
.mod_char:
    xor eax, eax
    lodsb
    cmp al, 'a'
    jb .mod_hash
    cmp al, 'z'
    ja .mod_hash
    sub al, 0x20
.mod_hash:
    ror edi, 13
    add edi, eax
    loop .mod_char
    mov [ebp-8], edi
    mov ebx, [edx+0x10]         ; DllBase
    mov eax, [ebx+0x3C]         ; e_lfanew
    mov eax, [ebx+eax+0x78]     ; export directory RVA
    test eax, eax
    jz .advance
    add eax, ebx
    mov [ebp-12], eax
    mov ecx, [eax+0x18]         ; NumberOfNames
    jecxz .advance
.next_name:
    dec ecx
    mov eax, [ebp-12]
    mov esi, [eax+0x20]         ; AddressOfNames
    add esi, ebx
    mov esi, [esi+ecx*4]
    add esi, ebx                ; -> name string
    xor edi, edi
.name_char:
    xor eax, eax
    lodsb
    ror edi, 13
    add edi, eax
    test al, al
    jnz .name_char
    add edi, [ebp-8]
    cmp edi, [ebp+8]
    jne .name_miss
    mov eax, [ebp-12]
    mov esi, [eax+0x24]         ; AddressOfNameOrdinals
    add esi, ebx
    movzx ecx, word [esi+ecx*2]
    mov esi, [eax+0x1C]         ; AddressOfFunctions
    add esi, ebx
    mov eax, [esi+ecx*4]
    add eax, ebx
    jmp .done
.name_miss:
    test ecx, ecx
    jnz .next_name
.advance:
    mov edx, [edx]              ; next module
    jmp .next_module
.not_found:
    xor eax, eax
.done:
    pop edi
    pop esi
    pop ebx
    leave
    ret 4
