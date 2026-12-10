.text
.intel_syntax noprefix
.global _start
_start:
    sub rsp, 72
    # The IAT entries are addresses of exported pointer variables.
    mov rax, [rip + crt_iat + 24]
    mov rax, [rax]
    cmp word ptr [rax], 67 # C:\KOSMOS\SYSTEM32\CRTTEST.EXE
    jne fail
    mov rax, [rip + crt_iat + 32]
    mov rax, [rax]
    cmp qword ptr [rax], 0
    jne fail
    mov rax, 0x1122334455667788
    movq xmm6, rax
    # 2.0^5.0 == 32.0; zero integer args to ensure only XMM is used.
    mov rax, 0x4000000000000000
    movq xmm0, rax
    mov rax, 0x4014000000000000
    movq xmm1, rax
    xor ecx, ecx
    xor edx, edx
    call [rip + crt_iat]
    movq rax, xmm0
    mov rdx, 0x4040000000000000
    cmp rax, rdx
    jne fail
    # sqrt(81.0) == 9.0.
    mov rax, 0x4054400000000000
    movq xmm0, rax
    xor ecx, ecx
    call [rip + crt_iat + 8]
    movq rax, xmm0
    mov rdx, 0x4022000000000000
    cmp rax, rdx
    jne fail
    # modf mixes a scalar floating arg with a pointer in a GPR.
    mov rax, 0xc00d000000000000
    movq xmm0, rax
    lea rdx, [rsp + 48]
    call [rip + crt_iat + 16]
    movq rax, xmm0
    mov rdx, 0xbfe4000000000000
    cmp rax, rdx
    jne fail
    mov rdx, 0xc008000000000000
    cmp [rsp + 48], rdx
    jne fail
    movq rax, xmm6
    mov rdx, 0x1122334455667788
    cmp rax, rdx
    jne fail

    # Resolve a real system DLL export and call it through its user thunk.
    lea rcx, [rip + msvcrt_name]
    call [rip + kernel_iat + 24]
    test rax, rax
    jz fail
    mov rcx, rax
    lea rdx, [rip + sqrt_name]
    call [rip + kernel_iat + 32]
    cmp rax, [rip + crt_iat + 8]
    jne fail

    # LoadStringW must find a resource in the active executable, both in
    # pointer mode and when copying a NUL-terminated truncated buffer.
    xor ecx, ecx
    call [rip + kernel_iat + 24]
    test rax, rax
    jz fail
    mov [rsp + 56], rax
    mov rcx, rax
    xor edx, edx
    lea r8, [rsp + 48]
    xor r9d, r9d
    call [rip + user_iat]
    cmp eax, 3
    jne fail
    mov rax, [rsp + 48]
    cmp word ptr [rax], 87
    jne fail
    mov rcx, [rsp + 56]
    xor edx, edx
    lea r8, [rsp + 48]
    mov r9d, 2
    call [rip + user_iat]
    cmp eax, 1
    jne fail
    cmp dword ptr [rsp + 48], 87
    jne fail

    mov ecx, -11
    call [rip + kernel_iat]
    mov rcx, rax
    lea rdx, [rip + success]
    mov r8d, 37
    xor r9d, r9d
    mov qword ptr [rsp + 32], 0
    call [rip + kernel_iat + 8]
    xor ecx, ecx
    call [rip + kernel_iat + 16]
fail:
    mov ecx, 1
    call [rip + kernel_iat + 16]
    ud2
success:
    .string16 "CRT FP + data imports + resources OK\n"
msvcrt_name:
    .asciz "msvcrt.dll"
sqrt_name:
    .asciz "sqrt"
.org 0x300
crt_iat:
    .zero 48
kernel_iat:
    .zero 48
user_iat:
    .zero 16
