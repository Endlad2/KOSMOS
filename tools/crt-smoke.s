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

    lea rcx, [rip + callback]
    mov edx, 0x10
    mov r8d, 0x20
    mov r9d, 0x30
    mov qword ptr [rsp + 32], 0x40
    call [rip + user_iat + 8]
    mov rdx, 0x1234567887654321
    cmp rax, rdx
    jne fail

    # Load a dialog, run WM_INITDIALOG and BM_CLICK, then dispatch the
    # resulting WM_COMMAND from the child's real parent message queue.
    xor ecx, ecx
    mov edx, 102
    xor r8d, r8d
    lea r9, [rip + dialog_proc]
    mov qword ptr [rsp + 32], 0x4321
    call [rip + user_iat + 16]
    test rax, rax
    jz fail
    mov [rsp + 56], rax
    mov rcx, rax
    mov edx, 201
    mov r8d, 0xf5
    xor r9d, r9d
    mov qword ptr [rsp + 32], 0
    call [rip + user_iat + 24]
    lea rcx, [rip + message_buffer]
    mov rdx, [rsp + 56]
    xor r8d, r8d
    xor r9d, r9d
    call [rip + user_iat + 32]
    cmp eax, 1
    jne fail
    lea rcx, [rip + message_buffer]
    call [rip + user_iat + 40]
    cmp byte ptr [rip + dialog_state], 2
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
callback:
    mov ax, cs
    and ax, 3
    cmp ax, 3
    jne bad_callback
    cmp rcx, 0x10
    jne bad_callback
    cmp rdx, 0x20
    jne bad_callback
    cmp r8, 0x30
    jne bad_callback
    cmp r9, 0x40
    jne bad_callback
    sub rsp, 40
    xor ecx, ecx
    call [rip + kernel_iat + 24]
    add rsp, 40
    test rax, rax
    jz bad_callback
    mov rax, 0x1234567887654321
    ret
bad_callback:
    xor eax, eax
    ret
dialog_proc:
    cmp edx, 0x110
    jne test_command
    cmp r9, 0x4321
    jne bad_callback
    mov byte ptr [rip + dialog_state], 1
    mov eax, 1
    ret
test_command:
    cmp edx, 0x111
    jne bad_callback
    cmp r8, 201
    jne bad_callback
    cmp byte ptr [rip + dialog_state], 1
    jne bad_callback
    mov byte ptr [rip + dialog_state], 2
    mov eax, 1
    ret
dialog_state:
    .byte 0
.p2align 3
message_buffer:
    .zero 64
success:
    .string16 "CRT FP + data imports + resources OK\n"
msvcrt_name:
    .asciz "msvcrt.dll"
sqrt_name:
    .asciz "sqrt"
.org 0x600
crt_iat:
    .zero 48
kernel_iat:
    .zero 48
user_iat:
    .zero 56
