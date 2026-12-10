//! Calling a Windows function from the kernel on behalf of a user program.
//!
//! A Win32 call arrives as a system call from a thunk in user space, but the
//! function itself is ordinary Rust code with the `extern "win64"` convention:
//! it expects its arguments in `rcx`, `rdx`, `r8`, `r9` and on the stack, and it
//! expects a 32 byte shadow space above its return address.
//!
//! The system call, on the other hand, delivers the arguments in `rdi`, `rsi`,
//! `rdx` (the KOSMOS ABI) and leaves the rest wherever the user put them.  This
//! module bridges the two: it builds a proper Win64 call frame on the kernel
//! stack, copies the stack arguments across, loads the register arguments, and
//! calls.
//!
//! # Why not call through the user stack
//!
//! Jumping to the function with `rsp` still pointing at the user's stack would
//! work and needs no copying, but it would run kernel code on a stack the user
//! controls.  A program with a deliberately tiny stack would then fault inside
//! the kernel, at ring 0, with no way to recover.  Building the frame on the
//! kernel stack costs eight word copies and removes that whole class of problem.

use super::idt::{FxState, InterruptFrame};

/// Number of stack arguments copied.
///
/// The Win64 convention puts the first four arguments in registers, so this
/// covers functions of up to twelve arguments.  Every function in the Win32
/// subsystem takes seven or fewer; the slack is there so that adding an
/// eight-argument function later does not silently read garbage.
pub const STACK_ARGS: usize = 8;

/// Return address, shadow space and stack arguments read by the bridge.
pub const STACK_FRAME_BYTES: usize = 40 + 8 * STACK_ARGS;

/// Call `function` with the arguments a Win32 caller left in `frame`.
///
/// The four register arguments come from the frame; the stack arguments come
/// from the user stack, starting just above the return address that the thunk's
/// `call` pushed.
///
/// # Safety
/// `function` must be a valid Win32 API implementation that tolerates the
/// arguments the caller supplied.  The user stack must be mapped and readable
/// for at least [`STACK_ARGS`] words past the return address - which the system
/// call entry guarantees by validating the stack pointer before dispatching.
pub unsafe fn call(function: u64, frame: &InterruptFrame, fx: &mut FxState, fp_abi: u8) -> u64 {
    raw_call(
        function,
        frame.rcx,
        frame.rdx,
        frame.r8,
        frame.r9,
        frame.rsp,
        fx.xmm.as_mut_ptr(),
        u64::from(fp_abi),
    )
}

// The register shuffling, in assembly.
//
// Arguments on entry (SysV): `rdi` = function, `rsi` = argument 1, `rdx` =
// argument 2, `rcx` = argument 3, `r8` = argument 4, `r9` = user stack pointer.
//
// The callee-saved registers hold the Win32 arguments while the stack frame is
// built, because the copying loop needs scratch registers and the values must
// not be clobbered by it.
core::arch::global_asm!(
    r#"
    .global kosmos_win64_call
kosmos_win64_call:
    push rbp
    mov  rbp, rsp
    push rbx
    push r12
    push r13
    push r14
    push r15

    # Park the Win32 arguments where the copying loop cannot disturb them.
    mov  r10, rdi                  # function
    mov  r12, rsi                  # argument 1 -> rcx
    mov  r13, rdx                  # argument 2 -> rdx
    mov  r14, rcx                  # argument 3 -> r8
    mov  r15, r8                   # argument 4 -> r9
    mov  rbx, r9                   # user stack pointer

    # Build the frame: 32 bytes of shadow space, 64 bytes of stack arguments,
    # and 8 bytes of padding that keeps rsp 16 byte aligned at the call.
    sub  rsp, 104

    # Copy the stack arguments.
    #
    # [rbx] is the return address the thunk's `call` pushed.  Above it the
    # *caller* reserved the 32 byte shadow space the Windows convention
    # requires, and only then does the fifth argument begin - so it is at
    # [rbx + 8 + 32], not [rbx + 8].  Skipping the shadow space reads whatever
    # the caller happened to keep there, which is a plausible looking integer
    # and therefore a silent bug rather than a crash.
    lea  r11, [rbx + 40]
    lea  rdx, [rsp + 32]
    mov  ecx, 8
1:
    mov  rax, [r11]
    mov  [rdx], rax
    add  r11, 8
    add  rdx, 8
    dec  ecx
    jnz  1b

    # The seventh argument points to the saved user's XMM slots. The
    # eighth is a mask describing which arguments are FP. Translate those
    # to integer bits for the soft-float Rust kernel ABI.
    mov rbx, [rbp + 16]
    mov eax, [rbp + 24]
    test al, 1
    cmovnz r12, [rbx]
    test al, 2
    cmovnz r13, [rbx + 16]
    test al, 4
    cmovnz r14, [rbx + 32]
    test al, 8
    cmovnz r15, [rbx + 48]

    # Load the register arguments and call.
    mov  rcx, r12
    mov  rdx, r13
    mov  r8,  r14
    mov  r9,  r15
    call r10

    # Publish a floating-point return value in the saved XMM0 slot.
    # Integer return values continue to use RAX.
    test byte ptr [rbp + 24], 16
    jz 2f
    mov [rbx], rax
2:
    lea  rsp, [rbp - 40]
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    pop  rbp
    ret
"#
);

extern "sysv64" {
    /// The assembly above.
    #[link_name = "kosmos_win64_call"]
    fn raw_call(function: u64, a0: u64, a1: u64, a2: u64, a3: u64, user_stack: u64, xmm: *mut [u8; 16], fp_abi: u64) -> u64;
}
