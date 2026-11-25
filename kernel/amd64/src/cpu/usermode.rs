//! Entering and leaving ring 3.
//!
//! There is exactly one way into user mode: build the frame `iretq` expects and
//! let the CPU do the privilege transition.  Getting *out* is the interesting
//! part.  A system call arrives on the kernel stack recorded in the TSS, which
//! is a different stack from the one the kernel was using when it called into
//! user mode, so the exit path cannot simply `ret`.
//!
//! The trick used here is the classic one: [`enter`] records the kernel stack
//! pointer in a global before dropping to ring 3, and [`exit_to_kernel`]
//! restores it.  The return address of the original `call` is still sitting on
//! that stack, so the `ret` lands back in the kernel exactly where it left off.

use core::arch::global_asm;

use super::gdt;

global_asm!(
    r#"
.global kosmos_user_enter
kosmos_user_enter:
    // rdi = entry point, rsi = user stack top
    mov [rip + kosmos_kernel_stack], rsp

    // User data segment everywhere; the kernel's segments are restored on the
    // way out by the interrupt stub.
    mov ax, 0x23
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax

    // The frame iretq pops.
    push 0x23            // ss
    push rsi             // rsp
    push 0x202           // rflags: IF set, reserved bit set
    push 0x1B            // cs
    push rdi             // rip
    iretq

.global kosmos_user_exit
kosmos_user_exit:
    // rdi = exit code, returned to the caller in rax
    mov rax, rdi
    mov rsp, [rip + kosmos_kernel_stack]
    // Back to ring 0 data segments before touching anything else.
    mov cx, 0x10
    mov ds, cx
    mov es, cx
    mov fs, cx
    mov gs, cx
    ret

.global kosmos_kernel_stack
kosmos_kernel_stack:
    .quad 0
"#
);

extern "C" {
    /// Drop to ring 3.  Returns the exit code when the thread exits.
    ///
    /// The assembly routine saves the kernel stack pointer before the `iretq`,
    /// and `kosmos_user_exit` restores it, so this really does return.
    #[link_name = "kosmos_user_enter"]
    fn kosmos_user_enter(entry: u64, stack_top: u64) -> u64;
    /// Return from ring 3 to the kernel frame saved by [`enter`].
    fn kosmos_user_exit(code: u64);
}

/// Drop to ring 3 at `entry` with the stack at `stack_top`.
///
/// Returns the exit code once the user thread calls `exit`.
///
/// # Safety
/// `entry` and `stack_top` must be mapped, user accessible, and must not overlap
/// anything the kernel still needs.  The kernel stack recorded in the TSS must
/// be valid, because the first interrupt the user thread takes lands there.
pub unsafe fn enter(entry: u64, stack_top: u64) -> u64 {
    // SAFETY: the assembly routine saves the kernel stack and iretqs into the
    // user entry point.
    kosmos_user_enter(entry, stack_top)
}

/// Leave ring 3 and return to the kernel, carrying `code`.
///
/// # Safety
/// Only valid from a system call handler that was reached through [`enter`].
pub unsafe fn exit_to_kernel(code: i32) -> ! {
    kosmos_user_exit(code as u64);
    // `kosmos_user_exit` returns into `enter`, so this is unreachable.
    core::hint::unreachable_unchecked()
}

/// Set the stack the CPU switches to when an interrupt arrives from ring 3.
///
/// # Safety
/// `stack_top` must point at the top of a valid kernel stack.
pub unsafe fn set_kernel_stack(stack_top: u64) {
    gdt::set_kernel_stack(stack_top);
}
