//! Entering and leaving ring 3.
//!
//! There is exactly one way into user mode: build the frame `iretq` expects and
//! let the CPU do the privilege transition.  Getting *out* is the interesting
//! part.  A system call arrives on the kernel stack recorded in the TSS, which
//! is a different stack from the one the kernel was using when it called into
//! user mode, so the exit path cannot simply `ret`.
//!
//! The trick used here is the classic one: [`enter`] records the kernel stack
//! pointer before dropping to ring 3, and [`exit_to_kernel`] restores it.  The
//! return address of the original `call` is still sitting on that stack, so the
//! `ret` lands back in the kernel exactly where it left off.
//!
//! The saved pointers live in a small stack of their own, not in a single
//! global, because entering user mode nests: a program that starts another
//! program is inside a system call when the second one begins.  A single global
//! would be overwritten by the inner `enter` and the outer program would return
//! into the wrong place when it finally exits - which is exactly the crash that
//! produced the array below.

use core::arch::global_asm;
use core::sync::atomic::{AtomicUsize, Ordering};

use super::gdt;

global_asm!(
    r#"
.global kosmos_user_enter
kosmos_user_enter:
    // rdi = entry point, rsi = user stack top
    //
    // Everything the caller had in a callee-saved register is pushed onto the
    // kernel stack first.  It has to be: user code and the system calls it makes
    // use those registers freely, so without this the parent's locals - which
    // the compiler is entitled to keep in rbx or r12-r15 across the call - would
    // come back holding the child's values.  The exit path pops them again.
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15

    // Save the current kernel stack pointer.  RIP-relative addressing cannot
    // carry an index register, so the base is loaded first.
    lea rdx, [rip + kosmos_kernel_stack]
    mov rcx, [rip + kosmos_kernel_depth]
    mov [rdx + rcx * 8], rsp
    inc rcx
    mov [rip + kosmos_kernel_depth], rcx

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
    lea rdx, [rip + kosmos_kernel_stack]
    mov rcx, [rip + kosmos_kernel_depth]
    dec rcx
    mov [rip + kosmos_kernel_depth], rcx
    mov rsp, [rdx + rcx * 8]

    // Restore the caller's callee-saved registers, in reverse order.
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    // Back to ring 0 data segments before touching anything else.
    mov cx, 0x10
    mov ds, cx
    mov es, cx
    mov fs, cx
    mov gs, cx
    ret

.global kosmos_kernel_stack
kosmos_kernel_stack:
    .quad 0, 0, 0, 0, 0, 0, 0, 0

.global kosmos_kernel_depth
kosmos_kernel_depth:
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

/// Run `entry` at ring 3 on a nested kernel stack, then return to the caller.
///
/// This is how one user program runs another: the parent is blocked inside a
/// system call, the child gets the CPU, and when the child exits control comes
/// back here rather than to the kernel's main loop.
///
/// Two things have to change for the duration:
///
/// * the TSS stack pointer, because the child's system calls must not land on
///   the stack the parent's frames are sitting on, and
/// * nothing else - [`enter`] saves the *current* stack pointer, and
///   [`exit_to_kernel`] restores exactly that, so the nesting unwinds correctly
///   as long as it is LIFO.
///
/// # Safety
/// `entry` and `stack_top` must be mapped and user accessible, and
/// `kernel_stack_top` must point at the top of a kernel stack that nobody else
/// is using.
pub unsafe fn enter_nested(entry: u64, stack_top: u64, kernel_stack_top: u64) -> u64 {
    // The saved stack pointer goes in a static array, not in a local.
    //
    // A local would live in a callee-saved register, and the whole point of a
    // nested entry is that the child runs arbitrary code in between - code that
    // is entitled to clobber every register it likes.  Anything this function
    // needs after the child returns has to be in memory.
    /// How deep [`enter_nested`] may recurse.
    const MAX_NESTING: usize = 8;

    let index = NESTING.load(Ordering::Relaxed);
    if index >= MAX_NESTING {
        return u64::MAX;
    }
    // SAFETY: single threaded, and `index` is unique to this nesting level.
    unsafe {
        SAVED_RSP0[index] = gdt::kernel_stack();
    }
    NESTING.store(index + 1, Ordering::Relaxed);

    gdt::set_kernel_stack(kernel_stack_top);
    let code = kosmos_user_enter(entry, stack_top);

    NESTING.store(index, Ordering::Relaxed);
    // SAFETY: see above.
    gdt::set_kernel_stack(unsafe { SAVED_RSP0[index] });
    code
}

/// Saved `rsp0` values, one per nesting level.
static mut SAVED_RSP0: [u64; 8] = [0; 8];

/// How many levels are currently inside [`enter_nested`].
static NESTING: AtomicUsize = AtomicUsize::new(0);

/// Set the stack the CPU switches to when an interrupt arrives from ring 3.
///
/// # Safety
/// `stack_top` must point at the top of a valid kernel stack.
pub unsafe fn set_kernel_stack(stack_top: u64) {
    gdt::set_kernel_stack(stack_top);
}
