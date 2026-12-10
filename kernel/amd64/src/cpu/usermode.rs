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
    // SysV: rdi = entry, rsi = user RSP, rdx/rcx/r8/r9 = Win64 arguments.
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

    // Save the current kernel stack pointer, into the *running thread's* record
    // rather than into a stack of them.
    //
    // The old version kept a global array with a depth counter, which is correct
    // only while entries and exits nest LIFO.  Two user threads that interleave -
    // which is exactly what a scheduler does - break that: the one that exits
    // first pops the depth that belongs to the other, and restores a stack it was
    // never on.  One pointer per thread cannot get this wrong.
    # Save the kernel's own FP state across the non-local exit. A fresh
    # user entry must not inherit register contents from the kernel or parent.
    mov r11, rsp
    and rsp, -16
    sub rsp, 528
    mov [rsp + 512], r11
    fxsave64 [rsp]
    fxrstor64 [rip + kosmos_initial_fx]

    mov r11, [rip + kosmos_saved_rsp]
    mov [r11], rsp

    # Place the first two arguments in their Win64 positions.
    xchg rcx, rdx

    // User data segment everywhere; the kernel's segments are restored on the
    // way out by the interrupt stub.
    mov ax, 0x23
    mov ds, ax
    mov es, ax
    mov fs, ax

    // Build the privilege transition without disturbing the four arguments.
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
    mov rdx, [rip + kosmos_saved_rsp]
    mov rsp, [rdx]
    fxrstor64 [rsp]
    mov rsp, [rsp + 512]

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
    ret

// Where the running thread's saved kernel stack pointer lives.  A pointer to a
// field in the thread record, updated on every switch; the assembly above
// dereferences it rather than addressing a fixed global.
    .pushsection .data
    .p2align 3
.global kosmos_saved_rsp
kosmos_saved_rsp:
    .quad 0
    .popsection

    .pushsection .rodata
    .p2align 4
kosmos_initial_fx:
    .short 0x037f
    .zero 22
    .long 0x1f80
    .zero 484
    .popsection

"#
);

extern "C" {
    /// Drop to ring 3.  Returns the exit code when the thread exits.
    ///
    /// The assembly routine saves the kernel stack pointer before the `iretq`,
    /// and `kosmos_user_exit` restores it, so this really does return.
    #[link_name = "kosmos_user_enter"]
    fn kosmos_user_enter(entry: u64, stack_top: u64, a0: u64, a1: u64, a2: u64, a3: u64) -> u64;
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
    enter_with(entry, stack_top, 0)
}

/// Drop to ring 3 with an argument for the thread's entry point.
///
/// The argument arrives in `rcx`, which is where a Windows thread procedure
/// expects its parameter.  It is passed through untouched by the `iretq`, which
/// is what makes a program's `CreateThread` callback work without a wrapper.
///
/// # Safety
/// As [`enter`].
pub unsafe fn enter_with(entry: u64, stack_top: u64, argument: u64) -> u64 {
    // SAFETY: the assembly routine saves the kernel stack and iretqs into the
    // user entry point.
    kosmos_user_enter(entry, stack_top, argument, 0, 0, 0)
}

/// Leave ring 3 and return to the kernel, carrying `code`.
///
/// # Safety
/// Only valid from a system call handler that was reached through [`enter`].
pub unsafe fn exit_to_kernel(code: i32) -> ! {
    return_from_user(code as u64)
}

/// Complete a nested entry and return a full-width value to the kernel caller.
///
/// # Safety
/// The running thread must have an active user entry frame.
pub unsafe fn return_from_user(value: u64) -> ! {
    kosmos_user_exit(value);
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
    enter_nested_with_args(entry, stack_top, kernel_stack_top, [0; 4])
}

/// Like [`enter_nested`], but populates all four Win64 register arguments.
///
/// # Safety
/// Same conditions as [`enter_nested`].
pub unsafe fn enter_nested_with_args(entry: u64, stack_top: u64, kernel_stack_top: u64, args: [u64; 4]) -> u64 {
    // The previous `rsp0` goes in memory, not in a local: the child runs
    // arbitrary code in between and is entitled to clobber every register this
    // function might otherwise keep it in.
    //
    // Where the *saved stack pointer* lives is the thread's business, not this
    // function's: the switch points it at the incoming thread's own field, so a
    // nested or interleaved entry cannot make another thread resume on the wrong
    // stack.  Setting it here would give every caller the same slot.
    let previous_rsp0 = gdt::kernel_stack();
    // Where the caller's entry saved its stack pointer.  A nested entry shares
    // the thread, so it shares one slot - and the only way for both to work is
    // for this one to put back what it found.
    let previous_slot = saved_rsp();
    let mut saved: u64 = 0;
    set_saved_rsp(&mut saved);

    gdt::set_kernel_stack(kernel_stack_top);
    let code = kosmos_user_enter(entry, stack_top, args[0], args[1], args[2], args[3]);

    // SAFETY: restoring what was there before.
    set_saved_rsp(previous_slot);
    gdt::set_kernel_stack(previous_rsp0);
    code
}

/// Tell the ring 3 entry and exit paths where to save this thread's kernel
/// stack pointer.
///
/// Called on every thread switch with a pointer to the incoming thread's own
/// field, which is what makes user threads independent: each resumes on the
/// stack it was suspended on, whatever order they exit in.
///
/// # Safety
/// `slot` must point at a `u64` that lives as long as the thread.
pub unsafe fn set_saved_rsp(slot: *mut u64) {
    extern "C" {
        /// The global the ring 3 assembly dereferences.
        static mut kosmos_saved_rsp: *mut u64;
    }
    core::ptr::write_volatile(&raw mut kosmos_saved_rsp, slot);
}

/// Where the ring 3 entry and exit paths currently save the kernel stack
/// pointer.
///
/// Read it before changing it: a nested entry has to put back what it found, or
/// the program that started the nested one will resume on the wrong stack.
pub unsafe fn saved_rsp() -> *mut u64 {
    extern "C" {
        static mut kosmos_saved_rsp: *mut u64;
    }
    core::ptr::read_volatile(&raw const kosmos_saved_rsp)
}

/// Set the stack the CPU switches to when an interrupt arrives from ring 3.
///
/// # Safety
/// `stack_top` must point at the top of a valid kernel stack.
pub unsafe fn set_kernel_stack(stack_top: u64) {
    gdt::set_kernel_stack(stack_top);
}


/// Set the user GS base (NT_TIB/TEB) while executing a process or thread.
/// SAFETY: base must point at that execution context's mapped TEB.
pub unsafe fn swap_teb(base: u64) -> u64 {
    const IA32_GS_BASE: u32 = 0xc0000101;
    let low: u32;
    let high: u32;
    core::arch::asm!("rdmsr", in("ecx") IA32_GS_BASE,
        out("eax") low, out("edx") high, options(nostack, preserves_flags));
    core::arch::asm!("wrmsr", in("ecx") IA32_GS_BASE,
        in("eax") base as u32, in("edx") (base >> 32) as u32,
        options(nostack, preserves_flags));
    (u64::from(high) << 32) | u64::from(low)
}
