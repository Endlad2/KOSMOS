//! The context switch.
//!
//! The part that cannot be tested anywhere but on a CPU: saving one thread's
//! registers, loading another's, and returning into it.
//!
//! # What a context is
//!
//! On x86-64 a function call must preserve `rbx`, `rbp`, `r12`-`r15`.  Those six
//! registers, plus the stack pointer, are the whole of a thread's context - the
//! rest is either caller-saved (so nobody expects it to survive a call) or lives
//! in memory.
//!
//! So switching is: push the six onto the current stack, store the stack
//! pointer, load the other thread's stack pointer, pop the six, return.  The
//! return address already on the stack becomes the other thread's resume point.
//!
//! # Starting a thread that has never run
//!
//! A new thread's stack is prepared so that the same `pop` and `ret` sequence
//! lands in the trampoline below.  Six placeholder values, then the trampoline's
//! address: the pops consume the placeholders and the `ret` jumps there.  There is
//! no special case in the switch - a thread that has never run looks exactly like
//! one that was switched out at its first instruction.
//!
//! # What is not saved
//!
//! The floating point and vector state, and the page table base.  Both are
//! limitations rather than oversights: today a thread only switches at a point
//! where the compiler has spilled what it needs around the call, and every thread
//! runs in the same address space.  A thread that can be preempted mid-`movdqa`,
//! or that runs in its own address space, needs those saved here.

use core::arch::global_asm;

/// The registers a switch saves.
///
/// One field, because everything else is already on the stack.  A struct rather
/// than a bare `u64` so that the call reads as a context operation.
#[repr(C)]
#[derive(Default, Clone, Copy)]
pub struct Context {
    /// Where the thread's stack pointer is.
    pub rsp: u64,
}

extern "C" {
    /// Save the current context and load another.
    ///
    /// `old` may be null, which starts a thread that has never run: there is
    /// nothing to save.
    pub fn kosmos_switch_context(old: *mut Context, new: *const Context);

    /// The address a new thread's first `ret` lands on.
    fn kosmos_thread_start();
}

/// What to do when a thread's entry point returns.
///
/// A function pointer rather than a direct call, because the thread manager lives
/// in the portable kernel and this crate cannot depend on it: the dependency runs
/// the other way.  The kernel installs the handler during boot.
type ExitHandler = extern "C" fn(u64) -> !;

static EXIT_HANDLER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Install the handler a finished thread ends in.
pub fn install_exit_handler(handler: ExitHandler) {
    EXIT_HANDLER.store(handler as usize, core::sync::atomic::Ordering::Relaxed);
}

/// Called by the trampoline when a thread's entry point returns.
#[no_mangle]
extern "C" fn kosmos_thread_finished(code: u64) -> ! {
    let address = EXIT_HANDLER.load(core::sync::atomic::Ordering::Relaxed);
    if address != 0 {
        // SAFETY: the value was stored by `install_exit_handler` from a function
        // of exactly this type.
        let handler: ExitHandler = unsafe { core::mem::transmute(address) };
        handler(code)
    }
    // No handler yet: a thread cannot run before the kernel installs one, so
    // this is unreachable in practice.  Stopping is still better than returning
    // into a stack that is about to be freed.
    crate::cpu::halt_forever()
}

global_asm!(
    r#"
.global kosmos_switch_context
kosmos_switch_context:
    // rdi = &old.rsp, rsi = new.rsp
    //
    // The six registers a call must preserve.  Pushing them here is what makes
    // the switch invisible to the compiler that called it: as far as the caller
    // is concerned it made a call, some registers were saved and restored, and
    // it got its values back.
    push rbp
    push rbx
    push r12
    push r13
    push r14
    push r15

    mov ecx, 0xc0000101
    rdmsr
    shl rdx, 32
    or rax, rdx
    push rax

    // Where this thread will resume: the return address the caller pushed, plus
    // the six above it.  A null destination means the caller has no context to
    // keep - it is starting a thread, not switching away from one.
    test rdi, rdi
    jz 1f
    mov [rdi], rsp
1:
    // The other thread's stack, and the same sequence in reverse.  Its `ret`
    // returns to whatever it was doing when it was switched out.
    //
    // `rsi` points at a `Context`, and the stack pointer is the field inside it:
    // loading `rsi` itself would set the stack to the address of the structure,
    // which is a valid looking pointer and a stack that grows into whatever
    // follows it.  That is exactly what happened first, and it presented as an
    // invalid opcode with an odd stack pointer.
    mov rsp, [rsi]
    pop rax
    mov rdx, rax
    shr rdx, 32
    mov ecx, 0xc0000101
    wrmsr
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

.global kosmos_thread_start
kosmos_thread_start:
    // The first thing a new thread executes.  The switch reached here by
    // returning, so the stack is already the thread's own.
    //
    // The entry point is the next word on the stack.  It is *not* passed in a
    // register: the first switch into a thread happens from a normal Rust call,
    // and no register survives that - rax holds whatever the compiler last put
    // there, which is how the first version of this ended up jumping into the
    // heap.  A value on the thread's own stack survives everything.
    pop rax
    call rax
    mov rdi, rax
    call kosmos_thread_finished
    // `kosmos_thread_finished` does not return; halt if it somehow did.
    cli
2:  hlt
    jmp 2b
"#
);

/// Prepare a stack so that the first switch into it runs `entry`.
///
/// The layout the switch expects, from the top down:
///
/// ```text
///   top-8   entry point         <- the trampoline pops this and calls it
///   top-16  kosmos_thread_start <- what `ret` jumps to
///   top-24  rbp, rbx, r12..r15  <- six placeholders the pops consume
///   top-72  IA32_GS_BASE
///   rsp     ...                  <- the thread's stack, growing down
/// ```
///
/// Everything the thread needs to start is on its own stack, so the first
/// switch into it does not depend on any register surviving a Rust call.
///
/// # Safety
/// `top` must be the top of a stack that belongs to the new thread and that
/// nothing else is using, with room for the nine words written below it.
pub unsafe fn prepare_stack(top: u64, entry: extern "C" fn() -> u64) -> Context {
    let mut cursor = top as *mut u64;

    // What the trampoline calls.
    cursor = cursor.sub(1);
    cursor.write(entry as usize as u64);

    // What `ret` jumps to.
    cursor = cursor.sub(1);
    cursor.write(kosmos_thread_start as usize as u64);

    // The six the pops consume.  Zero rather than garbage: a thread that starts
    // by reading an uninitialised register is a bug, and a thread that starts by
    // reading zero is a bug that can be found.
    for _ in 0..6 {
        cursor = cursor.sub(1);
        cursor.write(0);
    }

    // IA32_GS_BASE; a new kernel thread has no user TEB yet.
    cursor = cursor.sub(1);
    cursor.write(0);
    Context { rsp: cursor as u64 }
}

/// Start a thread from its prepared context, without saving a current one.
///
/// Used when there is nothing to switch away from.  The entry point is on the
/// new thread's own stack, so this needs no register to survive.
///
/// # Safety
/// `context` must come from [`prepare_stack`], and the thread must not be
/// running.
pub unsafe fn start(context: &Context) -> ! {
    core::arch::asm!(
        "call {switch}",
        switch = in(reg) kosmos_switch_context as usize,
        in("rdi") core::ptr::null_mut::<Context>(),
        in("rsi") context as *const Context,
        options(noreturn),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn test_entry() -> u64 {
        0
    }

    #[test]
    fn the_context_is_one_word() {
        // The switch stores exactly one value: the stack pointer.  Everything
        // else is already on that stack.
        assert_eq!(core::mem::size_of::<Context>(), 8);
    }

    #[test]
    fn a_prepared_stack_holds_a_return_address_and_six_registers() {
        // The layout the switch depends on: seven words below the top.
        let mut storage = [0u64; 16];
        let top = storage.as_mut_ptr() as u64 + 16 * 8;
        // SAFETY: the storage is a local with room for what is written.
        let context = unsafe { prepare_stack(top, test_entry) };
        assert_eq!(top - context.rsp, 8 * 8, "entry point, return address and six registers");
    }

    #[test]
    fn the_return_address_is_the_trampoline() {
        let mut storage = [0u64; 16];
        let top = storage.as_mut_ptr() as u64 + 16 * 8;
        // SAFETY: as above.
        let context = unsafe { prepare_stack(top, test_entry) };
        // The entry point at the highest address, then the trampoline.
        assert_eq!(storage[15], test_entry as usize as u64);
        assert_eq!(storage[14], kosmos_thread_start as usize as u64);
        assert_eq!(context.rsp, top - 8 * 8);
    }

    #[test]
    fn the_placeholders_are_zero() {
        let mut storage = [0u64; 16];
        let top = storage.as_mut_ptr() as u64 + 16 * 8;
        // SAFETY: as above.
        unsafe { prepare_stack(top, test_entry) };
        // The six words below the return address.
        for index in 8..14 {
            assert_eq!(storage[index], 0, "placeholder {index} is zero");
        }
    }
}
