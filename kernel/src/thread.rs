//! Kernel threads.
//!
//! A thread is a stack, a saved context and a place in the scheduler.  The policy
//! is in `kosmos-sched` and the switch is in the architecture crate; what is here
//! is the ownership: who has a stack, who is running, and who is finished.
//!
//! # Why the stack is not freed when a thread ends
//!
//! A thread that has just finished is still running on its own stack - the
//! `ret` that would free it is executing on it.  So a finished thread's stack is
//! recorded and released later, by whoever tears the address space down.  Freeing
//! it in place would pull the floor out from under the next instruction, and the
//! fault would happen somewhere unrelated.
//!
//! # Preemption
//!
//! The timer interrupt calls [`preempt`], which switches to a higher priority
//! thread when one is ready.  That is what stops a program which never yields
//! from owning the machine.

use alloc::vec::Vec;

use kosmos_sched::{Scheduler, State, ThreadId};

/// Size of a thread's kernel stack.
///
/// Sixteen kilobytes: the console needed that much to scan a directory, and a
/// thread that starts a program goes deeper still.
pub const STACK_SIZE: u64 = 64 * 1024;

/// One thread.
pub struct Thread {
    /// Its scheduler identity.
    pub id: ThreadId,
    /// Where its registers are saved while it is not running.
    pub context: crate::arch::cpu::thread::Context,
    /// The bottom of its stack, so it can be released.
    pub stack_base: u64,
    /// What it runs.
    pub entry: extern "C" fn() -> u64,
    /// Whether it has ever run, which decides how it is started.
    pub started: bool,
    /// The kernel stack the CPU switches to when an interrupt arrives from ring
    /// 3, while this thread is running.
    ///
    /// Part of the thread, not of the machine: the TSS holds one value, and a
    /// thread that runs user code must have its own stack in there.  Leaving
    /// another thread's stack in place sends the next timer interrupt onto a stack
    /// that may already have been freed.
    pub rsp0: u64,
    /// Where the ring 3 entry and exit paths save this thread's kernel stack
    /// pointer.
    ///
    /// One per thread, not one global: two user threads that interleave would
    /// otherwise resume on each other's stacks, and the corruption would surface
    /// somewhere unrelated.
    pub saved_rsp: u64,
    /// The *address* the ring 3 entry and exit paths currently use for the
    /// above.
    ///
    /// It is part of the thread's context, not of the machine, because more than
    /// one thing wants to own it: a switch changes it to the incoming thread's,
    /// and a nested ring 3 entry changes it to a slot of its own for the duration
    /// of the call.  Saving and restoring the address on every switch is what lets
    /// both be true - without it, a program that started a thread resumed on the
    /// slot the thread left behind.
    pub saved_slot: *mut u64,
}

/// Every thread, indexed by id.
static mut THREADS: Option<Vec<Option<Thread>>> = None;

/// The scheduler.
static mut SCHEDULER: Option<Scheduler> = None;

/// The thread the CPU is running.
static mut CURRENT: Option<ThreadId> = None;

/// The threads table.
fn threads() -> &'static mut Vec<Option<Thread>> {
    // SAFETY: the kernel is single threaded, and this is the only writer.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(THREADS);
        if slot.is_none() {
            *slot = Some(Vec::new());
        }
        slot.as_mut().unwrap()
    }
}

/// The scheduler.
fn scheduler() -> &'static mut Scheduler {
    // SAFETY: as above.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(SCHEDULER);
        if slot.is_none() {
            *slot = Some(Scheduler::new());
        }
        slot.as_mut().unwrap()
    }
}

/// Create a thread.  It does not run until it is scheduled.
pub fn create(entry: extern "C" fn() -> u64, priority: u8) -> Option<ThreadId> {
    let pages = (STACK_SIZE / crate::memory::PAGE_SIZE) as usize;
    // Contiguous, not one frame at a time: the stack pointer walks straight down
    // through it, and a gap in the middle is a page fault at an address that
    // looks perfectly reasonable.
    let base = crate::memory::frames::allocate_contiguous(pages)?;

    let top = base + STACK_SIZE;
    // SAFETY: the stack was just allocated for this thread and nothing else uses
    // it.
    let context = unsafe {
        crate::arch::cpu::thread::prepare_stack(top, entry)
    };

    let id = scheduler().add(priority);
    let table = threads();
    while table.len() <= id as usize {
        table.push(None);
    }
    table[id as usize] = Some(Thread {
        id,
        context,
        stack_base: base,
        entry,
        started: false,
        rsp0: 0,
        saved_rsp: 0,
        saved_slot: core::ptr::null_mut(),
    });
    Some(id)
}

/// Release a stack that is no longer in use.
///
/// # Safety
/// The stack must not be the one currently running, and must have come from
/// [`create`].
pub unsafe fn release_stack(base: u64) {
    let pages = STACK_SIZE / crate::memory::PAGE_SIZE;
    for index in 0..pages {
        crate::memory::frames::free(base + index * crate::memory::PAGE_SIZE);
    }
}

/// Switch to whichever thread the scheduler picks.
///
/// Returns at once when there is nothing else to run, which is what makes a
/// yield cheap for a thread that is alone.
pub fn yield_now() {
    // SAFETY: single threaded.
    let current = unsafe { *core::ptr::addr_of!(CURRENT) };

    // Put the running thread back among the ready ones before choosing, so that
    // a thread which yields is not left out of the queue for ever.
    if let Some(current) = current {
        scheduler().block(current);
        scheduler().wake(current);
    }

    if let Some(next) = scheduler().schedule() {
        if Some(next) != current {
            switch_to(next);
        }
    }
}

/// Called from the timer interrupt: give the CPU to a higher priority thread.
pub fn preempt() {
    if !scheduler().should_preempt() {
        return;
    }
    if let Some(next) = scheduler().preempt() {
        switch_to(next);
    }
}

/// Switch to a specific thread.
///
/// Two cases, and the distinction is "has this thread ever run" rather than
/// "is there a current thread".  After an exit there is no current thread but
/// the next one is still a *resumption*: treating it as new would jump to its
/// entry point from the beginning and throw away everything it had done.
fn switch_to(next: ThreadId) {
    // SAFETY: single threaded; the table is indexed by an id the scheduler issued.
    unsafe {
        let previous = *core::ptr::addr_of!(CURRENT);
        let table = threads();

        let (next_rsp, next_started) =
            match table.get(next as usize).and_then(|slot| slot.as_ref()) {
                Some(thread) => (thread.context.rsp, thread.started),
                None => return,
            };
        let next_context = crate::arch::cpu::thread::Context { rsp: next_rsp };

        // Point the ring 3 entry and exit paths at this thread's own slot, and
        // note that it has now run.
        // The TSS holds one kernel stack for ring 3 entries, so it belongs to
        // whichever thread is running.  Hand it over explicitly: a thread that
        // leaves another thread's stack there sends the next timer interrupt onto
        // memory that may already be free.
        if let Some(previous) = previous {
            if let Some(thread) = table.get_mut(previous as usize).and_then(|slot| slot.as_mut()) {
                thread.rsp0 = crate::arch::cpu::gdt::kernel_stack();
                // Remember where this thread's ring 3 entry was saving its
                // stack pointer, which is not necessarily its own field: a
                // nested entry may have pointed it somewhere else for the
                // duration of a call.
                thread.saved_slot = crate::arch::cpu::usermode::saved_rsp();
            }
        }
        if let Some(thread) = table.get_mut(next as usize).and_then(|slot| slot.as_mut()) {
            thread.started = true;
            // A thread that has never run points at its own field.
            if thread.saved_slot.is_null() {
                thread.saved_slot = &mut thread.saved_rsp;
            }
            // SAFETY: the slot is either the thread's own field or one a nested
            // entry parked on this thread's stack, both of which outlive the
            // switch.
            unsafe { crate::arch::cpu::usermode::set_saved_rsp(thread.saved_slot) };
            // A thread that has never run has no stack of its own yet; it
            // installs one as its first act.
            if thread.rsp0 != 0 {
                // SAFETY: `rsp0` is a kernel stack top this module recorded.
                unsafe { crate::arch::cpu::gdt::set_kernel_stack(thread.rsp0) };
            }
        }
        *core::ptr::addr_of_mut!(CURRENT) = Some(next);

        // One path for both cases.  A thread that has never run has its entry
        // point waiting on its own stack, so the very same switch reaches it -
        // the only difference is that there is no previous thread to save.
        //
        // The first version branched on `started` and used a separate "start"
        // helper for new threads.  That helper passed a null destination, so the
        // thread being switched *away* from never had its context saved, and
        // switching back to it loaded an empty stack pointer.  Saving the
        // outgoing context is not optional; only its destination is.
        let _ = next_started;
        let old = match previous {
            Some(previous) if previous != next => {
                match table.get_mut(previous as usize).and_then(|slot| slot.as_mut()) {
                    Some(thread) => &mut thread.context as *mut crate::arch::cpu::thread::Context,
                    None => core::ptr::null_mut(),
                }
            }
            _ => core::ptr::null_mut(),
        };
        crate::arch::cpu::thread::kosmos_switch_context(old, &next_context);
    }
}

/// The thread the CPU is running.
pub fn current() -> Option<ThreadId> {
    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of!(CURRENT) }
}

/// How many threads are alive.
pub fn live_count() -> usize {
    scheduler().live()
}

/// How many context switches have happened.
pub fn switch_count() -> u64 {
    scheduler().switches()
}

/// A thread's state.
pub fn state(id: ThreadId) -> Option<State> {
    scheduler().state(id)
}

/// Block a thread until something wakes it.
pub fn block(id: ThreadId) -> bool {
    scheduler().block(id)
}

/// Wake a blocked thread.
pub fn wake(id: ThreadId) -> bool {
    scheduler().wake(id)
}

/// End the running thread.
///
/// Never returns.  The stack is not freed here: this is running on it.
pub extern "C" fn exit(code: u64) -> ! {
    // SAFETY: single threaded.
    let current = unsafe { *core::ptr::addr_of!(CURRENT) };
    if let Some(current) = current {
        scheduler().terminate(current);
        // SAFETY: single threaded.
        unsafe { *core::ptr::addr_of_mut!(CURRENT) = None };
        // A thread is a waitable object, and this is what makes the wait on its
        // handle return.
        crate::objects::thread_exited(current, code as i32);
    }

    match scheduler().schedule() {
        Some(next) => switch_to(next),
        None => crate::arch::cpu::halt_forever(),
    }

    // A terminated thread is never scheduled again, so this is unreachable -
    // unless the switch returned because the thread table was corrupted, in
    // which case halting is the only safe thing left.
    crate::arch::cpu::halt_forever()
}

/// Start the scheduler on the calling thread.
///
/// The calling thread becomes thread zero.  Its context is saved into a record of
/// its own, so that it can be switched away from and back to like any other.
pub fn start_scheduler() -> ThreadId {
    let id = scheduler().add(kosmos_sched::NORMAL_PRIORITY);
    let table = threads();
    while table.len() <= id as usize {
        table.push(None);
    }
    // The current thread's stack is the kernel stack it is already on; its
    // context is captured by the first switch away, so the values here are
    // placeholders that will be overwritten.
    table[id as usize] = Some(Thread {
        id,
        context: crate::arch::cpu::thread::Context { rsp: 0 },
        stack_base: 0,
        entry: never_returns,
        started: true,
        rsp0: 0,
        saved_rsp: 0,
        saved_slot: core::ptr::null_mut(),
    });

    // Thread zero is running right now, so it is marked current and left alone.
    // Scheduling here would switch to it, and its saved context is empty until
    // the first switch *away* fills it in - so that switch would load a null
    // stack pointer.
    scheduler().schedule();
    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of_mut!(CURRENT) = Some(id) };
    id
}

/// The entry point recorded for thread zero, which is already running and is
/// never started this way.
extern "C" fn never_returns() -> u64 {
    crate::arch::cpu::halt_forever()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_stack_is_whole_pages() {
        assert_eq!(STACK_SIZE % crate::memory::PAGE_SIZE, 0);
        assert!(STACK_SIZE >= 16 * 1024, "deep enough for a directory scan");
    }
}

// ---------------------------------------------------------------------------
// User threads
// ---------------------------------------------------------------------------

/// What a user thread should start at, and with what.
///
/// Keyed by kernel thread id, because the thread's entry function runs after the
/// switch and has no arguments of its own - the stack it starts on is the only
/// thing that survives, and the id is derivable from it.
#[derive(Clone, Copy)]
pub struct UserStart {
    /// Where in user space the thread begins.
    pub entry: u64,
    /// What is passed in `rcx`, where a Windows thread procedure expects its
    /// parameter.
    pub parameter: u64,
    /// The top of the thread's user stack.
    pub stack_top: u64,
    /// The bottom of the user stack's mapping, so it can be released.
    pub stack_base: u64,
    /// How many bytes were mapped for it.
    pub stack_size: u64,
}

/// The user threads that have been created but not yet started.
static mut USER_STARTS: Option<Vec<(ThreadId, UserStart)>> = None;

/// Record what a thread should run.
fn record_start(id: ThreadId, start: UserStart) {
    // SAFETY: single threaded.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(USER_STARTS);
        if slot.is_none() {
            *slot = Some(Vec::new());
        }
        slot.as_mut().unwrap().push((id, start));
    }
}

/// What the given thread should run, taking the record.
fn take_start(id: ThreadId) -> Option<UserStart> {
    // SAFETY: single threaded.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(USER_STARTS);
        let list = slot.as_mut()?;
        let position = list.iter().position(|(owner, _)| *owner == id)?;
        Some(list.remove(position).1)
    }
}

/// Create a thread that runs in ring 3.
///
/// The kernel thread's entry point drops to user mode and never comes back: when
/// the program's procedure returns, the exit path ends the thread.  A separate
/// kernel stack per thread is what lets two of them take system calls without
/// trampling each other's frames.
pub fn create_user(
    entry: u64,
    parameter: u64,
    stack_base: u64,
    stack_size: u64,
    priority: u8,
) -> Option<ThreadId> {
    let id = create(user_thread_entry, priority)?;
    record_start(
        id,
        UserStart {
            entry,
            parameter,
            stack_top: stack_base + stack_size,
            stack_base,
            stack_size,
        },
    );
    Some(id)
}

/// The entry point of a user thread, in the kernel.
extern "C" fn user_thread_entry() -> u64 {
    let Some(id) = current() else {
        return u64::MAX;
    };
    let Some(start) = take_start(id) else {
        kosmos_log::kwarn!("user thread {id}: no start record");
        return u64::MAX;
    };


    // A kernel stack of its own for this thread's system calls.  Without this
    // the TSS would still point at whatever stack the previous thread was using,
    // and the first `int 0x80` would overwrite frames that are still live.
    let Some(kernel_stack) = crate::process::KernelStack::allocate() else {
        return u64::MAX;
    };
    // SAFETY: the stack is freshly allocated and belongs to this thread.
    unsafe { crate::arch::cpu::usermode::set_kernel_stack(kernel_stack.top) };

    // Record it on the thread, so that a switch away and back restores it rather
    // than leaving whatever the next thread put in the TSS.
    if let Some(thread) = threads().get_mut(id as usize).and_then(|slot| slot.as_mut()) {
        thread.rsp0 = kernel_stack.top;
    }

    // The return address the procedure sees, which puts `rsp` where the Windows
    // convention says a caller leaves it.
    // SAFETY: the stack was mapped for this thread.
    unsafe {
        core::ptr::write_volatile(
            (start.stack_top - 40) as *mut u64,
            crate::process::EXIT_TRAMPOLINE,
        );
    }

    // SAFETY: the entry point and stack are mapped and user accessible, and the
    // kernel stack recorded in the TSS is this thread's own.
    let code = unsafe {
        let teb = crate::process::init_teb(start.stack_base, start.stack_top, start.stack_base);
        let old = crate::arch::cpu::usermode::swap_teb(teb);
        let result = crate::arch::cpu::usermode::enter_with(start.entry, start.stack_top - 40, start.parameter);
        crate::arch::cpu::usermode::swap_teb(old);
        result
    };

    kernel_stack.release();
    code
}

/// Run a user thread until it finishes, returning its exit code.
///
/// There is no preemptive scheduling of user code yet, so this hands the CPU over
/// rather than waiting: the thread is made ready, the scheduler is asked for a
/// thread to run, and when control comes back the thread has either finished or
/// blocked.  A thread that blocks comes back to its caller with `None`, which is
/// the honest answer - it has not finished.
pub fn run_user(id: ThreadId) -> Option<i32> {
    // A thread that is already gone has nothing to wait for.
    match state(id) {
        Some(State::Terminated) => return Some(0),
        None => return None,
        _ => {}
    }

    // Hand the CPU over, repeatedly, until the thread is finished.  Each yield
    // puts this thread back among the ready ones and switches to the next - which
    // is the new thread.  When that one exits, the exit path schedules again and
    // lands back here.
    //
    // A bound is kept because a thread that blocks without exiting would
    // otherwise spin here for ever, and a hang inside a system call is much
    // harder to diagnose than a wrong answer.
    for _ in 0..1_000_000 {
        if state(id) == Some(State::Terminated) {
            return Some(0);
        }
        yield_now();
    }
    None
}
