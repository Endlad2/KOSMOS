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
    table[id as usize] = Some(Thread { id, context, stack_base: base, entry, started: false });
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
fn switch_to(next: ThreadId) {
    // SAFETY: single threaded; the table is indexed by an id the scheduler issued.
    unsafe {
        let current = *core::ptr::addr_of!(CURRENT);
        let table = threads();

        let (next_rsp, next_started) = match table.get(next as usize).and_then(|slot| slot.as_ref())
        {
            Some(thread) => (thread.context.rsp, thread.started),
            None => return,
        };
        let next_context = crate::arch::cpu::thread::Context { rsp: next_rsp };

        *core::ptr::addr_of_mut!(CURRENT) = Some(next);
        if let Some(thread) = table.get_mut(next as usize).and_then(|slot| slot.as_mut()) {
            thread.started = true;
        }

        match current {
            Some(current) if current != next => {
                let old = match table.get_mut(current as usize).and_then(|slot| slot.as_mut()) {
                    Some(thread) => &mut thread.context as *mut crate::arch::cpu::thread::Context,
                    None => return,
                };
                crate::arch::cpu::thread::kosmos_switch_context(old, &next_context);
            }
            _ => {
                // Nothing to save: this is the first switch into the thread.
                // Its entry point is on its own stack, so no register has to
                // survive the call.
                let _ = next_started;
                crate::arch::cpu::thread::start(&next_context);
            }
        }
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
    });

    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of_mut!(CURRENT) = Some(id) };
    let _ = scheduler().schedule();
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
