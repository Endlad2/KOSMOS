//! Waiting on objects.
//!
//! `NtWaitForSingleObject` is how a program says "let me sleep until this is
//! done".  An event, a mutex, a process and a thread all support it, because they
//! all have a *dispatcher header*: a state and a list of who is waiting.
//!
//! # The two states
//!
//! A dispatcher object is signalled or not.  An event is signalled by
//! `SetEvent`; a process is signalled when it exits.  A waiter is satisfied when
//! the object becomes signalled, and what happens next depends on the type:
//! an event that is *auto-reset* clears itself when a waiter wakes, while a
//! process stays signalled for ever.
//!
//! # Why this is here rather than in the kernel
//!
//! The rules - who wakes, when the object resets, what happens with two waiters
//! and one signal - are the part that is easy to get wrong and impossible to test
//! from inside a running kernel.  They are tested here, on the host.

use alloc::vec::Vec;

/// What a wait produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitResult {
    /// The object became signalled.
    Signalled,
    /// The timeout expired first.
    Timeout,
    /// The wait was abandoned, which happens when the thread is terminated
    /// while waiting.
    Abandoned,
}

/// The state of a dispatcher object.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WaitState {
    /// Not signalled: a waiter sleeps.
    NotSignalled,
    /// Signalled: a waiter proceeds.
    Signalled,
}

/// The header every waitable object begins with.
///
/// Two states and a list of waiters, which is all a dispatcher needs.  The list
/// is of threads, and a thread here is an opaque identifier because the scheduler
/// does not exist yet - but the *order* and the *rules* do, and they are what is
/// tested.
#[repr(C)]
pub struct DispatcherHeader {
    /// Whether the object is signalled.
    state: WaitState,
    /// Whether the object clears itself when a waiter wakes.
    auto_reset: bool,
    /// Who is waiting, oldest first.
    waiters: Vec<u64>,
    /// How many times the object has been signalled, for diagnostics.
    signal_count: u64,
}

impl DispatcherHeader {
    /// A new object in the not-signalled state.
    ///
    /// A manual-reset object stays signalled once set; an auto-reset one clears
    /// when it wakes a waiter.  Events are the only type that can be either, and
    /// the choice is made when the event is created.
    pub fn new(auto_reset: bool) -> DispatcherHeader {
        DispatcherHeader {
            state: WaitState::NotSignalled,
            auto_reset,
            waiters: Vec::new(),
            signal_count: 0,
        }
    }

    /// A dispatcher that is already signalled, which is what a process that has
    /// exited looks like.
    pub fn signalled() -> DispatcherHeader {
        let mut header = DispatcherHeader::new(false);
        header.state = WaitState::Signalled;
        header.signal_count = 1;
        header
    }

    /// Whether the object is signalled.
    pub fn state(&self) -> WaitState {
        self.state
    }

    /// Whether a wait would return at once.
    pub fn is_signalled(&self) -> bool {
        self.state == WaitState::Signalled
    }

    /// Whether the object clears itself when it wakes someone.
    pub fn is_auto_reset(&self) -> bool {
        self.auto_reset
    }

    /// How many threads are waiting.
    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    /// Signal the object.
    ///
    /// Wakes one waiter if there is one and the object is auto-reset, or every
    /// waiter if it is manual-reset.  Returns how many were woken.
    ///
    /// Signalling an already signalled auto-reset object is not an error and not
    /// a no-op: it is what makes an event a counting semaphore in practice, so
    /// the count of woken waiters is what the caller gets back.
    pub fn signal(&mut self) -> usize {
        self.state = WaitState::Signalled;
        self.signal_count += 1;

        if self.auto_reset {
            // One waiter, and the object goes back to not signalled - which is
            // what "auto reset" means.
            if self.waiters.is_empty() {
                return 0;
            }
            self.waiters.remove(0);
            self.state = WaitState::NotSignalled;
            return 1;
        }

        // Manual reset: everyone waiting goes, and the object stays signalled.
        let woken = self.waiters.len();
        self.waiters.clear();
        woken
    }

    /// Clear the object.
    ///
    /// Returns whether it was signalled.  Clearing a manual-reset event is how a
    /// program arms it again.
    pub fn reset(&mut self) -> bool {
        let was = self.state == WaitState::Signalled;
        self.state = WaitState::NotSignalled;
        was
    }

    /// Add a waiter.
    ///
    /// Returns the wait result: a signalled object satisfies the wait at once and
    /// is never added to the list, which is the difference between a wait that
    /// costs a context switch and one that does not.
    pub fn wait(&mut self, thread: u64) -> Option<WaitResult> {
        if self.state == WaitState::Signalled {
            if self.auto_reset {
                // Consumed by this waiter.
                self.state = WaitState::NotSignalled;
            }
            return Some(WaitResult::Signalled);
        }
        // Already waiting: a thread cannot wait twice on one object.
        if self.waiters.contains(&thread) {
            return None;
        }
        self.waiters.push(thread);
        None
    }

    /// Remove a waiter that gave up, because its timeout expired.
    ///
    /// Returns whether it was waiting.
    pub fn cancel_wait(&mut self, thread: u64) -> bool {
        if let Some(position) = self.waiters.iter().position(|candidate| *candidate == thread) {
            self.waiters.remove(position);
            return true;
        }
        false
    }

    /// How many times the object has been signalled.
    pub fn signal_count(&self) -> u64 {
        self.signal_count
    }
}

/// Wait on several objects, waiting for any one of them.
///
/// `wait_all` false means "return when the first is signalled", which is the
/// common case; true means "wait for all of them", which is how a program waits
/// for a set of work to finish.
///
/// Returns the index of the object that satisfied the wait, or `None` when
/// `wait_all` is set and they are not all signalled yet.
///
/// The rule that matters: with `wait_all` false and an auto-reset object that is
/// already signalled, the object is consumed.  A caller that forgets this loses
/// signals, which is a classic bug.
pub fn wait_any(objects: &mut [&mut DispatcherHeader], thread: u64) -> Option<usize> {
    // First pass: is anything already signalled?  If so, no waiter is queued at
    // all, which is the fast path and the one that matters for a busy program.
    for (index, object) in objects.iter_mut().enumerate() {
        if object.is_signalled() {
            if object.is_auto_reset() {
                object.reset();
            }
            return Some(index);
        }
    }
    // Nothing ready: queue on every one.
    for object in objects.iter_mut() {
        object.wait(thread);
    }
    None
}

/// Wait on several objects, waiting for all of them.
///
/// Returns whether every object was signalled.  A manual-reset object stays
/// signalled; an auto-reset one is consumed by the wait, which is why this
/// returns false when any of them had already been consumed.
pub fn wait_all(objects: &mut [&mut DispatcherHeader]) -> bool {
    if !objects.iter().all(|object| object.is_signalled()) {
        return false;
    }
    for object in objects.iter_mut() {
        if object.is_auto_reset() {
            object.reset();
        }
    }
    true
}

/// A block a waiter is parked on.
///
/// Kept as a value rather than a pointer into a thread structure, because the
/// scheduler does not exist yet and a pointer to nothing would be worse than a
/// plain record of what was asked for.
#[derive(Clone, Copy, Debug)]
pub struct WaitBlock {
    /// Who is waiting.
    pub thread: u64,
    /// What it is waiting for.
    pub object: usize,
    /// How long it is willing to wait, in milliseconds; zero means for ever.
    pub timeout_millis: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_event_is_not_signalled() {
        let event = DispatcherHeader::new(true);
        assert_eq!(event.state(), WaitState::NotSignalled);
        assert!(!event.is_signalled());
        assert_eq!(event.waiter_count(), 0);
    }

    #[test]
    fn an_auto_reset_event_wakes_one_waiter_and_clears() {
        let mut event = DispatcherHeader::new(true);
        // Two threads queue up.
        assert_eq!(event.wait(1), None);
        assert_eq!(event.wait(2), None);
        assert_eq!(event.waiter_count(), 2);

        // One signal wakes one of them.
        assert_eq!(event.signal(), 1);
        assert_eq!(event.waiter_count(), 1, "the other is still waiting");
        assert!(!event.is_signalled(), "auto-reset cleared it");
    }

    #[test]
    fn a_manual_reset_event_wakes_everyone_and_stays_signalled() {
        let mut event = DispatcherHeader::new(false);
        event.wait(1);
        event.wait(2);
        event.wait(3);
        assert_eq!(event.signal(), 3, "all three");
        assert!(event.is_signalled(), "and it stays signalled");
        assert_eq!(event.waiter_count(), 0);
    }

    #[test]
    fn waiting_on_a_signalled_auto_reset_event_consumes_it() {
        let mut event = DispatcherHeader::new(true);
        event.signal();
        assert!(event.is_signalled());
        assert_eq!(event.wait(1), Some(WaitResult::Signalled));
        assert!(!event.is_signalled(), "the waiter consumed the signal");
        assert_eq!(event.wait(2), None, "the next waiter queues");
    }

    #[test]
    fn waiting_on_a_signalled_manual_reset_event_does_not_consume_it() {
        let mut event = DispatcherHeader::new(false);
        event.signal();
        assert_eq!(event.wait(1), Some(WaitResult::Signalled));
        assert!(event.is_signalled(), "still signalled");
        assert_eq!(event.wait(2), Some(WaitResult::Signalled), "the next waiter also proceeds");
    }

    #[test]
    fn a_thread_cannot_wait_twice_on_one_object() {
        let mut event = DispatcherHeader::new(true);
        assert_eq!(event.wait(1), None);
        assert_eq!(event.wait(1), None, "the second call is refused");
        assert_eq!(event.waiter_count(), 1, "and does not queue twice");
    }

    #[test]
    fn a_cancelled_wait_leaves_the_queue() {
        let mut event = DispatcherHeader::new(true);
        event.wait(1);
        event.wait(2);
        assert!(event.cancel_wait(1));
        assert_eq!(event.waiter_count(), 1);
        assert!(!event.cancel_wait(1), "it is already gone");
        // The signal now goes to the thread that is still waiting.
        assert_eq!(event.signal(), 1);
        assert_eq!(event.waiter_count(), 0);
    }

    #[test]
    fn signalling_an_object_nobody_waits_on_keeps_the_signal() {
        let mut event = DispatcherHeader::new(true);
        assert_eq!(event.signal(), 0, "nobody woke");
        assert!(event.is_signalled(), "but the signal is remembered");
        assert_eq!(event.signal_count(), 1);
    }

    #[test]
    fn resetting_clears_a_signal_and_reports_whether_there_was_one() {
        let mut event = DispatcherHeader::new(false);
        assert!(!event.reset(), "it was not signalled");
        event.signal();
        assert!(event.reset(), "it was");
        assert!(!event.is_signalled());
    }

    #[test]
    fn wait_any_returns_the_first_signalled_object() {
        let mut first = DispatcherHeader::new(true);
        let mut second = DispatcherHeader::new(true);
        second.signal();
        let mut objects: [&mut DispatcherHeader; 2] = [&mut first, &mut second];
        assert_eq!(wait_any(&mut objects, 1), Some(1));
    }

    #[test]
    fn wait_any_queues_when_nothing_is_ready() {
        let mut first = DispatcherHeader::new(true);
        let mut second = DispatcherHeader::new(true);
        let mut objects: [&mut DispatcherHeader; 2] = [&mut first, &mut second];
        assert_eq!(wait_any(&mut objects, 7), None);
        assert_eq!(objects[0].waiter_count(), 1);
        assert_eq!(objects[1].waiter_count(), 1);
    }

    #[test]
    fn wait_all_requires_every_object() {
        let mut first = DispatcherHeader::new(false);
        let mut second = DispatcherHeader::new(false);
        first.signal();
        let mut objects: [&mut DispatcherHeader; 2] = [&mut first, &mut second];
        assert!(!wait_all(&mut objects), "the second is not signalled");

        objects[1].signal();
        assert!(wait_all(&mut objects), "now both are");
        // Manual-reset objects keep their signal, so it can be waited on again.
        assert!(objects[0].is_signalled());
        assert!(objects[1].is_signalled());
    }

    #[test]
    fn a_signalled_process_is_waitable_for_ever() {
        // A process that has exited stays signalled: waiting on it again returns
        // at once, which is how a program reads an exit code twice.
        let mut process = DispatcherHeader::signalled();
        assert_eq!(process.wait(1), Some(WaitResult::Signalled));
        assert_eq!(process.wait(2), Some(WaitResult::Signalled));
        assert!(process.is_signalled());
    }
}
