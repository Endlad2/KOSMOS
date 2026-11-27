//! The scheduler's policy.
//!
//! Which thread runs next, who is waiting, and what a tick does - none of that
//! needs to know how a context is switched, and all of it is the part that is
//! easy to get wrong.  So it lives here, where it can be tested thousands of
//! times a second on a host instead of once per boot on a machine.
//!
//! # The model
//!
//! Threads are in one of four states.  The transitions are the whole of the
//! policy:
//!
//! ```text
//!            ready ──────────┐
//!             │  ▲           │
//!      dispatch│  │preempt    │exit
//!             ▼  │           ▼
//!           running        terminated
//!             │  │
//!      blocks │  │ wakes
//!             ▼  │
//!           blocked
//! ```
//!
//! A *blocked* thread is waiting for something and is not on any queue.  A *ready*
//! thread is on exactly one queue.  A *running* thread is the one the CPU is
//! executing.  A *terminated* thread never runs again.
//!
//! # Priorities
//!
//! Higher numbers run first, and within a priority threads take turns.  That is
//! round-robin with priorities, which is what Windows does for its normal
//! priority classes and is enough to make a console responsive while a program
//! computes.

#![no_std]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

/// How many priority levels there are.
pub const PRIORITY_LEVELS: usize = 32;

/// The priority a normal thread runs at.
pub const NORMAL_PRIORITY: u8 = 8;

/// What a thread is doing.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// On a run queue, waiting for a CPU.
    Ready,
    /// The thread the CPU is running.
    Running,
    /// Waiting for something, on no queue.
    Blocked,
    /// Finished, and never runs again.
    Terminated,
}

/// A thread's identity, as the scheduler sees it.
pub type ThreadId = u64;

/// The scheduler.
pub struct Scheduler {
    /// One queue per priority, highest index runs first.
    queues: [VecDeque<ThreadId>; PRIORITY_LEVELS],
    /// Where each thread is, so a state change can find it.
    states: Vec<Option<State>>,
    /// Each thread's priority, indexed by id.
    priorities: Vec<u8>,
    /// The thread the CPU is running, if any.
    current: Option<ThreadId>,
    /// How many threads exist that have not terminated.
    live: usize,
    /// How many context switches have happened, for diagnostics.
    switches: u64,
    /// A round-robin counter, so the same priority does not always go first.
    rotation: usize,
}

impl Scheduler {
    /// An empty scheduler.
    pub fn new() -> Scheduler {
        Scheduler {
            // `VecDeque::new` is not const, so the queues are built here rather
            // than in a constant.
            queues: core::array::from_fn(|_| VecDeque::new()),
            states: Vec::new(),
            priorities: Vec::new(),
            current: None,
            live: 0,
            switches: 0,
            rotation: 0,
        }
    }

    /// Add a thread in the ready state.
    ///
    /// Returns its id.  Ids are dense and never reused: a terminated thread's id
    /// stays terminated, so a stale id cannot name a new thread - the same reason
    /// handles carry a generation.
    pub fn add(&mut self, priority: u8) -> ThreadId {
        let id = self.states.len() as ThreadId;
        let priority = priority.min((PRIORITY_LEVELS - 1) as u8);
        self.states.push(Some(State::Ready));
        self.priorities.push(priority);
        self.queues[priority as usize].push_back(id);
        self.live += 1;
        id
    }

    /// How many threads are alive.
    pub fn live(&self) -> usize {
        self.live
    }

    /// How many context switches have happened.
    pub fn switches(&self) -> u64 {
        self.switches
    }

    /// The thread the CPU is running.
    pub fn current(&self) -> Option<ThreadId> {
        self.current
    }

    /// A thread's state.
    pub fn state(&self, id: ThreadId) -> Option<State> {
        self.states.get(id as usize).copied().flatten()
    }

    /// A thread's priority.
    pub fn priority(&self, id: ThreadId) -> Option<u8> {
        self.priorities.get(id as usize).copied()
    }

    /// How many threads are ready at a priority.
    pub fn ready_at(&self, priority: u8) -> usize {
        self.queues
            .get(priority as usize)
            .map(|queue| queue.len())
            .unwrap_or(0)
    }

    /// How many threads are ready in total.
    pub fn ready(&self) -> usize {
        self.queues.iter().map(|queue| queue.len()).sum()
    }

    /// Choose the next thread to run.
    ///
    /// The highest priority queue with anything in it wins, and within it the
    /// thread that has waited longest.  The current thread is put back on its
    /// queue first, which is what makes this round-robin rather than "run the
    /// same one for ever".
    ///
    /// Returns the thread to switch to, or `None` when nothing can run.
    pub fn schedule(&mut self) -> Option<ThreadId> {
        // Put the running thread back in the queue.
        if let Some(current) = self.current {
            if let Some(Some(State::Running)) = self.states.get(current as usize) {
                let priority = self.priorities[current as usize] as usize;
                self.states[current as usize] = Some(State::Ready);
                self.queues[priority].push_back(current);
            }
            self.current = None;
        }

        // The highest priority that has anything ready.  Scanning from the top
        // is what gives priority its meaning.
        for priority in (0..PRIORITY_LEVELS).rev() {
            if let Some(id) = self.queues[priority].pop_front() {
                self.states[id as usize] = Some(State::Running);
                self.current = Some(id);
                self.switches += 1;
                self.rotation = self.rotation.wrapping_add(1);
                return Some(id);
            }
        }
        None
    }

    /// Take a thread off the CPU because its turn is over.
    ///
    /// The same as [`schedule`](Self::schedule) from the policy's point of view;
    /// separate because the caller's intent differs and a log line that says
    /// "preempted" is worth more than one that says "scheduled".
    pub fn preempt(&mut self) -> Option<ThreadId> {
        self.schedule()
    }

    /// Block a thread until something wakes it.
    ///
    /// Returns false when the thread was not running or ready - a blocked thread
    /// cannot block again, and a terminated one cannot either.
    pub fn block(&mut self, id: ThreadId) -> bool {
        let Some(state) = self.state(id) else {
            return false;
        };
        match state {
            State::Running => {
                self.states[id as usize] = Some(State::Blocked);
                if self.current == Some(id) {
                    self.current = None;
                }
                true
            }
            State::Ready => {
                // Remove it from its queue.  A ready thread that blocks has not
                // run since it was queued, which happens when a wait is
                // satisfied by another thread in between.
                let priority = self.priorities[id as usize] as usize;
                if let Some(position) = self.queues[priority].iter().position(|queued| *queued == id)
                {
                    self.queues[priority].remove(position);
                }
                self.states[id as usize] = Some(State::Blocked);
                true
            }
            _ => false,
        }
    }

    /// Make a blocked thread ready.
    ///
    /// Returns false when it was not blocked, which a caller uses to notice a
    /// double wake - waking a thread twice would queue it twice and run it in two
    /// places at once.
    pub fn wake(&mut self, id: ThreadId) -> bool {
        match self.state(id) {
            Some(State::Blocked) => {
                let priority = self.priorities[id as usize] as usize;
                self.states[id as usize] = Some(State::Ready);
                self.queues[priority].push_back(id);
                true
            }
            _ => false,
        }
    }

    /// End a thread.
    ///
    /// Returns whether it was alive.  A running thread's slot on the CPU is
    /// freed; the caller is responsible for switching away.
    pub fn terminate(&mut self, id: ThreadId) -> bool {
        let Some(state) = self.state(id) else {
            return false;
        };
        match state {
            State::Terminated => false,
            State::Ready => {
                let priority = self.priorities[id as usize] as usize;
                if let Some(position) = self.queues[priority].iter().position(|queued| *queued == id)
                {
                    self.queues[priority].remove(position);
                }
                self.states[id as usize] = Some(State::Terminated);
                self.live -= 1;
                true
            }
            State::Running | State::Blocked => {
                self.states[id as usize] = Some(State::Terminated);
                if self.current == Some(id) {
                    self.current = None;
                }
                self.live -= 1;
                true
            }
        }
    }

    /// Change a thread's priority.
    ///
    /// Moves it between queues if it was ready, which is what makes a priority
    /// change take effect on the next schedule rather than the next block.
    pub fn set_priority(&mut self, id: ThreadId, priority: u8) -> bool {
        let Some(state) = self.state(id) else {
            return false;
        };
        let priority = priority.min((PRIORITY_LEVELS - 1) as u8);
        let previous = self.priorities[id as usize];
        if previous == priority {
            return true;
        }

        if state == State::Ready {
            let old = previous as usize;
            if let Some(position) = self.queues[old].iter().position(|queued| *queued == id) {
                self.queues[old].remove(position);
            }
            self.queues[priority as usize].push_back(id);
        }
        self.priorities[id as usize] = priority;
        true
    }

    /// Whether a thread should give up the CPU to a higher priority one.
    ///
    /// Called on every tick.  Without this a low priority thread that never
    /// blocks keeps a high priority one waiting for ever, which is the difference
    /// between a scheduler and a queue.
    pub fn should_preempt(&self) -> bool {
        let Some(current) = self.current else {
            return self.ready() > 0;
        };
        let current_priority = self.priorities[current as usize] as usize;
        for priority in (current_priority + 1..PRIORITY_LEVELS).rev() {
            if !self.queues[priority].is_empty() {
                return true;
            }
        }
        false
    }
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_thread_is_ready() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(NORMAL_PRIORITY);
        assert_eq!(scheduler.state(id), Some(State::Ready));
        assert_eq!(scheduler.live(), 1);
        assert_eq!(scheduler.ready(), 1);
    }

    #[test]
    fn scheduling_takes_the_only_ready_thread() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(NORMAL_PRIORITY);
        assert_eq!(scheduler.schedule(), Some(id));
        assert_eq!(scheduler.state(id), Some(State::Running));
        assert_eq!(scheduler.current(), Some(id));
        assert_eq!(scheduler.ready(), 0);
    }

    #[test]
    fn scheduling_nothing_returns_none() {
        let mut scheduler = Scheduler::new();
        assert_eq!(scheduler.schedule(), None);
    }

    #[test]
    fn two_threads_take_turns() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        let second = scheduler.add(NORMAL_PRIORITY);

        assert_eq!(scheduler.schedule(), Some(first));
        // The running thread goes back on the queue, so the next schedule takes
        // the other one.
        assert_eq!(scheduler.schedule(), Some(second));
        assert_eq!(scheduler.schedule(), Some(first));
        assert_eq!(scheduler.switches(), 3);
    }

    #[test]
    fn a_higher_priority_thread_runs_first() {
        let mut scheduler = Scheduler::new();
        let low = scheduler.add(1);
        let high = scheduler.add(20);
        assert_eq!(scheduler.schedule(), Some(high), "priority wins over arrival order");
        // Once it is running and gives up the CPU, it goes back on its queue and
        // still wins.
        assert_eq!(scheduler.schedule(), Some(high));
        let _ = low;
    }

    #[test]
    fn a_low_priority_thread_runs_when_nothing_higher_is_ready() {
        let mut scheduler = Scheduler::new();
        let low = scheduler.add(1);
        let high = scheduler.add(20);
        assert_eq!(scheduler.schedule(), Some(high));
        assert_eq!(scheduler.schedule(), Some(high));
        // Terminate the high one; the low one finally runs.
        scheduler.terminate(high);
        assert_eq!(scheduler.schedule(), Some(low));
    }

    #[test]
    fn a_blocked_thread_is_not_scheduled() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        let second = scheduler.add(NORMAL_PRIORITY);
        assert_eq!(scheduler.schedule(), Some(first));
        assert!(scheduler.block(first));
        assert_eq!(scheduler.state(first), Some(State::Blocked));
        assert_eq!(scheduler.schedule(), Some(second));
    }

    #[test]
    fn a_blocked_thread_is_not_scheduled_until_it_wakes() {
        let mut scheduler = Scheduler::new();
        let only = scheduler.add(NORMAL_PRIORITY);
        assert_eq!(scheduler.schedule(), Some(only));
        scheduler.block(only);
        assert_eq!(scheduler.schedule(), None, "nothing else to run");

        assert!(scheduler.wake(only));
        assert_eq!(scheduler.state(only), Some(State::Ready));
        assert_eq!(scheduler.schedule(), Some(only));
    }

    #[test]
    fn waking_a_thread_that_is_not_blocked_is_refused() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(NORMAL_PRIORITY);
        // Ready, not blocked.
        assert!(!scheduler.wake(id), "waking a ready thread would queue it twice");
        scheduler.schedule();
        // Running, not blocked.
        assert!(!scheduler.wake(id));
    }

    #[test]
    fn blocking_a_blocked_thread_is_refused() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(NORMAL_PRIORITY);
        scheduler.schedule();
        assert!(scheduler.block(id));
        assert!(!scheduler.block(id), "it is already blocked");
    }

    #[test]
    fn a_terminated_thread_never_runs_again() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(NORMAL_PRIORITY);
        assert!(scheduler.terminate(id));
        assert_eq!(scheduler.state(id), Some(State::Terminated));
        assert_eq!(scheduler.live(), 0);
        assert_eq!(scheduler.schedule(), None);
        assert!(!scheduler.terminate(id), "it is already gone");
        assert!(!scheduler.wake(id));
    }

    #[test]
    fn terminating_a_ready_thread_removes_it_from_its_queue() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        let second = scheduler.add(NORMAL_PRIORITY);
        assert!(scheduler.terminate(first));
        assert_eq!(scheduler.ready(), 1, "only the second is queued");
        assert_eq!(scheduler.schedule(), Some(second));
    }

    #[test]
    fn a_ready_thread_that_blocks_leaves_its_queue() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        let second = scheduler.add(NORMAL_PRIORITY);
        // Neither has run: both are ready.
        assert!(scheduler.block(second), "a ready thread can block");
        assert_eq!(scheduler.ready(), 1);
        assert_eq!(scheduler.schedule(), Some(first));
    }

    #[test]
    fn a_priority_change_moves_the_thread_between_queues() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(1);
        assert_eq!(scheduler.ready_at(1), 1);
        assert!(scheduler.set_priority(id, 20));
        assert_eq!(scheduler.priority(id), Some(20));
        assert_eq!(scheduler.ready_at(1), 0);
        assert_eq!(scheduler.ready_at(20), 1);
    }

    #[test]
    fn a_priority_above_the_table_is_clamped() {
        let mut scheduler = Scheduler::new();
        let id = scheduler.add(255);
        assert_eq!(scheduler.priority(id), Some((PRIORITY_LEVELS - 1) as u8));
    }

    #[test]
    fn preemption_happens_only_for_a_higher_priority() {
        let mut scheduler = Scheduler::new();
        let low = scheduler.add(2);
        assert_eq!(scheduler.schedule(), Some(low));
        assert!(!scheduler.should_preempt(), "nothing is waiting");

        let equal = scheduler.add(2);
        assert!(!scheduler.should_preempt(), "equal priority does not preempt");

        let high = scheduler.add(20);
        assert!(scheduler.should_preempt(), "a higher priority does");
        assert_eq!(scheduler.preempt(), Some(high));
        let _ = equal;
    }

    #[test]
    fn a_thread_that_never_blocks_still_yields_to_a_higher_priority() {
        // The case that makes should_preempt necessary: the low thread never
        // calls anything that blocks, so without a tick check it would run to
        // completion and the high one would never start.
        let mut scheduler = Scheduler::new();
        let low = scheduler.add(1);
        assert_eq!(scheduler.schedule(), Some(low));
        let high = scheduler.add(30);
        assert!(scheduler.should_preempt());
        assert_eq!(scheduler.preempt(), Some(high));
        assert_eq!(scheduler.state(low), Some(State::Ready), "the low one is queued again");
    }

    #[test]
    fn ids_are_not_reused() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        scheduler.terminate(first);
        let second = scheduler.add(NORMAL_PRIORITY);
        assert_ne!(first, second, "a terminated id must not name a new thread");
        assert_eq!(scheduler.state(first), Some(State::Terminated));
    }

    #[test]
    fn the_live_count_tracks_every_way_a_thread_ends() {
        let mut scheduler = Scheduler::new();
        let first = scheduler.add(NORMAL_PRIORITY);
        let second = scheduler.add(NORMAL_PRIORITY);
        let third = scheduler.add(NORMAL_PRIORITY);
        assert_eq!(scheduler.live(), 3);
        scheduler.terminate(first); // ready
        scheduler.schedule();
        scheduler.terminate(second); // running
        scheduler.block(third);
        scheduler.terminate(third); // blocked
        assert_eq!(scheduler.live(), 0);
    }
}
