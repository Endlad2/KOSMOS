//! The objects a program can hold, and its handles to them.
//!
//! The kernel side of the object manager: one registry of every live object, and
//! one handle table per process.  The rules live in `kosmos-ob` and are tested
//! there; what is here is the storage and the glue to the system calls.
//!
//! # Why a registry
//!
//! An object has to outlive the handle that named it and be found again when a
//! handle is closed or duplicated.  A registry with a reference per entry does
//! that.  It also means a leaked object is visible: the registry knows every one
//! that exists, so a program that opens a thousand events and exits can be shown
//! to have leaked nothing.
//!
//! # What an object is here
//!
//! The types that exist so far are the ones a program can create without a
//! filesystem or a scheduler: events, mutants (mutexes) and semaphores.  Files
//! and processes are objects too, and they will join the registry when the code
//! that creates them does - the header and the handle table are already what they
//! need.

use alloc::vec::Vec;

use kosmos_ob::header::{Object, ObjectHeader, ObjectType};
use kosmos_ob::wait::{DispatcherHeader, WaitState};
use kosmos_ob::HandleTable;

/// The kinds of object the system can create today.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// A signal that can be waited on and set.
    Event,
    /// A mutex: signalled when unowned.
    Mutant,
    /// A counting semaphore.
    Semaphore,
    /// A process that has finished, which is what waiting on one means.
    Process,
    /// A thread: signalled when it exits.
    Thread,
}

/// The body of an object.
pub enum Body {
    /// An event: a dispatcher and nothing else.
    Event(DispatcherHeader),
    /// A mutant with its current owner.
    Mutant { dispatcher: DispatcherHeader, owner: u64, recursion: i32 },
    /// A semaphore with its current count and limit.
    Semaphore { dispatcher: DispatcherHeader, count: i32, limit: i32 },
    /// A process that has exited, with its exit code.
    Process { dispatcher: DispatcherHeader, exit_code: i32 },
    /// A thread, and the kernel thread behind it.
    Thread { dispatcher: DispatcherHeader, thread: u64, exit_code: i32 },
}

impl Body {
    /// The dispatcher of any waitable object.
    pub fn dispatcher(&mut self) -> &mut DispatcherHeader {
        match self {
            Body::Event(dispatcher) => dispatcher,
            Body::Mutant { dispatcher, .. } => dispatcher,
            Body::Semaphore { dispatcher, .. } => dispatcher,
            Body::Process { dispatcher, .. } => dispatcher,
            Body::Thread { dispatcher, .. } => dispatcher,
        }
    }

    /// The kind this body is.
    pub fn kind(&self) -> Kind {
        match self {
            Body::Event(_) => Kind::Event,
            Body::Mutant { .. } => Kind::Mutant,
            Body::Semaphore { .. } => Kind::Semaphore,
            Body::Process { .. } => Kind::Process,
            Body::Thread { .. } => Kind::Thread,
        }
    }
}

/// One object in the registry.
struct Entry {
    /// The header, then the body.  Boxed so the address is stable: a handle
    /// stores the pointer and a `Vec` that grows would move it.
    object: *mut Object<Body>,
}

/// Every live object.
static mut OBJECTS: Vec<Entry> = Vec::new();

/// The handle table of the running process.
///
/// One process runs at a time, so one table; when the scheduler arrives this
/// becomes a table per process and nothing else changes, because the handle
/// operations are already written against a table rather than a global.
static mut HANDLES: Option<HandleTable> = None;

/// The object types, registered once.
static EVENT_TYPE: ObjectType = ObjectType::new("Event", 1, None);
static MUTANT_TYPE: ObjectType = ObjectType::new("Mutant", 2, None);
static SEMAPHORE_TYPE: ObjectType = ObjectType::new("Semaphore", 3, None);
static PROCESS_TYPE: ObjectType = ObjectType::new("Process", 4, None);
static THREAD_TYPE: ObjectType = ObjectType::new("Thread", 5, None);

/// The type an object of a kind belongs to.
fn type_of(kind: Kind) -> &'static ObjectType {
    match kind {
        Kind::Event => &EVENT_TYPE,
        Kind::Mutant => &MUTANT_TYPE,
        Kind::Semaphore => &SEMAPHORE_TYPE,
        Kind::Process => &PROCESS_TYPE,
        Kind::Thread => &THREAD_TYPE,
    }
}

/// The right to modify a mutant.
const MUTANT_MODIFY_STATE: u32 = 0x0000_0001;

/// Who the calling thread is, for object bookkeeping.
///
/// A thread id, or a stand-in when no thread is running - which happens before
/// the scheduler starts, and in the boot self test.  Zero cannot be used because
/// zero is what a mutant records for "nobody owns it".
fn identity() -> u64 {
    crate::thread::current().unwrap_or(UNOWNED_THREAD)
}

/// The owner recorded when no thread owns a mutant.
///
/// A mutant records its owner as a thread id, and zero means "free".  A caller
/// that runs before the scheduler has a current thread therefore cannot use zero
/// as its identity, so this stands in for it.  Nothing schedules a thread with
/// this id, so the two cannot collide.
const UNOWNED_THREAD: u64 = u64::MAX;
/// The right to wait on an object.
const SYNCHRONIZE: u32 = 0x0010_0000;

/// The handle table.
fn handles() -> &'static mut HandleTable {
    // SAFETY: single threaded; one program runs at a time.
    unsafe {
        let slot = &mut *core::ptr::addr_of_mut!(HANDLES);
        if slot.is_none() {
            *slot = Some(HandleTable::new());
        }
        slot.as_mut().unwrap()
    }
}

/// Create an object and return its header.
fn create(kind: Kind, body: Body) -> *mut ObjectHeader {
    let object = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(Object {
        header: ObjectHeader {
            pointer_count: core::sync::atomic::AtomicU32::new(0),
            handle_count: core::sync::atomic::AtomicU32::new(0),
            object_type: type_of(kind),
            name: None,
            flags: core::sync::atomic::AtomicU32::new(0),
        },
        body,
    }));

    // SAFETY: a fresh allocation, initialised before it is published.
    unsafe {
        ObjectHeader::initialise(Object::header_of(object), type_of(kind), None);
        // SAFETY: single threaded.
        (*core::ptr::addr_of_mut!(OBJECTS)).push(Entry { object });
    }
    Object::header_of(object)
}

/// The body of an object, given its header.
///
/// # Safety
/// The header must be one this module created.
unsafe fn body_of(header: *mut ObjectHeader) -> &'static mut Body {
    &mut *Object::<Body>::body(header)
}

/// Whether a header names an object this module created.
///
/// A program supplies handle values, and a handle resolves through the table -
/// so a pointer from the table is already trusted.  This check is the belt to
/// that braces: a corrupted table must not become an arbitrary write.
fn is_known(header: *const ObjectHeader) -> bool {
    // SAFETY: single threaded.
    let objects = unsafe { &*core::ptr::addr_of!(OBJECTS) };
    objects.iter().any(|entry| {
        // SAFETY: every entry holds a live boxed object.
        unsafe { Object::header_of(entry.object) as *const ObjectHeader == header }
    })
}

// ---------------------------------------------------------------------------
// The operations the system calls use
// ---------------------------------------------------------------------------

/// Create an event and open a handle to it.
///
/// `manual_reset` false gives an auto-reset event, which is the common case: it
/// clears itself when one waiter wakes.  `initial` true creates it signalled.
pub fn create_event(manual_reset: bool, initial: bool, access: u32) -> Option<u32> {
    let mut dispatcher = DispatcherHeader::new(!manual_reset);
    if initial {
        dispatcher.signal();
    }
    let header = create(Kind::Event, Body::Event(dispatcher));
    // SAFETY: the header was just created and is live.
    let handle = unsafe { handles().open(header, access) };
    if handle.is_null() {
        return None;
    }
    Some(handle.as_u32())
}

/// Create a mutant, signalled when nobody owns it.
pub fn create_mutant(initial_owner: bool, access: u32) -> Option<u32> {
    let mut dispatcher = DispatcherHeader::new(false);
    if !initial_owner {
        // A mutant with no owner is signalled.
        dispatcher.signal();
    }
    let header = create(
        Kind::Mutant,
        Body::Mutant {
            dispatcher,
            owner: if initial_owner { 1 } else { 0 },
            recursion: if initial_owner { 1 } else { 0 },
        },
    );
    // SAFETY: the header is live.
    let handle = unsafe { handles().open(header, access) };
    if handle.is_null() {
        return None;
    }
    Some(handle.as_u32())
}

/// Create a counting semaphore.
pub fn create_semaphore(initial: i32, limit: i32, access: u32) -> Option<u32> {
    if limit <= 0 || initial < 0 || initial > limit {
        return None;
    }
    let mut dispatcher = DispatcherHeader::new(false);
    if initial > 0 {
        dispatcher.signal();
    }
    let header = create(
        Kind::Semaphore,
        Body::Semaphore { dispatcher, count: initial, limit },
    );
    // SAFETY: the header is live.
    let handle = unsafe { handles().open(header, access) };
    if handle.is_null() {
        return None;
    }
    Some(handle.as_u32())
}

/// The object that stands for a thread, by kernel thread id.
static mut THREAD_OBJECTS: Vec<(u64, *mut ObjectHeader)> = Vec::new();

/// Create the object that a thread handle names.
///
/// A thread is waitable, so it is a dispatcher object like any other: waiting on
/// it means "let it run, and tell me when it has finished".  Making it a real
/// object rather than a special case is what lets `NtWaitForSingleObject` and
/// `WaitForMultipleObjects` work on a thread without knowing what a thread is.
pub fn create_thread_object(thread: u64, access: u32) -> Option<u32> {
    let header = create(
        Kind::Thread,
        Body::Thread { dispatcher: DispatcherHeader::new(false), thread, exit_code: 0 },
    );
    // SAFETY: the header was just created and is live.
    unsafe {
        (*core::ptr::addr_of_mut!(THREAD_OBJECTS)).push((thread, header));
        let handle = handles().open(header, access);
        if handle.is_null() {
            return None;
        }
        Some(handle.as_u32())
    }
}

/// Note that a thread has exited, which signals its object.
pub fn thread_exited(thread: u64, exit_code: i32) {
    // SAFETY: single threaded.
    unsafe {
        let list = &mut *core::ptr::addr_of_mut!(THREAD_OBJECTS);
        if let Some((_, header)) = list.iter().find(|(id, _)| *id == thread) {
            let body = body_of(*header);
            if let Body::Thread { dispatcher, exit_code: code, .. } = body {
                *code = exit_code;
                dispatcher.signal();
            }
        }
    }
}

/// Set an object to signalled.
///
/// Returns the number of waiters woken, or `None` when the handle does not name
/// an object that can be signalled.
pub fn set_event(handle: u32, access: u32) -> Option<usize> {
    // SAFETY: the table validates the handle before handing back a pointer.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access);
        if header.is_null() || !is_known(header) {
            return None;
        }
        Some(body_of(header).dispatcher().signal())
    }
}

/// Clear an object to not signalled.
pub fn reset_event(handle: u32, access: u32) -> Option<bool> {
    // SAFETY: as above.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access);
        if header.is_null() || !is_known(header) {
            return None;
        }
        Some(body_of(header).dispatcher().reset())
    }
}

/// Release a semaphore, raising its count.
///
/// Returns the count before the release, which is what the caller gets back.
pub fn release_semaphore(handle: u32, access: u32, count: i32) -> Option<i32> {
    if count <= 0 {
        return None;
    }
    // SAFETY: as above.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access);
        if header.is_null() || !is_known(header) {
            return None;
        }
        let body = body_of(header);
        match body {
            Body::Semaphore { dispatcher, count: current, limit } => {
                let previous = *current;
                *current = (*current + count).min(*limit);
                dispatcher.signal();
                Some(previous)
            }
            _ => None,
        }
    }
}

/// Whether a handle names a signalled object, without waiting.
pub fn is_signalled(handle: u32, access: u32) -> Option<bool> {
    // SAFETY: as above.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access);
        if header.is_null() || !is_known(header) {
            return None;
        }
        Some(body_of(header).dispatcher().state() == WaitState::Signalled)
    }
}

/// Wait for ever.
///
/// A distinct value from zero, because the two mean opposite things: zero polls
/// and returns at once, and this waits without a limit.  Conflating them is a
/// hang, and it is a hang that looks like a working program - which is exactly
/// how it presented.
pub const FOREVER: u64 = u64::MAX;

/// Wait on an object.
///
/// A timeout of zero polls: the answer is "signalled or not" right now.  Any
/// other value sleeps on the timer until the object signals or the time runs out,
/// and [`FOREVER`] never gives up.  There is no scheduler yet, so "sleep" means
/// halting the CPU - which is what waiting is when there is only one thread.
pub fn wait(handle: u32, access: u32, timeout_millis: u64) -> Option<bool> {
    // SAFETY: as above.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access);
        if header.is_null() || !is_known(header) {
            return None;
        }

        let deadline = if timeout_millis == FOREVER {
            None
        } else if timeout_millis == 0 {
            // A poll: one look, no sleeping.  Represented as a deadline of now.
            Some(crate::arch::ticks())
        } else {
            Some(crate::arch::ticks() + millis_to_ticks(timeout_millis))
        };

        let owner = identity();
        loop {
            {
                let body = body_of(header);
                // A mutant is special: taking it means taking ownership, not
                // just consuming a signal.  A thread that already owns it waits
                // again and the recursion count goes up.
                let taken = match body {
                    Body::Mutant { dispatcher, owner: current, recursion } => {
                        // Zero means "nobody owns it", so a thread that is
                        // itself identified by zero would look like an owner it
                        // is not - and taking the lock would silently do
                        // nothing.  The ownership test has to exclude it.
                        if *current != 0 && *current == owner {
                            *recursion += 1;
                            true
                        } else if dispatcher.is_signalled() {
                            *current = owner;
                            *recursion = 1;
                            dispatcher.reset();
                            true
                        } else {
                            false
                        }
                    }
                    Body::Semaphore { dispatcher, count, .. } => {
                        // Taking a semaphore is counting down, not just
                        // consuming a signal: the count is what the object is
                        // for, and it is what makes the next take fail.
                        if dispatcher.is_signalled() && *count > 0 {
                            *count -= 1;
                            if *count == 0 {
                                dispatcher.reset();
                            }
                            true
                        } else {
                            false
                        }
                    }
                    other => {
                        let dispatcher = other.dispatcher();
                        if dispatcher.is_signalled() {
                            if dispatcher.is_auto_reset() {
                                dispatcher.reset();
                            }
                            true
                        } else {
                            false
                        }
                    }
                };
                if !taken {
                    // A thread is not merely signalled: it has to be run.  There
                    // is no preemptive scheduling of user code, so waiting on a
                    // thread is what starts it - and the wait returns when it has
                    // finished, which is exactly the contract.
                    if let Body::Thread { thread, .. } = body_of(header) {
                        let id = *thread;
                        crate::thread::run_user(id);
                        // Look again at once: the thread has now finished, so its
                        // object is signalled and the wait is over.  Falling
                        // through to the halt below would sleep on a condition
                        // that is already true.
                        continue;
                    }
                }
                if taken {
                    return Some(true);
                }
            }

            if let Some(deadline) = deadline {
                if crate::arch::ticks() >= deadline {
                    return Some(false);
                }
            }

            crate::arch::cpu::halt();
        }
    }
}

/// Give up a mutant.
///
/// A mutant is signalled while nobody owns it.  Waiting on it takes ownership; a
/// thread that already owns it waits again and the recursion count goes up, which
/// is what lets a lock be taken twice by the same thread.  Releasing gives back
/// one level, and the mutant becomes signalled again when the count reaches zero.
///
/// Returns the recursion count *before* the release, which is what the caller
/// gets back as the previous count.
pub fn release_mutant(handle: u32) -> Option<i32> {
    // The same identity the wait path records, or the owner would never match
    // the thread that took the lock.
    let owner = identity();
    // SAFETY: the table validates the handle before handing back a pointer.
    unsafe {
        let header = handles().lookup(kosmos_ob::HandleValue::from_u32(handle), MUTANT_MODIFY_STATE);
        if header.is_null() || !is_known(header) {
            return None;
        }
        let body = body_of(header);
        match body {
            Body::Mutant { dispatcher, owner: current, recursion } => {
                // Only the owner may release.  A mutant released by a thread
                // that does not hold it would let two threads believe they own
                // the lock at once, which is the whole failure a mutex exists to
                // prevent.
                if *current != owner {
                    return None;
                }
                let previous = *recursion;
                *recursion -= 1;
                if *recursion <= 0 {
                    // The last level: give up ownership, and the mutant becomes
                    // signalled for whoever is waiting.
                    *recursion = 0;
                    *current = 0;
                    dispatcher.signal();
                }
                Some(previous)
            }
            _ => None,
        }
    }
}

/// Wait on several objects at once.
///
/// `wait_all` false returns as soon as any one is signalled, and the answer is
/// which one.  `wait_all` true returns only when every one is.
///
/// The outer `Option` is "were the handles valid"; the inner is "did the wait
/// succeed, and at which index".
pub fn wait_multiple(handles: &[u32], wait_all: bool, timeout_millis: u64) -> Option<Option<usize>> {
    if handles.is_empty() || handles.len() > 64 {
        return None;
    }

    let deadline = if timeout_millis == FOREVER {
        None
    } else if timeout_millis == 0 {
        Some(crate::arch::ticks())
    } else {
        Some(crate::arch::ticks() + millis_to_ticks(timeout_millis))
    };

    loop {
        let mut all_signalled = true;
        let mut first = None;

        for (index, handle) in handles.iter().enumerate() {
            // SAFETY: the table validates each handle.
            let header = unsafe {
                handles_lookup(*handle, SYNCHRONIZE)
            };
            if header.is_null() || unsafe { !is_known(header) } {
                return None;
            }
            // SAFETY: the header is live and known.
            let signalled = unsafe { body_of(header).dispatcher().is_signalled() };

            if signalled {
                if first.is_none() {
                    first = Some(index);
                }
            } else {
                all_signalled = false;
            }
        }

        if wait_all {
            if all_signalled {
                // Consume every auto-reset signal, which is what waiting for all
                // of them means.
                for handle in handles {
                    // SAFETY: validated above.
                    unsafe {
                        let header = handles_lookup(*handle, SYNCHRONIZE);
                        let dispatcher = body_of(header).dispatcher();
                        if dispatcher.is_auto_reset() {
                            dispatcher.reset();
                        }
                    }
                }
                return Some(Some(0));
            }
        } else if let Some(index) = first {
            // Consume the one that satisfied the wait.
            // SAFETY: validated above.
            unsafe {
                let header = handles_lookup(handles[index], SYNCHRONIZE);
                let dispatcher = body_of(header).dispatcher();
                if dispatcher.is_auto_reset() {
                    dispatcher.reset();
                }
            }
            return Some(Some(index));
        }

        if let Some(deadline) = deadline {
            if crate::arch::ticks() >= deadline {
                return Some(None);
            }
        }
        crate::arch::cpu::halt();
    }
}

/// Look up a handle with the given access.
///
/// # Safety
/// The caller must not hold the returned pointer past the handle's lifetime.
unsafe fn handles_lookup(handle: u32, access: u32) -> *mut ObjectHeader {
    handles().lookup(kosmos_ob::HandleValue::from_u32(handle), access)
}

/// Close a handle.
///
/// `None` when the handle was not valid - already closed, or never issued.  That
/// distinction matters: closing a handle twice is a bug in the caller and must be
/// reported, not silently accepted, because a silently accepted close is a
/// double release of the object's reference.
///
/// `Some(true)` when this released the object's last reference.
pub fn close(handle: u32) -> Option<bool> {
    let value = kosmos_ob::HandleValue::from_u32(handle);
    // Check first: `close` reports whether the last reference went, not whether
    // the handle existed.
    let exists = {
        // SAFETY: a lookup never dereferences without a slot.
        unsafe { !handles().lookup(value, 0).is_null() }
    };
    if !exists {
        return None;
    }
    // SAFETY: the handle is valid.
    Some(unsafe { handles().close(value) })
}

/// Duplicate a handle into the same table, with the given access.
pub fn duplicate(handle: u32, access: u32) -> Option<u32> {
    // SAFETY: the table validates the handle.
    unsafe {
        let value = kosmos_ob::HandleValue::from_u32(handle);
        // Look the source up first, so the two borrows of the table do not
        // overlap: the object outlives both because the source handle holds a
        // reference to it.
        let header = handles().lookup(value, 0);
        if header.is_null() {
            return None;
        }
        // A duplicate cannot be granted more than the original holds.
        let granted = handles().access(value).unwrap_or(0) & access;
        let copy = handles().open(header, granted);
        if copy.is_null() {
            None
        } else {
            Some(copy.as_u32())
        }
    }
}

/// How many objects exist, for diagnostics.
pub fn object_count() -> usize {
    // SAFETY: single threaded.
    unsafe { (*core::ptr::addr_of!(OBJECTS)).len() }
}

/// How many handles the running process has open.
pub fn handle_count() -> u32 {
    handles().len()
}

/// Convert milliseconds to timer ticks, rounding up.
fn millis_to_ticks(millis: u64) -> u64 {
    let per_tick = u64::from(1000 / crate::arch::cpu::TIMER_HZ).max(1);
    millis.div_ceil(per_tick)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milliseconds_round_up_to_ticks() {
        // One tick is ten milliseconds at a hundred hertz.
        assert_eq!(millis_to_ticks(1), 1, "a partial tick still waits one");
        assert_eq!(millis_to_ticks(10), 1);
        assert_eq!(millis_to_ticks(11), 2);
        assert_eq!(millis_to_ticks(100), 10);
    }
}
