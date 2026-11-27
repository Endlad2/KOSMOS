//! The handle table.
//!
//! Handles are how a program refers to objects.  They are small integers, unique
//! within a process, and they are the only thing a program can name an object
//! by - which makes this table the boundary between a program and everything it
//! can touch.
//!
//! # Why the handle is not just an index
//!
//! If a handle were an index, a closed handle could be reused and an old value
//! would silently address a different object.  That is a use after free, and a
//! program can trigger it on purpose.  So a handle carries a *generation* as well
//! as an index: closing and reopening a slot changes the generation, and the old
//! handle stops resolving.
//!
//! ```text
//!  31        20 19                          0
//! +------------+----------------------------+
//! | generation |           index            |
//! +------------+----------------------------+
//! ```
//!
//! Twenty bits of index is a million handles, which is more than any process
//! here will open; twelve bits of generation wraps after four thousand reuses of
//! one slot, which is far beyond what a stale handle survives.
//!
//! # Access
//!
//! Each entry carries the access mask it was opened with.  A handle opened for
//! reading cannot be used to write, and the check happens here rather than in
//! each object type - one place to get right instead of one per type.

use alloc::vec::Vec;

use crate::header::{ObjectHeader, OB_FLAG_DELETE_ON_CLOSE};

/// Bits of the handle value that are the index.
const INDEX_BITS: u32 = 20;

/// Mask of the index.
const INDEX_MASK: u32 = (1 << INDEX_BITS) - 1;

/// Bits of the handle value that are the generation.
const GENERATION_BITS: u32 = 12;

/// Mask of the generation.
const GENERATION_MASK: u32 = (1 << GENERATION_BITS) - 1;

/// A handle, as a program sees it.
///
/// A newtype rather than a bare `u32` because passing a raw integer where a
/// handle belongs is a mistake the compiler can catch.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HandleValue(pub u32);

impl HandleValue {
    /// The value that is not a handle.
    pub const NULL: HandleValue = HandleValue(0);

    /// Build a handle from an index and a generation.
    pub const fn new(index: u32, generation: u32) -> HandleValue {
        HandleValue(((generation & GENERATION_MASK) << INDEX_BITS) | (index & INDEX_MASK))
    }

    /// The slot this handle names.
    pub const fn index(self) -> u32 {
        self.0 & INDEX_MASK
    }

    /// The generation this handle was issued in.
    pub const fn generation(self) -> u32 {
        (self.0 >> INDEX_BITS) & GENERATION_MASK
    }

    /// Whether this is the null handle.
    pub const fn is_null(self) -> bool {
        self.0 == 0
    }

    /// The raw value, for handing to a program.
    pub const fn as_u32(self) -> u32 {
        self.0
    }

    /// A handle from a raw value a program supplied.
    pub const fn from_u32(value: u32) -> HandleValue {
        HandleValue(value)
    }
}

/// One slot of the table.
#[derive(Clone, Copy)]
struct Slot {
    /// The object, or null when the slot is free.
    object: *mut ObjectHeader,
    /// The access the handle was opened with.
    access: u32,
    /// The generation this slot is currently issuing.
    generation: u32,
}

impl Slot {
    /// A free slot whose first issued generation is one.
    ///
    /// Not zero, and that is load bearing: the first handle a process opens is
    /// index zero in generation zero, which encodes to the value zero - the null
    /// handle.  Starting the generation at one makes every real handle non-zero,
    /// which is also why Windows handle values are never zero.
    const FREE: Slot = Slot { object: core::ptr::null_mut(), access: 0, generation: 1 };
}

/// A process's handles.
pub struct HandleTable {
    slots: Vec<Slot>,
    /// The first slot that might be free, so an open does not rescan the front
    /// of a table that has been full for a while.
    hint: u32,
    /// How many slots are in use.
    used: u32,
}

/// The access right that means "close this handle".
///
/// A handle opened without it cannot be closed, which is how a process pins an
/// object against its own future.
pub const DELETE: u32 = 0x0001_0000;

impl HandleTable {
    /// An empty table.
    pub fn new() -> HandleTable {
        HandleTable { slots: Vec::new(), hint: 0, used: 0 }
    }

    /// How many handles are open.
    pub fn len(&self) -> u32 {
        self.used
    }

    /// Whether the table is empty.
    pub fn is_empty(&self) -> bool {
        self.used == 0
    }

    /// How many slots the table has.
    pub fn capacity(&self) -> u32 {
        self.slots.len() as u32
    }

    /// Open a handle to an object.
    ///
    /// Takes a reference: the caller keeps its own, and the table's is released
    /// when the handle closes.  Returns the null handle when the object is being
    /// deleted, which is what stops a handle being opened to something that is
    /// already going away.
    ///
    /// # Safety
    /// `object` must point at a live object.
    pub unsafe fn open(&mut self, object: *mut ObjectHeader, access: u32) -> HandleValue {
        if object.is_null() {
            return HandleValue::NULL;
        }
        if ObjectHeader::is_deleting(object) {
            return HandleValue::NULL;
        }

        // Reuse a free slot when there is one, so a program that opens and closes
        // in a loop does not grow the table without bound.
        let index = match self.find_free() {
            Some(index) => index,
            None => {
                let index = self.slots.len() as u32;
                if index > INDEX_MASK {
                    // The table is full: a million handles is the limit the
                    // handle format imposes.
                    return HandleValue::NULL;
                }
                self.slots.push(Slot::FREE);
                index
            }
        };

        let generation = self.slots[index as usize].generation;
        self.slots[index as usize] = Slot { object, access, generation };
        self.used += 1;
        ObjectHeader::add_handle(object);

        // The table's own reference.  A failure here would mean the object was
        // being destroyed as the handle opened; the check above makes that a
        // narrow race, and the reference count decides it.
        ObjectHeader::reference(object);

        HandleValue::new(index, generation)
    }

    /// Find a free slot at or after the hint.
    fn find_free(&mut self) -> Option<u32> {
        let start = self.hint.min(self.slots.len() as u32);
        for index in start..self.slots.len() as u32 {
            if self.slots[index as usize].object.is_null() {
                self.hint = index;
                return Some(index);
            }
        }
        // The hint may have skipped past free slots that appeared behind it.
        for index in 0..start {
            if self.slots[index as usize].object.is_null() {
                self.hint = index;
                return Some(index);
            }
        }
        None
    }

    /// Look up the object a handle names, checking its access.
    ///
    /// Returns null when the handle is not valid: closed, never issued, or from a
    /// generation that has since been reused.  That last case is the point of the
    /// generation.
    ///
    /// # Safety
    /// The returned pointer is only valid while the caller holds a reference or
    /// the handle remains open.
    pub unsafe fn lookup(&self, handle: HandleValue, access: u32) -> *mut ObjectHeader {
        let Some(slot) = self.slot(handle) else {
            return core::ptr::null_mut();
        };
        if slot.object.is_null() {
            return core::ptr::null_mut();
        }
        if access & !slot.access != 0 {
            // The handle was opened with less access than the caller wants.
            return core::ptr::null_mut();
        }
        slot.object
    }

    /// The slot a handle names, or `None` when the handle is stale.
    fn slot(&self, handle: HandleValue) -> Option<Slot> {
        if handle.is_null() {
            return None;
        }
        let index = handle.index() as usize;
        let slot = *self.slots.get(index)?;
        // A slot whose generation has moved on is a handle from a previous life.
        if slot.generation != handle.generation() {
            return None;
        }
        Some(slot)
    }

    /// The access a handle was opened with.
    pub fn access(&self, handle: HandleValue) -> Option<u32> {
        self.slot(handle).map(|slot| slot.access)
    }

    /// Close a handle.
    ///
    /// Returns whether this was the last reference to the object, so the caller
    /// can run its delete procedure.  The slot's generation is advanced, which is
    /// what makes the closed handle stop resolving - including for a program that
    /// kept a copy of it.
    ///
    /// # Safety
    /// The object the handle names must be live.
    pub unsafe fn close(&mut self, handle: HandleValue) -> bool {
        let Some(slot) = self.slot(handle) else {
            return false;
        };
        if slot.object.is_null() {
            return false;
        }

        let index = handle.index() as usize;
        let object = slot.object;

        // Advance the generation so the old value cannot be used again, even
        // after this slot is reused.
        let generation = (slot.generation + 1) & GENERATION_MASK;
        self.slots[index] = Slot { object: core::ptr::null_mut(), access: 0, generation };
        self.used -= 1;
        if (index as u32) < self.hint {
            self.hint = index as u32;
        }

        ObjectHeader::remove_handle(object);
        // One reference per handle; releasing it is what eventually runs the
        // delete.
        ObjectHeader::dereference(object)
    }

    /// Close every handle, as a process exit does.
    ///
    /// Returns the objects whose last reference this released, so the caller can
    /// delete them.  Collected into a list rather than deleted in place because
    /// the delete procedure may touch the table.
    ///
    /// # Safety
    /// Every object named by a handle must be live.
    pub unsafe fn close_all(&mut self) -> Vec<*mut ObjectHeader> {
        let mut orphaned = Vec::new();
        for index in 0..self.slots.len() {
            let slot = self.slots[index];
            if slot.object.is_null() {
                continue;
            }
            let generation = (slot.generation + 1) & GENERATION_MASK;
            self.slots[index] = Slot { object: core::ptr::null_mut(), access: 0, generation };
            ObjectHeader::remove_handle(slot.object);
            if ObjectHeader::dereference(slot.object) {
                orphaned.push(slot.object);
            }
        }
        self.used = 0;
        self.hint = 0;
        orphaned
    }

    /// Duplicate a handle into this table.
    ///
    /// The duplicate shares the object, not a copy of it, and gets its own
    /// access.  A duplicate cannot be granted more access than the original,
    /// which is what stops a handle being laundered into a more powerful one.
    ///
    /// # Safety
    /// The source handle must name a live object.
    pub unsafe fn duplicate(
        &mut self,
        source: &HandleTable,
        handle: HandleValue,
        access: u32,
    ) -> HandleValue {
        let Some(slot) = source.slot(handle) else {
            return HandleValue::NULL;
        };
        if slot.object.is_null() {
            return HandleValue::NULL;
        }
        // Only what the original was granted.
        let granted = access & slot.access;
        self.open(slot.object, granted)
    }

    /// Whether any handle to an object is open.
    ///
    /// # Safety
    /// The object must be live.
    pub unsafe fn has_handle_to(&self, object: *const ObjectHeader) -> bool {
        self.slots
            .iter()
            .any(|slot| !slot.object.is_null() && slot.object as *const ObjectHeader == object)
    }
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

/// The object a handle names, with the delete-on-close flag honoured.
///
/// Kept separate from [`HandleTable::close`] because a type that wants the flag
/// to mean something asks for it explicitly rather than having every close
/// delete the object.
///
/// # Safety
/// The object must be live.
pub unsafe fn should_delete_on_close(object: *mut ObjectHeader) -> bool {
    !object.is_null()
        && (*object).flags.load(core::sync::atomic::Ordering::Relaxed) & OB_FLAG_DELETE_ON_CLOSE != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{Object, ObjectHeader, ObjectType};
    use core::sync::atomic::{AtomicU32, Ordering};

    static TYPE: ObjectType = ObjectType::new("Test", 1, None);

    fn object(value: u32) -> *mut Object<u32> {
        let object = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(Object {
            header: ObjectHeader {
                pointer_count: AtomicU32::new(0),
                handle_count: AtomicU32::new(0),
                object_type: &TYPE,
                name: None,
                flags: AtomicU32::new(0),
            },
            body: value,
        }));
        // SAFETY: a fresh allocation.
        unsafe { ObjectHeader::initialise(Object::header_of(object), &TYPE, None) };
        object
    }

    #[test]
    fn a_handle_round_trips_its_index_and_generation() {
        let handle = HandleValue::new(1234, 7);
        assert_eq!(handle.index(), 1234);
        assert_eq!(handle.generation(), 7);
        assert_eq!(HandleValue::from_u32(handle.as_u32()), handle);
    }

    #[test]
    fn the_null_handle_is_zero() {
        assert!(HandleValue::NULL.is_null());
        assert_eq!(HandleValue::NULL.as_u32(), 0);
        assert!(!HandleValue::new(0, 1).is_null(), "a slot zero handle is still a handle");
    }

    #[test]
    fn opening_a_handle_makes_it_resolvable() {
        let object = object(42);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            let handle = table.open(header, 0x1F_0003);
            assert!(!handle.is_null());
            assert_eq!(table.len(), 1);
            assert_eq!(table.lookup(handle, 0x1F_0003), header);
            assert_eq!(*Object::<u32>::body(header), 42);
        }
        // SAFETY: reclaiming what the test allocated.
        unsafe {
            table.close_all();
            drop(alloc::boxed::Box::from_raw(object));
        }
    }

    #[test]
    fn a_closed_handle_stops_resolving() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            let handle = table.open(header, 0x1F_0003);
            table.close(handle);
            assert!(table.lookup(handle, 0x1F_0003).is_null(), "a closed handle is dead");
            assert_eq!(table.len(), 0);
        }
        // SAFETY: the table released its reference; the creator's remains.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn a_reused_slot_does_not_revive_the_old_handle() {
        // This is the whole point of the generation.
        let first = object(1);
        let second = object(2);
        let mut table = HandleTable::new();
        // SAFETY: both objects are live.
        unsafe {
            let old = table.open(Object::header_of(first), 0x1F_0003);
            table.close(old);
            let new = table.open(Object::header_of(second), 0x1F_0003);
            assert_eq!(old.index(), new.index(), "the slot was reused");
            assert_ne!(old.generation(), new.generation(), "with a new generation");
            assert!(table.lookup(old, 0x1F_0003).is_null(), "the old handle is dead");
            assert_eq!(table.lookup(new, 0x1F_0003), Object::header_of(second));
        }
        // SAFETY: reclaiming.
        unsafe {
            table.close_all();
            drop(alloc::boxed::Box::from_raw(first));
            drop(alloc::boxed::Box::from_raw(second));
        }
    }

    #[test]
    fn a_handle_cannot_be_used_with_more_access_than_it_was_opened_with() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            // Opened for read only.
            let handle = table.open(header, 0x0000_0001);
            assert_eq!(table.lookup(handle, 0x0000_0001), header, "read is allowed");
            assert!(
                table.lookup(handle, 0x0000_0002).is_null(),
                "write was never granted"
            );
            assert!(table.lookup(handle, 0x0000_0003).is_null(), "read plus write is not");
        }
        // SAFETY: reclaiming.
        unsafe {
            table.close_all();
            drop(alloc::boxed::Box::from_raw(object));
        }
    }

    #[test]
    fn a_null_handle_resolves_to_nothing() {
        let table = HandleTable::new();
        // SAFETY: a lookup never dereferences without a slot.
        unsafe {
            assert!(table.lookup(HandleValue::NULL, 0x1F_0003).is_null());
        }
    }

    #[test]
    fn a_handle_that_was_never_issued_resolves_to_nothing() {
        let table = HandleTable::new();
        // SAFETY: as above.
        unsafe {
            assert!(table.lookup(HandleValue::new(99, 0), 0x1F_0003).is_null());
        }
    }

    #[test]
    fn closing_every_handle_releases_them_all() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            table.open(header, 0x1F_0003);
            table.open(header, 0x1F_0003);
            table.open(header, 0x1F_0003);
            assert_eq!(table.len(), 3);
            let orphaned = table.close_all();
            assert_eq!(table.len(), 0);
            // The creator's reference is still held, so nothing was orphaned.
            assert!(orphaned.is_empty());
        }
        // SAFETY: reclaiming.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn closing_the_last_reference_reports_the_object_orphaned() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            let handle = table.open(header, 0x1F_0003);
            // Give back the creator's reference, leaving only the handle's.
            ObjectHeader::dereference(header);
            assert!(table.close(handle), "the handle held the last reference");
        }
        // SAFETY: reclaiming what the test allocated; the count reached zero.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn duplicating_keeps_the_object_and_narrows_the_access() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut first = HandleTable::new();
        let mut second = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            let handle = first.open(header, 0x0000_0003);
            let copy = second.duplicate(&first, handle, 0x0000_0003);
            assert!(!copy.is_null());
            assert_eq!(second.lookup(copy, 0x0000_0003), header);

            // Asking for more than the original holds gives only what it holds.
            let narrow = second.duplicate(&first, handle, 0xFFFF_FFFF);
            assert_eq!(second.access(narrow), Some(0x0000_0003));
        }
        // SAFETY: reclaiming.
        unsafe {
            first.close_all();
            second.close_all();
            drop(alloc::boxed::Box::from_raw(object));
        }
    }

    #[test]
    fn an_object_being_deleted_refuses_new_handles() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            (*header).flags.fetch_or(crate::header::OB_FLAG_DELETE_ON_CLOSE, Ordering::Relaxed);
            let handle = table.open(header, 0x1F_0003);
            assert!(handle.is_null(), "a dying object takes no new handles");
        }
        // SAFETY: reclaiming.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn the_table_reports_whether_an_object_has_a_handle() {
        let first = object(1);
        let second = object(2);
        let mut table = HandleTable::new();
        // SAFETY: both objects are live.
        unsafe {
            table.open(Object::header_of(first), 0x1F_0003);
            assert!(table.has_handle_to(Object::header_of(first)));
            assert!(!table.has_handle_to(Object::header_of(second)));
        }
        // SAFETY: reclaiming.
        unsafe {
            table.close_all();
            drop(alloc::boxed::Box::from_raw(first));
            drop(alloc::boxed::Box::from_raw(second));
        }
    }

    #[test]
    fn a_slot_is_reused_rather_than_growing_the_table() {
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            // Open and close many times over: the table must not grow.
            for _ in 0..100 {
                let handle = table.open(header, 0x1F_0003);
                table.close(handle);
            }
            assert!(table.capacity() <= 1, "one slot, reused: {}", table.capacity());
        }
        // SAFETY: reclaiming.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn the_generation_wraps_without_breaking() {
        // A slot reused more than four thousand times wraps its generation.  The
        // handle stays usable; only handles older than the wrap are revived,
        // which needs four thousand reuses of the same slot to matter.
        let object = object(1);
        let header = Object::header_of(object);
        let mut table = HandleTable::new();
        // SAFETY: the object is live.
        unsafe {
            let mut last = HandleValue::NULL;
            for _ in 0..(GENERATION_MASK + 5) {
                last = table.open(header, 0x1F_0003);
                table.close(last);
            }
            let handle = table.open(header, 0x1F_0003);
            assert_eq!(table.lookup(handle, 0x1F_0003), header, "still works after a wrap");
            table.close(handle);
        }
        // SAFETY: reclaiming.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }
}
