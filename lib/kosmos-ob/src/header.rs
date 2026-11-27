//! Object headers, types and reference counting.
//!
//! Every object starts with the same header.  That is what lets one piece of code
//! close a file, a process and an event without knowing which it is: the header
//! says how to destroy it, and everything else is the type's business.
//!
//! # The reference count
//!
//! A count of one means "alive, and whoever holds this reference must release
//! it".  Zero means the object is being destroyed.  The count is an atomic
//! because a handle can be closed from any thread, and the decrement that
//! reaches zero is the one that runs the delete - so it has to be a single
//! indivisible operation, not a load and a store.

use core::sync::atomic::{AtomicU32, Ordering};

/// What a type's delete procedure looks like.
///
/// Called once, when the last reference goes.  It frees whatever the object owns
/// and must not assume anything about who is calling it.
pub type DeleteProcedure = unsafe fn(*mut ObjectHeader);

/// How many objects of one type may exist.
///
/// A limit rather than a number: a runaway program that opens events in a loop
/// should fail to create one rather than exhaust memory.
pub const DEFAULT_QUOTA: u32 = 0x0010_0000;

/// One kind of object.
///
/// Shared by every object of that kind, and lives for ever: a type is registered
/// once at boot and never freed, which is what makes it safe for an object to
/// point at one.
#[repr(C)]
pub struct ObjectType {
    /// The name a program sees, such as `File` or `Process`.
    pub name: &'static str,
    /// The index this type was registered with, which is what a handle's
    /// contents are checked against.
    pub index: u32,
    /// Called when the last reference to an object of this type goes away.
    pub delete: Option<DeleteProcedure>,
    /// How many objects of this type exist, for diagnostics and quota.
    pub count: AtomicU32,
}

impl ObjectType {
    /// Create a type.
    pub const fn new(name: &'static str, index: u32, delete: Option<DeleteProcedure>) -> ObjectType {
        ObjectType { name, index, delete, count: AtomicU32::new(0) }
    }

    /// The type's name.
    pub fn name(&self) -> &'static str {
        self.name
    }
}

/// The header every object begins with.
///
/// Laid out the way the native API expects, because `NtQueryObject` hands a
/// program a copy of it.
#[repr(C)]
pub struct ObjectHeader {
    /// How many references are held.
    pub pointer_count: AtomicU32,
    /// How many handles are open to it.
    pub handle_count: AtomicU32,
    /// Which type it is.
    pub object_type: *const ObjectType,
    /// The object's name, or empty when it is unnamed.
    ///
    /// Unnamed objects are the common case: an event, a mutex and a section are
    /// usually created for one process and never named.
    pub name: Option<&'static str>,
    /// Flags, as `OB_FLAG_*`.
    pub flags: AtomicU32,
}

/// The object is being deleted; no new handle may be opened to it.
pub const OB_FLAG_DELETE_ON_CLOSE: u32 = 0x0000_0001;
/// The object is permanent and outlives its handles.
pub const OB_FLAG_PERMANENT: u32 = 0x0000_0002;
/// The object's name is in the global namespace rather than a private one.
pub const OB_FLAG_KERNEL_ONLY: u32 = 0x0000_0004;

impl ObjectHeader {
    /// Initialise a header in place.
    ///
    /// # Safety
    /// `header` must be writable and must be the start of a live allocation of
    /// whatever size the object needs.
    pub unsafe fn initialise(
        header: *mut ObjectHeader,
        object_type: *const ObjectType,
        name: Option<&'static str>,
    ) {
        if header.is_null() {
            return;
        }
        core::ptr::write(
            header,
            ObjectHeader {
                // One reference for the creator.  Starting at zero and adding
                // one afterwards would leave a window in which the object looks
                // dead.
                pointer_count: AtomicU32::new(1),
                handle_count: AtomicU32::new(0),
                object_type,
                name,
                flags: AtomicU32::new(0),
            },
        );
        if !object_type.is_null() {
            (*object_type).count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Take another reference.
    ///
    /// Returns the count after the increment, which a caller uses to notice that
    /// it has resurrected an object that was being destroyed - a count of one
    /// after an increment means it was zero, and zero means the delete is
    /// already running.
    ///
    /// # Safety
    /// `header` must point at a live object.
    pub unsafe fn reference(header: *const ObjectHeader) -> u32 {
        if header.is_null() {
            return 0;
        }
        (*header).pointer_count.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Give back a reference.
    ///
    /// Returns whether this was the last one, which means the caller must run
    /// the delete procedure.  The decrement is a compare and exchange rather
    /// than a fetch and subtract so that two CPUs racing to release the last two
    /// references cannot both believe they released the last one.
    ///
    /// # Safety
    /// `header` must point at a live object, and the caller must hold a
    /// reference.
    pub unsafe fn dereference(header: *mut ObjectHeader) -> bool {
        if header.is_null() {
            return false;
        }
        let count = &(*header).pointer_count;
        loop {
            let current = count.load(Ordering::Acquire);
            if current == 0 {
                // Already being destroyed.  This is a bug in the caller, not
                // something to recover from: returning true here would run the
                // delete twice.
                return false;
            }
            if count
                .compare_exchange(current, current - 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return current == 1;
            }
        }
    }

    /// How many references are held.
    ///
    /// # Safety
    /// `header` must point at a live object.
    pub unsafe fn reference_count(header: *const ObjectHeader) -> u32 {
        if header.is_null() {
            return 0;
        }
        (*header).pointer_count.load(Ordering::Relaxed)
    }

    /// Note that a handle was opened.
    ///
    /// # Safety
    /// `header` must point at a live object.
    pub unsafe fn add_handle(header: *const ObjectHeader) {
        if !header.is_null() {
            (*header).handle_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Note that a handle was closed.
    ///
    /// # Safety
    /// `header` must point at a live object.
    pub unsafe fn remove_handle(header: *const ObjectHeader) {
        if !header.is_null() {
            // Saturating: a close without a matching open is a caller bug, and
            // wrapping the count would make it look like there were many
            // handles.
            let handles = &(*header).handle_count;
            let _ = handles.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                Some(value.saturating_sub(1))
            });
        }
    }

    /// Whether the object has been marked for deletion.
    ///
    /// # Safety
    /// `header` must point at a live object.
    pub unsafe fn is_deleting(header: *const ObjectHeader) -> bool {
        !header.is_null() && (*header).flags.load(Ordering::Relaxed) & OB_FLAG_DELETE_ON_CLOSE != 0
    }
}

/// An object of some type, with its header first.
///
/// The generic is the type specific part.  `#[repr(C)]` is what makes the header
/// the first thing in memory, which is what lets a pointer to the generic be
/// cast to a pointer to the header.
#[repr(C)]
pub struct Object<T> {
    /// The shared part.
    pub header: ObjectHeader,
    /// The type specific part.
    pub body: T,
}

impl<T> Object<T> {
    /// A pointer to the header of an object.
    pub fn header_of(object: *mut Object<T>) -> *mut ObjectHeader {
        object as *mut ObjectHeader
    }

    /// A pointer to the whole object, from its header.
    ///
    /// # Safety
    /// `header` must be the header of an `Object<T>`, and the caller must know
    /// that `T` is the right type - which is what the object type's index is
    /// checked against before this is called.
    pub unsafe fn from_header(header: *mut ObjectHeader) -> *mut Object<T> {
        header as *mut Object<T>
    }

    /// The body of an object.
    ///
    /// # Safety
    /// As [`from_header`](Self::from_header).
    pub unsafe fn body(header: *mut ObjectHeader) -> *mut T {
        core::ptr::addr_of_mut!((*Self::from_header(header)).body)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::sync::atomic::AtomicUsize;

    /// Counts how many times a delete procedure ran, so the tests can tell.
    static DELETED: AtomicUsize = AtomicUsize::new(0);

    unsafe fn on_delete(_object: *mut ObjectHeader) {
        DELETED.fetch_add(1, Ordering::Relaxed);
    }

    static TEST_TYPE: ObjectType = ObjectType::new("Test", 1, Some(on_delete));

    fn make(value: u32) -> *mut Object<u32> {
        let object = alloc::boxed::Box::into_raw(alloc::boxed::Box::new(Object {
            header: ObjectHeader {
                pointer_count: AtomicU32::new(0),
                handle_count: AtomicU32::new(0),
                object_type: &TEST_TYPE,
                name: None,
                flags: AtomicU32::new(0),
            },
            body: value,
        }));
        // SAFETY: a fresh allocation.
        unsafe { ObjectHeader::initialise(Object::header_of(object), &TEST_TYPE, None) };
        object
    }

    #[test]
    fn a_new_object_has_one_reference() {
        let object = make(7);
        // SAFETY: the object is live.
        unsafe {
            assert_eq!(ObjectHeader::reference_count(Object::header_of(object)), 1);
            assert_eq!(*Object::<u32>::body(Object::header_of(object)), 7);
        }
    }

    #[test]
    fn references_accumulate_and_release() {
        let object = make(1);
        let header = Object::header_of(object);
        // SAFETY: the object is live.
        unsafe {
            assert_eq!(ObjectHeader::reference(header), 2);
            assert_eq!(ObjectHeader::reference(header), 3);
            assert!(!ObjectHeader::dereference(header), "not the last");
            assert!(!ObjectHeader::dereference(header), "not the last");
            assert!(ObjectHeader::dereference(header), "the last reference");
        }
        // SAFETY: reclaiming what the test allocated.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn releasing_a_reference_twice_does_not_report_a_second_last() {
        let object = make(1);
        let header = Object::header_of(object);
        // SAFETY: the object is live.
        unsafe {
            assert!(ObjectHeader::dereference(header));
            // The count is now zero.  A second release is a caller bug, and it
            // must not report "last" again - that would run the delete twice.
            assert!(!ObjectHeader::dereference(header));
        }
        // SAFETY: reclaiming what the test allocated.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn the_handle_count_never_wraps() {
        let object = make(1);
        let header = Object::header_of(object);
        // SAFETY: the object is live.
        unsafe {
            ObjectHeader::remove_handle(header);
            assert_eq!((*header).handle_count.load(Ordering::Relaxed), 0, "saturates at zero");
            ObjectHeader::add_handle(header);
            ObjectHeader::add_handle(header);
            ObjectHeader::remove_handle(header);
            assert_eq!((*header).handle_count.load(Ordering::Relaxed), 1);
        }
        // SAFETY: reclaiming what the test allocated.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn a_type_counts_its_objects() {
        let before = TEST_TYPE.count.load(Ordering::Relaxed);
        let object = make(1);
        assert_eq!(TEST_TYPE.count.load(Ordering::Relaxed), before + 1);
        // SAFETY: reclaiming what the test allocated.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn the_header_is_at_the_start_of_the_object() {
        // This is what makes one piece of code able to close anything.
        assert_eq!(core::mem::offset_of!(Object<u32>, header), 0);
        assert_eq!(core::mem::offset_of!(Object<u32>, body), core::mem::size_of::<ObjectHeader>());
    }

    #[test]
    fn the_delete_flag_can_be_set_and_read() {
        let object = make(1);
        let header = Object::header_of(object);
        // SAFETY: the object is live.
        unsafe {
            assert!(!ObjectHeader::is_deleting(header));
            (*header).flags.fetch_or(OB_FLAG_DELETE_ON_CLOSE, Ordering::Relaxed);
            assert!(ObjectHeader::is_deleting(header));
        }
        // SAFETY: reclaiming what the test allocated.
        unsafe { drop(alloc::boxed::Box::from_raw(object)) };
    }

    #[test]
    fn a_null_header_is_handled_everywhere() {
        // SAFETY: every function is documented to accept null and do nothing.
        unsafe {
            assert_eq!(ObjectHeader::reference(core::ptr::null()), 0);
            assert!(!ObjectHeader::dereference(core::ptr::null_mut()));
            assert_eq!(ObjectHeader::reference_count(core::ptr::null()), 0);
            assert!(!ObjectHeader::is_deleting(core::ptr::null()));
            ObjectHeader::add_handle(core::ptr::null());
            ObjectHeader::remove_handle(core::ptr::null());
        }
    }
}
