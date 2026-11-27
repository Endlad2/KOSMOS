//! The doubly linked list every NT structure is threaded onto.
//!
//! A `LIST_ENTRY` is two pointers and lives *inside* the structure it links, so
//! given a link you can find its owner only by knowing the offset.  That trick -
//! `CONTAINING_RECORD` - is what the whole kernel uses, and getting the offset
//! arithmetic wrong walks into unrelated memory.
//!
//! # The layout
//!
//! A list head is a `LIST_ENTRY` whose links point at other `LIST_ENTRY`s.  An
//! empty list points at itself, which is what makes removal uniform: there is no
//! null case to check.

use core::ptr;

/// A link in a doubly linked list.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ListEntry {
    /// The next entry, or the head when this is the last.
    pub next: *mut ListEntry,
    /// The previous entry, or the head when this is the first.
    pub previous: *mut ListEntry,
}

impl core::fmt::Debug for ListEntry {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "ListEntry({:p})", self as *const ListEntry)
    }
}

/// A list head is a link that is never part of a record.
pub type ListHead = ListEntry;

impl ListEntry {
    /// An entry that is not in any list.
    pub const fn unlinked() -> ListEntry {
        ListEntry { next: ptr::null_mut(), previous: ptr::null_mut() }
    }

    /// Initialise an entry as the head of an empty list.
    ///
    /// # Safety
    /// `head` must be writable and must stay alive for as long as the list does.
    pub unsafe fn initialise_head(head: *mut ListHead) {
        (*head).next = head;
        (*head).previous = head;
    }

    /// Whether a head is an empty list.
    ///
    /// # Safety
    /// `head` must be a list head.
    pub unsafe fn is_empty(head: *const ListHead) -> bool {
        (*head).next as *const ListHead == head
    }

    /// Insert an entry at the front of a list.
    ///
    /// # Safety
    /// `head` must be a list head and `entry` must not already be in a list.
    pub unsafe fn insert_head(head: *mut ListHead, entry: *mut ListEntry) {
        let first = (*head).next;
        (*entry).next = first;
        (*entry).previous = head;
        (*first).previous = entry;
        (*head).next = entry;
    }

    /// Insert an entry at the back of a list.
    ///
    /// # Safety
    /// As [`insert_head`](Self::insert_head).
    pub unsafe fn insert_tail(head: *mut ListHead, entry: *mut ListEntry) {
        let last = (*head).previous;
        (*entry).next = head;
        (*entry).previous = last;
        (*last).next = entry;
        (*head).previous = entry;
    }

    /// Take an entry out of whatever list it is in.
    ///
    /// # Safety
    /// `entry` must be in a list.
    pub unsafe fn remove(entry: *mut ListEntry) {
        let next = (*entry).next;
        let previous = (*entry).previous;
        (*next).previous = previous;
        (*previous).next = next;
        // Leaving the links pointing at the old neighbours is what Windows does,
        // and a program that inspects a removed entry expects it.
    }

    /// Take the first entry out of a list, or return null when it is empty.
    ///
    /// # Safety
    /// `head` must be a list head.
    pub unsafe fn remove_head(head: *mut ListHead) -> *mut ListEntry {
        if Self::is_empty(head) {
            return ptr::null_mut();
        }
        let first = (*head).next;
        Self::remove(first);
        first
    }

    /// Take the last entry out of a list, or return null when it is empty.
    ///
    /// # Safety
    /// `head` must be a list head.
    pub unsafe fn remove_tail(head: *mut ListHead) -> *mut ListEntry {
        if Self::is_empty(head) {
            return ptr::null_mut();
        }
        let last = (*head).previous;
        Self::remove(last);
        last
    }

    /// Move every entry of one list onto the front of another.
    ///
    /// # Safety
    /// Both must be list heads, and they must be different lists.
    pub unsafe fn splice_head(destination: *mut ListHead, source: *mut ListHead) {
        if Self::is_empty(source) {
            return;
        }
        let first = (*source).next;
        let last = (*source).previous;
        let destination_first = (*destination).next;

        (*first).previous = destination;
        (*last).next = destination_first;
        (*destination_first).previous = last;
        (*destination).next = first;

        Self::initialise_head(source);
    }

    /// The first entry of a list, or null.
    ///
    /// # Safety
    /// `head` must be a list head.
    pub unsafe fn first(head: *const ListHead) -> *mut ListEntry {
        if Self::is_empty(head) {
            ptr::null_mut()
        } else {
            (*head).next
        }
    }

    /// How many entries a list has.
    ///
    /// Linear, and bounded: a list whose links form a cycle that does not reach
    /// the head would otherwise loop for ever, and a corrupted list is exactly
    /// when this gets called.
    ///
    /// # Safety
    /// `head` must be a list head.
    pub unsafe fn count(head: *const ListHead) -> usize {
        let mut count = 0usize;
        let mut entry = (*head).next;
        while entry as *const ListHead != head {
            count += 1;
            if count > 1_000_000 {
                // A cycle that never reaches the head: report what was walked
                // rather than hang.
                break;
            }
            entry = (*entry).next;
        }
        count
    }
}

/// The address of the structure that contains a link.
///
/// This is the `CONTAINING_RECORD` macro, and it is the reason the offset is a
/// compile time constant: an offset computed at run time from the wrong type is
/// a silent walk into unrelated memory.
///
/// # Safety
/// `link` must be a field of a structure of type `T`, and `offset` must be the
/// offset of that field - which `offset_of!` guarantees.
pub unsafe fn containing_record<T>(link: *const ListEntry, offset: usize) -> *mut T {
    (link as *const u8).sub(offset) as *mut T
}

/// The offset of a field in a structure, as a `const`.
///
/// `core::mem::offset_of!` is stable; this wraps it so the call site reads the
/// way the C macro does.
#[macro_export]
macro_rules! offset_of {
    ($type:ty, $field:ident) => {
        core::mem::offset_of!($type, $field)
    };
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::boxed::Box;

    /// A record threaded onto a list, the way every NT structure is.
    ///
    /// `#[repr(C)]` is not decoration: without it Rust is free to reorder the
    /// fields, and `offset_of!(Record, link)` becomes 0 instead of 4.  Every
    /// structure a program can see has to be `repr(C)` for exactly this reason,
    /// and the test below is what caught it here.
    #[repr(C)]
    struct Record {
        value: u32,
        link: ListEntry,
    }

    impl Record {
        fn new(value: u32) -> Box<Record> {
            Box::new(Record { value, link: ListEntry::unlinked() })
        }
    }

    #[test]
    fn a_new_head_is_an_empty_list() {
        let mut head = ListEntry::unlinked();
        // SAFETY: the head is a local.
        unsafe {
            ListEntry::initialise_head(&mut head);
            assert!(ListEntry::is_empty(&head));
            assert_eq!(ListEntry::count(&head), 0);
        }
    }

    #[test]
    fn entries_are_added_at_both_ends_in_order() {
        let mut head = ListEntry::unlinked();
        let mut first = Record::new(1);
        let mut second = Record::new(2);
        let mut third = Record::new(3);
        // SAFETY: every entry is a live local and the head is initialised.
        unsafe {
            ListEntry::initialise_head(&mut head);
            ListEntry::insert_tail(&mut head, &mut first.link);
            ListEntry::insert_tail(&mut head, &mut second.link);
            ListEntry::insert_head(&mut head, &mut third.link);
            assert_eq!(ListEntry::count(&head), 3);

            // Order: third, first, second.
            let offset = core::mem::offset_of!(Record, link);
            let mut entry = head.next;
            let mut values = alloc::vec::Vec::new();
            while entry as *const ListEntry != &head {
                let record = containing_record::<Record>(entry, offset);
                values.push((*record).value);
                entry = (*entry).next;
            }
            assert_eq!(values, alloc::vec![3, 1, 2]);
        }
    }

    #[test]
    fn removing_an_entry_unlinks_it_from_both_neighbours() {
        let mut head = ListEntry::unlinked();
        let mut first = Record::new(1);
        let mut second = Record::new(2);
        // SAFETY: live locals, initialised head.
        unsafe {
            ListEntry::initialise_head(&mut head);
            ListEntry::insert_tail(&mut head, &mut first.link);
            ListEntry::insert_tail(&mut head, &mut second.link);
            ListEntry::remove(&mut first.link);
            assert_eq!(ListEntry::count(&head), 1);
            // The remaining entry is linked directly to the head on both sides.
            assert_eq!(head.next as *const ListEntry, &second.link as *const ListEntry);
            assert_eq!(second.link.previous as *const ListEntry, &head as *const ListEntry);
            assert_eq!(second.link.next as *const ListEntry, &head as *const ListEntry);
        }
    }

    #[test]
    fn removing_from_an_empty_list_returns_null() {
        let mut head = ListEntry::unlinked();
        // SAFETY: live local.
        unsafe {
            ListEntry::initialise_head(&mut head);
            assert!(ListEntry::remove_head(&mut head).is_null());
            assert!(ListEntry::remove_tail(&mut head).is_null());
        }
    }

    #[test]
    fn removing_the_head_and_the_tail_gives_the_right_entries() {
        let mut head = ListEntry::unlinked();
        let mut first = Record::new(1);
        let mut second = Record::new(2);
        let mut third = Record::new(3);
        // SAFETY: live locals.
        unsafe {
            ListEntry::initialise_head(&mut head);
            ListEntry::insert_tail(&mut head, &mut first.link);
            ListEntry::insert_tail(&mut head, &mut second.link);
            ListEntry::insert_tail(&mut head, &mut third.link);

            assert_eq!(ListEntry::remove_head(&mut head) as *const ListEntry, &first.link as *const ListEntry);
            assert_eq!(ListEntry::remove_tail(&mut head) as *const ListEntry, &third.link as *const ListEntry);
            assert_eq!(ListEntry::remove_head(&mut head) as *const ListEntry, &second.link as *const ListEntry);
            assert!(ListEntry::is_empty(&head));
        }
    }

    #[test]
    fn splicing_moves_everything_and_empties_the_source() {
        let mut destination = ListEntry::unlinked();
        let mut source = ListEntry::unlinked();
        let mut a = Record::new(10);
        let mut b = Record::new(20);
        let mut c = Record::new(30);
        // SAFETY: live locals.
        unsafe {
            ListEntry::initialise_head(&mut destination);
            ListEntry::initialise_head(&mut source);
            ListEntry::insert_tail(&mut source, &mut a.link);
            ListEntry::insert_tail(&mut source, &mut b.link);
            ListEntry::insert_tail(&mut destination, &mut c.link);

            ListEntry::splice_head(&mut destination, &mut source);
            assert_eq!(ListEntry::count(&destination), 3);
            assert!(ListEntry::is_empty(&source), "the source is emptied");

            let offset = core::mem::offset_of!(Record, link);
            let mut entry = destination.next;
            let mut values = alloc::vec::Vec::new();
            while entry as *const ListEntry != &destination {
                values.push((*containing_record::<Record>(entry, offset)).value);
                entry = (*entry).next;
            }
            assert_eq!(values, alloc::vec![10, 20, 30]);
        }
    }

    #[test]
    fn the_containing_record_offset_is_the_field_offset() {
        // If this ever disagrees, every list traversal in the system is wrong.
        //
        // The offset is 8, not 4: `ListEntry` holds two pointers and so needs
        // eight byte alignment, which puts four bytes of padding after the
        // `u32`.  A C compiler lays the structure out the same way, which is why
        // `repr(C)` is what makes the offset portable between the two.
        assert_eq!(core::mem::offset_of!(Record, link), 8, "the link follows the value and its padding");
        assert_eq!(core::mem::size_of::<Record>(), 24);
    }

    #[test]
    fn a_corrupt_list_does_not_hang_the_counter() {
        let mut head = ListEntry::unlinked();
        // SAFETY: a self-referential cycle that never reaches the head, which is
        // what a corrupted list looks like.
        unsafe {
            ListEntry::initialise_head(&mut head);
            let mut rogue = ListEntry::unlinked();
            rogue.next = &mut rogue;
            rogue.previous = &mut rogue;
            head.next = &mut rogue;
            // The walk stops at the bound instead of looping for ever.
            assert!(ListEntry::count(&head) > 0);
        }
    }
}
