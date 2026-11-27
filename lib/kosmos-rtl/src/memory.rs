//! Memory primitives.
//!
//! The functions every other part of the system is built on.  They are trivial
//! individually, which is exactly why they are worth writing carefully: a bug in
//! one of these is a bug everywhere, and it will be attributed to whichever
//! caller happened to trip it.
//!
//! # Overlap
//!
//! `RtlCopyMemory` is documented not to support overlapping ranges and is
//! implemented as a forward copy; `RtlMoveMemory` is the one that handles
//! overlap.  Getting this the wrong way round is a classic bug, so both are
//! implemented and the difference is tested rather than assumed.

use core::ptr;

/// Copy bytes that must not overlap.
///
/// # Safety
/// Both ranges must be readable/writable for `count` bytes and must not overlap.
pub unsafe fn copy_memory(destination: *mut u8, source: *const u8, count: usize) {
    if count == 0 || destination.is_null() || source.is_null() {
        return;
    }
    ptr::copy_nonoverlapping(source, destination, count);
}

/// Copy bytes that may overlap.
///
/// # Safety
/// Both ranges must be readable/writable for `count` bytes.
pub unsafe fn move_memory(destination: *mut u8, source: *const u8, count: usize) {
    if count == 0 || destination.is_null() || source.is_null() {
        return;
    }
    // `copy` handles the overlap by choosing a direction; `copy_nonoverlapping`
    // here would silently corrupt a backwards move.
    ptr::copy(source, destination, count);
}

/// Set `count` bytes to a value.
///
/// # Safety
/// `destination` must be writable for `count` bytes.
pub unsafe fn fill_memory(destination: *mut u8, count: usize, value: u8) {
    if count == 0 || destination.is_null() {
        return;
    }
    ptr::write_bytes(destination, value, count);
}

/// Set `count` bytes to zero.
///
/// # Safety
/// `destination` must be writable for `count` bytes.
pub unsafe fn zero_memory(destination: *mut u8, count: usize) {
    fill_memory(destination, count, 0);
}

/// Compare two ranges, returning the difference of the first pair that differs.
///
/// A negative result means the first range sorts first; zero means equal.  That
/// is the contract callers sort with.
///
/// # Safety
/// Both ranges must be readable for `count` bytes.
pub unsafe fn compare_memory(left: *const u8, right: *const u8, count: usize) -> i32 {
    if count == 0 {
        return 0;
    }
    if left.is_null() || right.is_null() {
        // A null range compared with anything is a caller error; treat the null
        // side as smaller rather than dereferencing it.
        return match (left.is_null(), right.is_null()) {
            (true, true) => 0,
            (true, false) => -1,
            _ => 1,
        };
    }
    for index in 0..count {
        let a = ptr::read(left.add(index));
        let b = ptr::read(right.add(index));
        if a != b {
            return a as i32 - b as i32;
        }
    }
    0
}

/// Whether two ranges are identical.
///
/// # Safety
/// Both ranges must be readable for `count` bytes.
pub unsafe fn equal_memory(left: *const u8, right: *const u8, count: usize) -> bool {
    compare_memory(left, right, count) == 0
}

/// Find the first byte equal to `value`.
///
/// Returns the offset, or `count` when there is none - which is what the Windows
/// function returns and what a caller looping over it expects.
///
/// # Safety
/// `source` must be readable for `count` bytes.
pub unsafe fn find_byte(source: *const u8, count: usize, value: u8) -> usize {
    if count == 0 || source.is_null() {
        return count;
    }
    for index in 0..count {
        if ptr::read(source.add(index)) == value {
            return index;
        }
    }
    count
}

/// Find the last byte equal to `value`.
///
/// # Safety
/// `source` must be readable for `count` bytes.
pub unsafe fn find_last_byte(source: *const u8, count: usize, value: u8) -> usize {
    if count == 0 || source.is_null() {
        return count;
    }
    let mut index = count;
    while index > 0 {
        index -= 1;
        if ptr::read(source.add(index)) == value {
            return index;
        }
    }
    count
}

/// Find a byte in a range, bounded by a length in bytes.
///
/// The NT variant takes the value as a 32 bit integer and only its low byte
/// matters, which is a detail programs rely on when they pass a character.
///
/// # Safety
/// `source` must be readable for `length` bytes.
pub unsafe fn find_byte_in_range(source: *const u8, length: usize, value: u32) -> *mut u8 {
    let offset = find_byte(source, length, value as u8);
    if offset == length {
        ptr::null_mut()
    } else {
        source.add(offset) as *mut u8
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copying_moves_the_bytes() {
        let source = [1u8, 2, 3, 4];
        let mut destination = [0u8; 4];
        // SAFETY: disjoint locals of the right size.
        unsafe { copy_memory(destination.as_mut_ptr(), source.as_ptr(), 4) };
        assert_eq!(destination, source);
    }

    #[test]
    fn a_zero_length_copy_touches_nothing() {
        let source = [1u8, 2, 3, 4];
        let mut destination = [9u8; 4];
        // SAFETY: a zero length copy must not dereference anything.
        unsafe { copy_memory(destination.as_mut_ptr(), source.as_ptr(), 0) };
        assert_eq!(destination, [9, 9, 9, 9]);
    }

    #[test]
    fn moving_handles_overlap_in_both_directions() {
        let mut buffer = [1u8, 2, 3, 4, 5, 6];
        // Move right, which overlaps.
        // SAFETY: the ranges overlap inside one local buffer.
        unsafe { move_memory(buffer.as_mut_ptr().add(2), buffer.as_ptr(), 4) };
        assert_eq!(buffer, [1, 2, 1, 2, 3, 4]);

        let mut buffer = [1u8, 2, 3, 4, 5, 6];
        // Move left, which also overlaps.
        // SAFETY: as above.
        unsafe { move_memory(buffer.as_mut_ptr(), buffer.as_ptr().add(2), 4) };
        assert_eq!(buffer, [3, 4, 5, 6, 5, 6]);
    }

    #[test]
    fn filling_sets_every_byte() {
        let mut buffer = [0u8; 5];
        // SAFETY: a local of the right size.
        unsafe { fill_memory(buffer.as_mut_ptr(), 5, 0xAB) };
        assert_eq!(buffer, [0xAB; 5]);
    }

    #[test]
    fn zeroing_clears_every_byte() {
        let mut buffer = [0xFFu8; 5];
        // SAFETY: a local of the right size.
        unsafe { zero_memory(buffer.as_mut_ptr(), 5) };
        assert_eq!(buffer, [0; 5]);
    }

    #[test]
    fn comparing_reports_the_first_difference() {
        let left = [1u8, 2, 3];
        let right = [1u8, 2, 4];
        // SAFETY: locals of the right size.
        unsafe {
            assert!(compare_memory(left.as_ptr(), right.as_ptr(), 3) < 0);
            assert!(compare_memory(right.as_ptr(), left.as_ptr(), 3) > 0);
            assert_eq!(compare_memory(left.as_ptr(), left.as_ptr(), 3), 0);
            assert!(equal_memory(left.as_ptr(), left.as_ptr(), 3));
            assert!(!equal_memory(left.as_ptr(), right.as_ptr(), 3));
        }
    }

    #[test]
    fn comparing_an_empty_range_is_equal() {
        // SAFETY: a zero length comparison reads nothing.
        unsafe {
            assert_eq!(compare_memory(ptr::null(), ptr::null(), 0), 0);
            assert!(equal_memory(ptr::null(), ptr::null(), 0));
        }
    }

    #[test]
    fn finding_a_byte_returns_the_offset_or_the_length() {
        let data = [10u8, 20, 30, 20];
        // SAFETY: a local of the right size.
        unsafe {
            assert_eq!(find_byte(data.as_ptr(), 4, 30), 2);
            assert_eq!(find_byte(data.as_ptr(), 4, 99), 4, "not found reports the length");
            assert_eq!(find_byte(data.as_ptr(), 0, 10), 0);
        }
    }

    #[test]
    fn finding_the_last_byte_scans_backwards() {
        let data = [10u8, 20, 30, 20];
        // SAFETY: a local of the right size.
        unsafe {
            assert_eq!(find_last_byte(data.as_ptr(), 4, 20), 3);
            assert_eq!(find_last_byte(data.as_ptr(), 4, 10), 0);
            assert_eq!(find_last_byte(data.as_ptr(), 4, 99), 4);
        }
    }

    #[test]
    fn finding_in_a_range_returns_a_pointer_or_null() {
        let data = [10u8, 20, 30];
        // SAFETY: a local of the right size.
        unsafe {
            let found = find_byte_in_range(data.as_ptr(), 3, 0x14);
            assert_eq!(found, data.as_ptr().add(1) as *mut u8);
            assert!(find_byte_in_range(data.as_ptr(), 3, 0x99).is_null());
            // Only the low byte of the value matters.
            let found = find_byte_in_range(data.as_ptr(), 3, 0xFFFF_FF1E);
            assert_eq!(found, data.as_ptr().add(2) as *mut u8);
        }
    }
}
