//! Counted wide strings: the NT string type and the operations on it.
//!
//! An NT string is a length, a capacity and a pointer.  The length is in
//! **bytes**, not characters, and the buffer is not necessarily terminated - both
//! surprise people, and both are load bearing because programs pass these
//! structures around and read the fields directly.
//!
//! # Why so much care
//!
//! A counted string is the one place where a program and the system can disagree
//! about a length, and a disagreement is a buffer overrun in whichever direction
//! it goes.  Every function here therefore clamps rather than trusts, and the
//! tests are mostly about the boundaries.

use crate::status::NtStatus;
use crate::{UnicodeStringRaw, Ushort};

/// The largest an even string length can be.
///
/// A `USHORT` length cannot exceed 65535, and a wide string is always an even
/// number of bytes - so the last usable value is one less.
pub const MAX_STRING_BYTES: usize = 0xFFFE;

/// A view of an NT string.
///
/// Borrowed, not owned: the characters live wherever the caller put them.
#[derive(Clone, Copy)]
pub struct UnicodeString {
    raw: UnicodeStringRaw,
}

impl UnicodeString {
    /// Wrap a raw structure.
    ///
    /// # Safety
    /// The caller promises `raw` describes readable memory of at least
    /// `length` bytes.
    pub const unsafe fn from_raw(raw: UnicodeStringRaw) -> UnicodeString {
        UnicodeString { raw }
    }

    /// The raw structure, for passing back to a program.
    pub const fn as_raw(&self) -> &UnicodeStringRaw {
        &self.raw
    }

    /// The raw structure, mutably.
    pub fn as_raw_mut(&mut self) -> &mut UnicodeStringRaw {
        &mut self.raw
    }

    /// Length in bytes.
    pub const fn length_bytes(&self) -> usize {
        self.raw.length as usize
    }

    /// Capacity in bytes.
    pub const fn maximum_bytes(&self) -> usize {
        self.raw.maximum_length as usize
    }

    /// Whether the string is empty.
    pub const fn is_empty(&self) -> bool {
        self.raw.length == 0
    }

    /// The characters.
    ///
    /// # Safety
    /// The caller must ensure the buffer is readable for `length` bytes, which
    /// is the promise made when the structure was wrapped.
    pub unsafe fn as_slice(&self) -> &[u16] {
        if self.raw.buffer.is_null() || self.raw.length == 0 {
            return &[];
        }
        core::slice::from_raw_parts(self.raw.buffer, self.raw.length as usize / 2)
    }

    /// The characters, mutably.
    ///
    /// # Safety
    /// As [`as_slice`](Self::as_slice), and no other reference may exist.
    pub unsafe fn as_slice_mut(&mut self) -> &mut [u16] {
        if self.raw.buffer.is_null() || self.raw.length == 0 {
            return &mut [];
        }
        core::slice::from_raw_parts_mut(self.raw.buffer, self.raw.length as usize / 2)
    }

    /// Compare two strings, case sensitively.
    ///
    /// Returns the difference of the first pair of characters that differ, which
    /// is what the Windows functions return and what a caller sorting with them
    /// depends on.
    ///
    /// # Safety
    /// Both strings must describe readable memory.
    pub unsafe fn compare(&self, other: &UnicodeString) -> i32 {
        let left = self.as_slice();
        let right = other.as_slice();
        let common = left.len().min(right.len());
        for index in 0..common {
            if left[index] != right[index] {
                return left[index] as i32 - right[index] as i32;
            }
        }
        // A prefix sorts before the string it is a prefix of.
        left.len() as i32 - right.len() as i32
    }

    /// Compare two strings, ignoring case.
    ///
    /// # Safety
    /// As [`compare`](Self::compare).
    pub unsafe fn compare_case_insensitive(&self, other: &UnicodeString) -> i32 {
        let left = self.as_slice();
        let right = other.as_slice();
        let common = left.len().min(right.len());
        for index in 0..common {
            let a = upper(left[index]);
            let b = upper(right[index]);
            if a != b {
                return a as i32 - b as i32;
            }
        }
        left.len() as i32 - right.len() as i32
    }

    /// Whether two strings are equal, ignoring case.
    ///
    /// # Safety
    /// As [`compare`](Self::compare).
    pub unsafe fn equals_case_insensitive(&self, other: &UnicodeString) -> bool {
        self.compare_case_insensitive(other) == 0
    }

    /// Whether this string begins with another, ignoring case.
    ///
    /// # Safety
    /// As [`compare`](Self::compare).
    pub unsafe fn starts_with_case_insensitive(&self, prefix: &UnicodeString) -> bool {
        let text = self.as_slice();
        let start = prefix.as_slice();
        if start.len() > text.len() {
            return false;
        }
        for index in 0..start.len() {
            if upper(text[index]) != upper(start[index]) {
                return false;
            }
        }
        true
    }

    /// Copy the characters into a caller supplied buffer.
    ///
    /// Returns the number of bytes copied, or an error when the destination is
    /// too small.  Truncating instead would hand back a string that looks valid
    /// and is not, which is worse than refusing.
    ///
    /// # Safety
    /// `destination` must be writable for `capacity` bytes.
    pub unsafe fn copy_to(
        &self,
        destination: *mut u16,
        capacity: usize,
    ) -> Result<usize, NtStatus> {
        if destination.is_null() {
            return Err(NtStatus::from_name("STATUS_INVALID_PARAMETER").unwrap_or(NtStatus(-1)));
        }
        let characters = self.as_slice();
        let needed = characters.len() * 2;
        if needed > capacity {
            return Err(NtStatus::from_name("STATUS_BUFFER_TOO_SMALL").unwrap_or(NtStatus(-1)));
        }
        for (index, character) in characters.iter().enumerate() {
            core::ptr::write(destination.add(index), *character);
        }
        Ok(needed)
    }

    /// Copy the characters into a buffer, appending a terminator if it fits.
    ///
    /// # Safety
    /// `destination` must be writable for `capacity` bytes.
    pub unsafe fn copy_to_with_terminator(
        &self,
        destination: *mut u16,
        capacity: usize,
    ) -> Result<usize, NtStatus> {
        let written = self.copy_to(destination, capacity)?;
        if written + 2 <= capacity {
            core::ptr::write(destination.add(written / 2), 0);
        }
        Ok(written)
    }
}

/// Uppercase one character.
///
/// Only ASCII and Latin-1 are folded.  That is a deliberate limit rather than an
/// oversight: a full Unicode case table is tens of kilobytes, and the names the
/// system compares - file names, registry keys, device names - are ASCII.  A
/// name that needs more will compare case sensitively, which is a smaller
/// surprise than a wrong fold.
pub const fn upper(character: u16) -> u16 {
    match character {
        0x61..=0x7A => character - 32,
        // Latin-1 supplement, the common accented letters.
        0xE0..=0xFE if character != 0xF7 => character - 32,
        _ => character,
    }
}

/// Lowercase one character.
pub const fn lower(character: u16) -> u16 {
    match character {
        0x41..=0x5A => character + 32,
        // Latin-1 supplement.
        0xC0..=0xDE if character != 0xD7 => character + 32,
        _ => character,
    }
}

/// Measure a terminated wide string, in bytes.
///
/// # Safety
/// `pointer` must point at a terminated wide string, or be null.
pub unsafe fn length_bytes(pointer: *const u16) -> usize {
    if pointer.is_null() {
        return 0;
    }
    let mut count = 0usize;
    // Bounded: a string that is not terminated must not walk off the world.
    while count < MAX_STRING_BYTES / 2 {
        if core::ptr::read(pointer.add(count)) == 0 {
            break;
        }
        count += 1;
    }
    count * 2
}

/// Initialise a string from a terminated one.
///
/// The classic `RtlInitUnicodeString`: it does not copy, it points the structure
/// at the caller's buffer.  The maximum length includes a terminator that is
/// assumed to be there.
///
/// # Safety
/// `destination` must be writable and `source` must be a terminated wide string
/// or null.
pub unsafe fn init_unicode_string(
    destination: *mut UnicodeStringRaw,
    source: *const u16,
) -> NtStatus {
    if destination.is_null() {
        return NtStatus::from_name("STATUS_INVALID_PARAMETER").unwrap_or(NtStatus(-1));
    }
    if source.is_null() {
        (*destination).length = 0;
        (*destination).maximum_length = 0;
        (*destination).buffer = core::ptr::null_mut();
        return NtStatus::SUCCESS;
    }

    let mut size = length_bytes(source);
    // The length field is sixteen bits, so a longer string is clamped rather
    // than wrapped - a wrapped length is a length that points past the buffer.
    if size > MAX_STRING_BYTES - 2 {
        size = MAX_STRING_BYTES - 2;
    }
    (*destination).length = size as Ushort;
    (*destination).maximum_length = (size + 2) as Ushort;
    (*destination).buffer = source as *mut u16;
    NtStatus::SUCCESS
}

/// Initialise a string from a terminated one, refusing one that is too long.
///
/// The `Ex` variant exists because the classic one silently clamps, and a caller
/// that wanted an error instead of a truncated name had no way to ask.
///
/// # Safety
/// As [`init_unicode_string`].
pub unsafe fn init_unicode_string_ex(
    destination: *mut UnicodeStringRaw,
    source: *const u16,
) -> NtStatus {
    if destination.is_null() {
        return NtStatus::from_name("STATUS_INVALID_PARAMETER").unwrap_or(NtStatus(-1));
    }
    if source.is_null() {
        (*destination).length = 0;
        (*destination).maximum_length = 0;
        (*destination).buffer = core::ptr::null_mut();
        return NtStatus::SUCCESS;
    }

    let size = length_bytes(source);
    if size > MAX_STRING_BYTES - 2 {
        return NtStatus::from_name("STATUS_NAME_TOO_LONG").unwrap_or(NtStatus(-1));
    }
    (*destination).length = size as Ushort;
    (*destination).maximum_length = (size + 2) as Ushort;
    (*destination).buffer = source as *mut u16;
    NtStatus::SUCCESS
}

/// Count the bytes in a string, given its structure.
///
/// # Safety
/// `string` must be readable.
pub unsafe fn string_length(string: *const UnicodeStringRaw) -> u16 {
    if string.is_null() {
        return 0;
    }
    (*string).length
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Build a string structure over a local buffer.
    fn make(text: &[u16]) -> (Vec<u16>, UnicodeStringRaw) {
        let mut buffer: Vec<u16> = text.to_vec();
        buffer.push(0);
        let raw = UnicodeStringRaw {
            length: (text.len() * 2) as u16,
            maximum_length: (buffer.len() * 2) as u16,
            buffer: buffer.as_mut_ptr(),
        };
        (buffer, raw)
    }

    fn wide(text: &str) -> Vec<u16> {
        let mut units: Vec<u16> = text.encode_utf16().collect();
        units.push(0);
        units
    }

    #[test]
    fn a_string_reports_its_length_in_bytes() {
        let (_buffer, raw) = make(&[b'a' as u16, b'b' as u16, b'c' as u16]);
        // SAFETY: the buffer outlives the string.
        let string = unsafe { UnicodeString::from_raw(raw) };
        assert_eq!(string.length_bytes(), 6);
        assert!(!string.is_empty());
    }

    #[test]
    fn an_empty_string_is_empty() {
        let raw = UnicodeStringRaw { length: 0, maximum_length: 0, buffer: core::ptr::null_mut() };
        // SAFETY: a null buffer with zero length is never dereferenced.
        let string = unsafe { UnicodeString::from_raw(raw) };
        assert!(string.is_empty());
        assert_eq!(string.length_bytes(), 0);
    }

    #[test]
    fn comparison_orders_by_the_first_difference() {
        let (_a, raw_a) = make(&[b'a' as u16, b'b' as u16]);
        let (_b, raw_b) = make(&[b'a' as u16, b'c' as u16]);
        let (_c, raw_c) = make(&[b'a' as u16]);
        // SAFETY: buffers outlive the strings.
        unsafe {
            let a = UnicodeString::from_raw(raw_a);
            let b = UnicodeString::from_raw(raw_b);
            let c = UnicodeString::from_raw(raw_c);
            assert!(a.compare(&b) < 0, "ab sorts before ac");
            assert!(c.compare(&a) < 0, "a prefix sorts first");
            assert_eq!(a.compare(&a), 0);
        }
    }

    #[test]
    fn comparison_can_ignore_case() {
        let (_a, raw_a) = make(&[b'A' as u16, b'B' as u16]);
        let (_b, raw_b) = make(&[b'a' as u16, b'b' as u16]);
        // SAFETY: buffers outlive the strings.
        unsafe {
            let a = UnicodeString::from_raw(raw_a);
            let b = UnicodeString::from_raw(raw_b);
            assert_ne!(a.compare(&b), 0, "case matters by default");
            assert_eq!(a.compare_case_insensitive(&b), 0);
            assert!(a.equals_case_insensitive(&b));
        }
    }

    #[test]
    fn a_prefix_match_ignores_case() {
        let (_text, raw_text) = make(&[b'K' as u16, b'O' as u16, b'S' as u16]);
        let (_prefix, raw_prefix) = make(&[b'k' as u16, b'o' as u16]);
        // SAFETY: buffers outlive the strings.
        unsafe {
            let text = UnicodeString::from_raw(raw_text);
            let prefix = UnicodeString::from_raw(raw_prefix);
            assert!(text.starts_with_case_insensitive(&prefix));
            assert!(!prefix.starts_with_case_insensitive(&text), "a longer prefix cannot match");
        }
    }

    #[test]
    fn copying_refuses_a_buffer_that_is_too_small() {
        let (_text, raw) = make(&[b'a' as u16, b'b' as u16, b'c' as u16]);
        let mut destination = [0u16; 3];
        // SAFETY: the destination is a local of the stated size.
        unsafe {
            let text = UnicodeString::from_raw(raw);
            let result = text.copy_to(destination.as_mut_ptr(), 4);
            assert!(result.is_err(), "6 bytes do not fit in 4");
            let ok = text.copy_to(destination.as_mut_ptr(), 6);
            assert_eq!(ok, Ok(6));
            assert_eq!(&destination, &[b'a' as u16, b'b' as u16, b'c' as u16]);
        }
    }

    #[test]
    fn initialising_points_at_the_callers_buffer() {
        let text = wide("KOSMOS");
        let mut raw = UnicodeStringRaw {
            length: 0,
            maximum_length: 0,
            buffer: core::ptr::null_mut(),
        };
        // SAFETY: the string is terminated and outlives the call.
        unsafe {
            let status = init_unicode_string(&mut raw, text.as_ptr());
            assert!(status.is_success());
        }
        assert_eq!(raw.length, 12);
        assert_eq!(raw.maximum_length, 14);
        assert_eq!(raw.buffer, text.as_ptr() as *mut u16);
    }

    #[test]
    fn initialising_from_null_gives_an_empty_string() {
        let mut raw = UnicodeStringRaw {
            length: 99,
            maximum_length: 99,
            buffer: 1 as *mut u16,
        };
        // SAFETY: a null source is explicitly allowed.
        unsafe {
            let status = init_unicode_string(&mut raw, core::ptr::null());
            assert!(status.is_success());
        }
        assert_eq!(raw.length, 0);
        assert_eq!(raw.maximum_length, 0);
        assert!(raw.buffer.is_null());
    }

    #[test]
    fn case_folding_covers_latin_1_but_not_punctuation() {
        assert_eq!(upper(b'a' as u16), b'A' as u16);
        assert_eq!(upper(0xE0), 0xC0, "a with grave");
        assert_eq!(upper(0xF7), 0xF7, "division sign has no case");
        assert_eq!(lower(b'Z' as u16), b'z' as u16);
        // Latin capital thorn folds to small thorn, which is the *next* block,
        // not the arithmetic one might assume.
        assert_eq!(lower(0xDE), 0xFE);
        assert_eq!(lower(0xD7), 0xD7, "multiplication sign has no case");
    }

    #[test]
    fn a_terminated_string_is_measured_in_bytes() {
        let text = wide("abc");
        // SAFETY: the string is terminated.
        unsafe {
            assert_eq!(length_bytes(text.as_ptr()), 6);
            assert_eq!(length_bytes(core::ptr::null()), 0);
        }
    }
}
