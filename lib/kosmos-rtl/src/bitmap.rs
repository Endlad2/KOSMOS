//! Bitmaps: a packed array of bits, addressed by index.
//!
//! Used for everything that tracks "which of these are in use" - physical pages,
//! handles, cluster allocation.  The interface is bit numbered from zero, packed
//! into 32 bit words least significant bit first, which is what Windows does and
//! what a program iterating with `RtlFindSetBits` expects.
//!
//! # The off by one that matters
//!
//! A bitmap of `n` bits occupies `(n + 31) / 32` words, and the bits past `n` in
//! the last word are **not** part of the map.  Setting one of them and then
//! scanning finds a bit that does not exist, so every operation that touches a
//! whole word masks the tail.

/// A bitmap, as NT lays it out.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Bitmap {
    /// Number of bits in the map.
    pub size: u32,
    /// The words holding them.
    pub buffer: *mut u32,
}

/// Bits in one word.
const WORD_BITS: u32 = 32;

/// How many words a map of `bits` bits needs.
pub const fn word_count(bits: u32) -> u32 {
    bits.div_ceil(WORD_BITS)
}

/// A mask of the bits that are actually part of a map whose size is `bits`.
///
/// Everything past the last real bit is zero, so a whole-word operation cannot
/// invent a bit.
const fn tail_mask(bits: u32) -> u32 {
    let remainder = bits % WORD_BITS;
    if remainder == 0 {
        0xFFFF_FFFF
    } else {
        (1u32 << remainder) - 1
    }
}

impl Bitmap {
    /// Initialise a map over a caller supplied buffer.
    ///
    /// # Safety
    /// `buffer` must be writable for `word_count(size)` words.
    pub unsafe fn initialise(map: *mut Bitmap, size: u32, buffer: *mut u32) {
        if map.is_null() {
            return;
        }
        (*map).size = size;
        (*map).buffer = buffer;
    }

    /// Set one bit.
    ///
    /// # Safety
    /// The map must be initialised and `index` less than its size.
    pub unsafe fn set_bit(map: *const Bitmap, index: u32) {
        if map.is_null() || index >= (*map).size || (*map).buffer.is_null() {
            return;
        }
        let word = (*map).buffer.add((index / WORD_BITS) as usize);
        core::ptr::write_volatile(word, core::ptr::read_volatile(word) | (1 << (index % WORD_BITS)));
    }

    /// Clear one bit.
    ///
    /// # Safety
    /// As [`set_bit`](Self::set_bit).
    pub unsafe fn clear_bit(map: *const Bitmap, index: u32) {
        if map.is_null() || index >= (*map).size || (*map).buffer.is_null() {
            return;
        }
        let word = (*map).buffer.add((index / WORD_BITS) as usize);
        core::ptr::write_volatile(word, core::ptr::read_volatile(word) & !(1 << (index % WORD_BITS)));
    }

    /// Whether a bit is set.
    ///
    /// # Safety
    /// As [`set_bit`](Self::set_bit).
    pub unsafe fn test_bit(map: *const Bitmap, index: u32) -> bool {
        if map.is_null() || index >= (*map).size || (*map).buffer.is_null() {
            return false;
        }
        let word = core::ptr::read_volatile((*map).buffer.add((index / WORD_BITS) as usize));
        word & (1 << (index % WORD_BITS)) != 0
    }

    /// Set every bit in the map.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn set_all(map: *const Bitmap) {
        if map.is_null() || (*map).buffer.is_null() {
            return;
        }
        let words = word_count((*map).size);
        for index in 0..words {
            core::ptr::write_volatile((*map).buffer.add(index as usize), 0xFFFF_FFFF);
        }
        // The tail past the last real bit must stay clear.
        if words > 0 {
            let last = (*map).buffer.add((words - 1) as usize);
            core::ptr::write_volatile(last, core::ptr::read_volatile(last) & tail_mask((*map).size));
        }
    }

    /// Clear every bit in the map.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn clear_all(map: *const Bitmap) {
        if map.is_null() || (*map).buffer.is_null() {
            return;
        }
        for index in 0..word_count((*map).size) {
            core::ptr::write_volatile((*map).buffer.add(index as usize), 0);
        }
    }

    /// Set a run of bits.
    ///
    /// A run that starts before the end and reaches past it is clamped: a caller
    /// asking for more than exists gets what exists, which is what the Windows
    /// function does.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn set_bits(map: *const Bitmap, start: u32, count: u32) {
        if map.is_null() || count == 0 || start >= (*map).size {
            return;
        }
        let end = start.saturating_add(count).min((*map).size);
        for index in start..end {
            Self::set_bit(map, index);
        }
    }

    /// Clear a run of bits.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn clear_bits(map: *const Bitmap, start: u32, count: u32) {
        if map.is_null() || count == 0 || start >= (*map).size {
            return;
        }
        let end = start.saturating_add(count).min((*map).size);
        for index in start..end {
            Self::clear_bit(map, index);
        }
    }

    /// Whether every bit in a run is set.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn are_bits_set(map: *const Bitmap, start: u32, count: u32) -> bool {
        if map.is_null() || start >= (*map).size {
            return false;
        }
        let end = start.saturating_add(count).min((*map).size);
        for index in start..end {
            if !Self::test_bit(map, index) {
                return false;
            }
        }
        true
    }

    /// Whether every bit in a run is clear.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn are_bits_clear(map: *const Bitmap, start: u32, count: u32) -> bool {
        if map.is_null() || start >= (*map).size {
            return false;
        }
        let end = start.saturating_add(count).min((*map).size);
        for index in start..end {
            if Self::test_bit(map, index) {
                return false;
            }
        }
        true
    }

    /// How many bits are set.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn set_count(map: *const Bitmap) -> u32 {
        if map.is_null() || (*map).buffer.is_null() {
            return 0;
        }
        let mut total = 0;
        for index in 0..word_count((*map).size) {
            total += core::ptr::read_volatile((*map).buffer.add(index as usize)).count_ones();
        }
        total
    }

    /// How many bits are clear.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn clear_count(map: *const Bitmap) -> u32 {
        if map.is_null() {
            return 0;
        }
        (*map).size.saturating_sub(Self::set_count(map))
    }

    /// Find the first run of `count` clear bits at or after `start`.
    ///
    /// Returns the index, or `u32::MAX` when there is no such run - which is the
    /// "not found" value the Windows function returns.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn find_clear_bits(map: *const Bitmap, start: u32, count: u32) -> u32 {
        if map.is_null() || count == 0 || count > (*map).size {
            return u32::MAX;
        }
        let last_start = (*map).size - count;
        let mut index = start;
        while index <= last_start {
            if Self::are_bits_clear(map, index, count) {
                return index;
            }
            index += 1;
        }
        u32::MAX
    }

    /// Find the first run of `count` set bits at or after `start`.
    ///
    /// # Safety
    /// The map must be initialised.
    pub unsafe fn find_set_bits(map: *const Bitmap, start: u32, count: u32) -> u32 {
        if map.is_null() || count == 0 || count > (*map).size {
            return u32::MAX;
        }
        let last_start = (*map).size - count;
        let mut index = start;
        while index <= last_start {
            if Self::are_bits_set(map, index, count) {
                return index;
            }
            index += 1;
        }
        u32::MAX
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A zeroed buffer sized for `bits`, which the caller turns into a map.
    fn make(bits: u32) -> alloc::vec::Vec<u32> {
        alloc::vec![0u32; word_count(bits) as usize]
    }

    extern crate alloc;

    #[test]
    fn the_word_count_rounds_up() {
        assert_eq!(word_count(0), 0);
        assert_eq!(word_count(1), 1);
        assert_eq!(word_count(32), 1);
        assert_eq!(word_count(33), 2);
        assert_eq!(word_count(64), 2);
        assert_eq!(word_count(65), 3);
    }

    #[test]
    fn a_bit_can_be_set_tested_and_cleared() {
        let mut buffer = make(64);
        let map = Bitmap { size: 64, buffer: buffer.as_mut_ptr() };
        // SAFETY: the buffer holds the words the map needs.
        unsafe {
            assert!(!Bitmap::test_bit(&map, 5));
            Bitmap::set_bit(&map, 5);
            assert!(Bitmap::test_bit(&map, 5));
            Bitmap::clear_bit(&map, 5);
            assert!(!Bitmap::test_bit(&map, 5));
        }
    }

    #[test]
    fn a_bit_outside_the_map_is_ignored() {
        let mut buffer = make(64);
        let map = Bitmap { size: 64, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_bit(&map, 64);
            Bitmap::set_bit(&map, 9999);
            assert_eq!(Bitmap::set_count(&map), 0, "nothing outside the map was set");
            assert!(!Bitmap::test_bit(&map, 64));
        }
    }

    #[test]
    fn setting_everything_does_not_touch_the_bits_past_the_end() {
        // 40 bits means the second word has 8 real bits and 24 that are not.
        let mut buffer = make(40);
        let map = Bitmap { size: 40, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_all(&map);
            assert_eq!(Bitmap::set_count(&map), 40, "exactly the real bits");
            assert_eq!(buffer[1] & 0xFFFF_FF00, 0, "the tail is left clear");
        }
    }

    #[test]
    fn clearing_everything_leaves_nothing_set() {
        let mut buffer = make(40);
        let map = Bitmap { size: 40, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_all(&map);
            Bitmap::clear_all(&map);
            assert_eq!(Bitmap::set_count(&map), 0);
            assert_eq!(Bitmap::clear_count(&map), 40);
        }
    }

    #[test]
    fn a_run_can_be_set_and_cleared() {
        let mut buffer = make(64);
        let map = Bitmap { size: 64, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_bits(&map, 10, 5);
            assert_eq!(Bitmap::set_count(&map), 5);
            assert!(Bitmap::are_bits_set(&map, 10, 5));
            assert!(!Bitmap::are_bits_set(&map, 10, 6));
            assert!(Bitmap::are_bits_clear(&map, 15, 5));
            Bitmap::clear_bits(&map, 12, 2);
            assert_eq!(Bitmap::set_count(&map), 3);
        }
    }

    #[test]
    fn a_run_that_reaches_past_the_end_is_clamped() {
        let mut buffer = make(16);
        let map = Bitmap { size: 16, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_bits(&map, 12, 100);
            assert_eq!(Bitmap::set_count(&map), 4, "only the bits that exist");
        }
    }

    #[test]
    fn finding_clear_bits_finds_the_first_run() {
        let mut buffer = make(64);
        let map = Bitmap { size: 64, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_bits(&map, 0, 10);
            assert_eq!(Bitmap::find_clear_bits(&map, 0, 4), 10);
            assert_eq!(Bitmap::find_clear_bits(&map, 11, 4), 11, "a later start is honoured");
            // Ask for more than remains.
            assert_eq!(Bitmap::find_clear_bits(&map, 60, 10), u32::MAX);
        }
    }

    #[test]
    fn finding_set_bits_finds_the_first_run() {
        let mut buffer = make(64);
        let map = Bitmap { size: 64, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            Bitmap::set_bits(&map, 20, 3);
            assert_eq!(Bitmap::find_set_bits(&map, 0, 3), 20);
            assert_eq!(Bitmap::find_set_bits(&map, 0, 4), u32::MAX, "there is no run of four");
        }
    }

    #[test]
    fn an_empty_map_is_entirely_clear() {
        let mut buffer = make(32);
        let map = Bitmap { size: 32, buffer: buffer.as_mut_ptr() };
        // SAFETY: the map is initialised.
        unsafe {
            assert_eq!(Bitmap::clear_count(&map), 32);
            assert_eq!(Bitmap::find_clear_bits(&map, 0, 32), 0);
            assert!(Bitmap::are_bits_clear(&map, 0, 32));
        }
    }
}
