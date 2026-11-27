//! The 32 bit cyclic redundancy check.
//!
//! Windows uses one polynomial for PE image checksums and for the loader's
//! import hashing, and the table is the standard reflected one.  Computed at
//! first use rather than written out: a 256 entry table of magic numbers is a
//! transcription that cannot be checked by reading it.

/// The reflected polynomial, as used by zlib and by Windows.
const POLYNOMIAL: u32 = 0xEDB8_8320;

/// The lookup table, built on first use.
static mut TABLE: [u32; 256] = [0; 256];
/// Whether the table has been built.
static mut READY: bool = false;

/// Build the lookup table.
fn build_table() {
    // SAFETY: single threaded initialisation guarded by `READY`; a torn table
    // would only be possible if two CPUs raced here, which the kernel does not
    // allow during boot.
    unsafe {
        if READY {
            return;
        }
        for index in 0..256u32 {
            let mut value = index;
            for _ in 0..8 {
                value = if value & 1 != 0 { (value >> 1) ^ POLYNOMIAL } else { value >> 1 };
            }
            TABLE[index as usize] = value;
        }
        READY = true;
    }
}

/// Compute the check of a buffer, starting from zero.
///
/// # Safety
/// `data` must be readable for `length` bytes.
pub unsafe fn compute(data: *const u8, length: usize) -> u32 {
    compute_from(0, data, length)
}

/// Continue a check over more data.
///
/// Chaining is what lets a file be hashed a block at a time, which is how a
/// loader uses this: it cannot hold a whole image in memory.
///
/// # Safety
/// `data` must be readable for `length` bytes.
pub unsafe fn compute_from(seed: u32, data: *const u8, length: usize) -> u32 {
    build_table();
    if data.is_null() || length == 0 {
        // The check of nothing is the seed.  The running value starts at
        // `!seed` and is inverted at the end, so no bytes means the two
        // inversions cancel - returning `!seed` here was a bug the test caught.
        return seed;
    }
    let table = &*core::ptr::addr_of!(TABLE);
    let mut value = !seed;
    for index in 0..length {
        let byte = core::ptr::read(data.add(index));
        value = table[((value ^ u32::from(byte)) & 0xFF) as usize] ^ (value >> 8);
    }
    !value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_of_a_known_string_is_the_known_value() {
        // "123456789" has a check of 0xCBF43926 under this polynomial.  It is
        // the value every CRC-32 implementation agrees on, so it is the one
        // number that proves the table was built correctly.
        let data = b"123456789";
        // SAFETY: a local slice.
        let check = unsafe { compute(data.as_ptr(), data.len()) };
        assert_eq!(check, 0xCBF4_3926);
    }

    #[test]
    fn an_empty_buffer_has_a_check_of_zero() {
        // SAFETY: a zero length buffer is never dereferenced.
        assert_eq!(unsafe { compute(core::ptr::null(), 0) }, 0);
    }

    #[test]
    fn chaining_a_check_gives_the_same_answer_as_one_pass() {
        let whole = b"KOSMOS the operating system";
        let first = &whole[..10];
        let second = &whole[10..];
        // SAFETY: locals.
        unsafe {
            let one_pass = compute(whole.as_ptr(), whole.len());
            let partial = compute(first.as_ptr(), first.len());
            let chained = compute_from(partial, second.as_ptr(), second.len());
            assert_eq!(one_pass, chained, "hashing in pieces must not change the answer");
        }
    }

    #[test]
    fn a_single_changed_byte_changes_the_check() {
        let a = b"abcdef";
        let b = b"abcdeg";
        // SAFETY: locals.
        unsafe {
            assert_ne!(compute(a.as_ptr(), a.len()), compute(b.as_ptr(), b.len()));
        }
    }

    #[test]
    fn the_table_is_the_standard_one() {
        build_table();
        // SAFETY: the table is built.
        let table = unsafe { &*core::ptr::addr_of!(TABLE) };
        assert_eq!(table[0], 0x0000_0000);
        assert_eq!(table[1], 0x7707_3096);
        assert_eq!(table[255], 0x2D02_EF8D);
    }
}
