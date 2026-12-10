//! `msvcrt.dll`.
//!
//! The C runtime.  Programs compiled by a C toolchain import a handful of
//! functions from here even when they never call them directly: the compiler
//! emits `memcpy` for a struct copy and `memset` for a zeroed local, and the
//! startup code references `abort`.
//!
//! KOSMOS provides the ones that are actually reachable.  They are implemented
//! here, in Rust, rather than by linking a C runtime: the point of this
//! operating system is that there is no C runtime to link.
//!
//! The functions below are *not* called `memcpy` or `memset` at the linker
//! level, and that is deliberate.  The Rust compiler emits calls to `memcpy` and
//! `memset` with the **SysV** calling convention for its own bookkeeping, while
//! these implement the **Windows** convention for imported programs.  Publishing
//! them under the C names would silently capture the compiler's own calls and
//! pass the arguments in the wrong registers - which is exactly the kind of bug
//! that looks like memory corruption three functions later.
//!
//! The Win32 subsystem resolves imports by *name string*, not by symbol, so the
//! export table in `modules.rs` maps `"memset"` to `c_memset` and everything
//! works without the two ever sharing a linker symbol.

use kosmos_log::kdebug;

use crate::module::with_host;
use crate::types::*;

/// `memset`.
pub extern "win64" fn c_memset(destination: LPVOID, value: i32, length: SIZE_T) -> LPVOID {
    if destination.is_null() || length == 0 {
        return destination;
    }
    // SAFETY: the caller promised `length` writable bytes.
    unsafe { core::ptr::write_bytes(destination as *mut u8, value as u8, length) };
    destination
}

/// `memcpy`.
pub extern "win64" fn c_memcpy(destination: LPVOID, source: LPCVOID, length: SIZE_T) -> LPVOID {
    if destination.is_null() || source.is_null() || length == 0 {
        return destination;
    }
    // SAFETY: the caller promised both ranges are valid for `length` bytes.
    // `memcpy` in the C standard does not allow overlap, and neither does this.
    unsafe { core::ptr::copy_nonoverlapping(source as *const u8, destination as *mut u8, length) };
    destination
}

/// `memmove`.
pub extern "win64" fn c_memmove(destination: LPVOID, source: LPCVOID, length: SIZE_T) -> LPVOID {
    if destination.is_null() || source.is_null() || length == 0 {
        return destination;
    }
    // SAFETY: the caller promised both ranges are valid for `length` bytes.
    // Unlike `memcpy`, `memmove` explicitly allows overlap.
    unsafe { core::ptr::copy(source as *const u8, destination as *mut u8, length) };
    destination
}

/// `memcmp`.
pub extern "win64" fn c_memcmp(left: LPCVOID, right: LPCVOID, length: SIZE_T) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    // SAFETY: the caller promised both ranges are valid for `length` bytes.
    let a = unsafe { core::slice::from_raw_parts(left as *const u8, length) };
    let b = unsafe { core::slice::from_raw_parts(right as *const u8, length) };
    for (x, y) in a.iter().zip(b.iter()) {
        if x != y {
            return i32::from(*x) - i32::from(*y);
        }
    }
    0
}

/// `strlen`.
pub extern "win64" fn c_strlen(text: *const u8) -> SIZE_T {
    if text.is_null() {
        return 0;
    }
    let mut length = 0usize;
    // SAFETY: the caller promised a NUL terminated string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    length
}

/// `wcslen`.
///
/// The compiler emits this for `str::chars().count()` on a wide string, which is
/// how a program measures the command line before copying it.
pub extern "win64" fn c_wcslen(text: *const WCHAR) -> SIZE_T {
    if text.is_null() {
        return 0;
    }
    let mut length = 0usize;
    // SAFETY: the caller promised a NUL terminated string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    length
}

/// `wcscpy`.
pub extern "win64" fn c_wcscpy(destination: LPWSTR, source: LPCWSTR) -> LPWSTR {
    if destination.is_null() || source.is_null() {
        return destination;
    }
    let mut index = 0usize;
    loop {
        // SAFETY: both pointers are NUL terminated by contract.
        let unit = unsafe { *source.add(index) };
        unsafe { *destination.add(index) = unit };
        if unit == 0 {
            break;
        }
        index += 1;
    }
    destination
}

/// `wcscmp`.
pub extern "win64" fn c_wcscmp(left: LPCWSTR, right: LPCWSTR) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    let mut index = 0usize;
    loop {
        // SAFETY: both pointers are NUL terminated by contract.
        let a = unsafe { *left.add(index) };
        let b = unsafe { *right.add(index) };
        if a != b {
            return i32::from(a) - i32::from(b);
        }
        if a == 0 {
            return 0;
        }
        index += 1;
    }
}

/// `abort`.
///
/// A program that calls `abort` has given up; terminating it is the documented
/// behaviour.
pub extern "win64" fn abort() -> ! {
    kdebug!("msvcrt: abort");
    with_host(|host| host.exit_process(3))
}

/// `exit`.
pub extern "win64" fn exit(code: i32) -> ! {
    with_host(|host| host.exit_process(code))
}

// Host-side tests use ordinary Rust allocations. At the ring-3 boundary, any
// pointer we dereference must refer to a mapped user buffer.
fn crt_buffer(address: usize, length: usize) -> bool {
    #[cfg(target_os = "none")]
    { with_host(|host| host.user_buffer(address, length)) }
    #[cfg(not(target_os = "none"))]
    { let _ = length; address != 0 }
}

fn crt_byte_len(text: *const u8) -> Option<usize> {
    for index in 0.. {
        let address = (text as usize).checked_add(index)?;
        if !crt_buffer(address, 1) { return None; }
        if unsafe { *(address as *const u8) } == 0 { return Some(index); }
    }
    None
}

/// CRT allocation is backed by the same user heap as the Win32 base API.
pub extern "win64" fn c_malloc(bytes: usize) -> LPVOID {
    crate::kernel32::HeapAlloc(crate::kernel32::GetProcessHeap(), 0, bytes.max(1))
}

pub extern "win64" fn c_free(block: LPVOID) {
    if block as usize >= 8 {
        crate::kernel32::HeapFree(crate::kernel32::GetProcessHeap(), 0, block);
    }
}

pub extern "win64" fn c_strdup(text: *const u8) -> *mut u8 {
    let Some(count) = crt_byte_len(text).and_then(|length| length.checked_add(1)) else {
        return core::ptr::null_mut();
    };
    let copy = c_malloc(count).cast::<u8>();
    if !copy.is_null() {
        unsafe { core::ptr::copy_nonoverlapping(text, copy, count) };
    }
    copy
}

/// In the CRT default C locale, only ASCII letters are case-converted.
pub extern "win64" fn c_strupr(text: *mut u8) -> *mut u8 {
    let Some(length) = crt_byte_len(text) else { return core::ptr::null_mut(); };
    for index in 0..length {
        unsafe { *text.add(index) = (*text.add(index)).to_ascii_uppercase() };
    }
    text
}

pub extern "win64" fn c_wcsicmp(left: LPCWSTR, right: LPCWSTR) -> i32 {
    fn lower(unit: u16) -> i32 {
        if (65..=90).contains(&unit) {
            i32::from(unit) + 32
        } else {
            i32::from(unit)
        }
    }
    if left.is_null() || right.is_null() {
        return 0;
    }
    for (a, b) in (left as usize..).step_by(2).zip((right as usize..).step_by(2)) {
        if !crt_buffer(a, 2) || !crt_buffer(b, 2) { return 0; }
        let a = lower(unsafe { (a as LPCWSTR).read_unaligned() });
        let b = lower(unsafe { (b as LPCWSTR).read_unaligned() });
        if a != b || a == 0 {
            return a - b;
        }
    }
    unreachable!()
}

pub extern "win64" fn c_wcschr(text: LPCWSTR, target: WCHAR) -> LPCWSTR {
    if text.is_null() {
        return core::ptr::null();
    }
    for at in (text as usize..).step_by(2) {
        if !crt_buffer(at, 2) { break; }
        let p = at as LPCWSTR;
        let unit = unsafe { p.read_unaligned() };
        if unit == target {
            return p;
        }
        if unit == 0 {
            break;
        }
    }
    core::ptr::null()
}

// x86_64-unknown-none uses the soft-float ABI even for extern "win64".
// Spell out the bit transport, so the kernel's ABI and libm never depend on
// native XMM parameters. The x64 thunk bridge handles the actual Win64 ABI.
macro_rules! math_exports {
    ($($name:ident => $implementation:ident),* $(,)?) => {$(
        pub extern "win64" fn $name(x: u64) -> u64 {
            libm::$implementation(f64::from_bits(x)).to_bits()
        }
    )*};
}

math_exports!(
    c_acos => acos, c_asin => asin, c_atan => atan, c_ceil => ceil,
    c_cos => cos, c_cosh => cosh, c_exp => exp, c_fabs => fabs,
    c_log => log, c_log10 => log10, c_sin => sin, c_sinh => sinh,
    c_sqrt => sqrt, c_tan => tan, c_tanh => tanh,
);

pub extern "win64" fn c_fmod(x: u64, y: u64) -> u64 {
    libm::fmod(f64::from_bits(x), f64::from_bits(y)).to_bits()
}

pub extern "win64" fn c_pow(x: u64, y: u64) -> u64 {
    libm::pow(f64::from_bits(x), f64::from_bits(y)).to_bits()
}

pub extern "win64" fn c_modf(x: u64, integer: *mut f64) -> u64 {
    let (fraction, whole) = libm::modf(f64::from_bits(x));
    if crt_buffer(integer as usize, core::mem::size_of::<f64>()) {
        unsafe { integer.write_unaligned(whole) };
    }
    fraction.to_bits()
}

pub extern "win64" fn c_isnan(x: u64) -> i32 {
    f64::from_bits(x).is_nan().into()
}

pub extern "win64" fn c_finite(x: u64) -> i32 {
    f64::from_bits(x).is_finite().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_locale_string_functions() {
        let lower = [97, 98, 0x401, 0];
        let upper = [65, 66, 0x401, 0];
        assert_eq!(c_wcsicmp(lower.as_ptr(), upper.as_ptr()), 0);
        assert_eq!(c_wcschr(lower.as_ptr(), 0x401), lower[2..].as_ptr());
        assert_eq!(c_wcschr(lower.as_ptr(), 0), lower[3..].as_ptr());
        assert!(c_wcschr(lower.as_ptr(), 120).is_null());
        let mut ascii = *b"aZ\xffz\0";
        assert_eq!(c_strupr(ascii.as_mut_ptr()), ascii.as_mut_ptr());
        assert_eq!(&ascii, b"AZ\xffZ\0");
    }

    #[test]
    fn math_abi_wrappers() {
        assert_eq!(c_sqrt(81.0f64.to_bits()), 9.0f64.to_bits());
        assert_eq!(c_pow(2.0f64.to_bits(), 5.0f64.to_bits()), 32.0f64.to_bits());
        let mut whole = 0.0;
        assert_eq!(c_modf((-3.625f64).to_bits(), &mut whole), (-0.625f64).to_bits());
        assert_eq!(whole, -3.0);
        assert_eq!(c_isnan(c_sqrt((-1.0f64).to_bits())), 1);
        assert_eq!(c_finite(f64::INFINITY.to_bits()), 0);
    }
}
