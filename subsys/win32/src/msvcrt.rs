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
