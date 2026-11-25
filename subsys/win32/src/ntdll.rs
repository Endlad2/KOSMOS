//! `ntdll.dll`.
//!
//! The native API: the layer `kernel32` is built on in a real Windows.  KOSMOS
//! implements the handful of functions a program reaches for directly - memory
//! primitives and process termination - and will grow the rest as the object
//! manager appears.
//!
//! The native API returns an `NTSTATUS` rather than a Win32 error, and the
//! success test is different: a value is a success when it is not negative.

use kosmos_log::kdebug;

use crate::module::with_host;
use crate::types::*;

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: i32 = 0;

/// `NtTerminateProcess`.
///
/// `handle` of 0 means "the calling process", which is what `ExitProcess`
/// passes.
#[no_mangle]
pub extern "win64" fn NtTerminateProcess(handle: HANDLE, status: i32) -> i32 {
    if handle.is_null() {
        with_host(|host| host.exit_process(status));
    }
    // Terminating another process is not implemented yet; refusing is the
    // honest answer.
    -1073741823 // STATUS_INVALID_HANDLE
}

/// `RtlZeroMemory`.
#[no_mangle]
pub extern "win64" fn RtlZeroMemory(destination: LPVOID, length: SIZE_T) {
    if destination.is_null() || length == 0 {
        return;
    }
    // SAFETY: the caller promised `length` writable bytes.
    unsafe { core::ptr::write_bytes(destination as *mut u8, 0, length) };
}

/// `RtlCopyMemory`.
#[no_mangle]
pub extern "win64" fn RtlCopyMemory(destination: LPVOID, source: LPCVOID, length: SIZE_T) {
    if destination.is_null() || source.is_null() || length == 0 {
        return;
    }
    // SAFETY: the caller promised both ranges are valid for `length` bytes and
    // do not overlap.
    unsafe { core::ptr::copy_nonoverlapping(source as *const u8, destination as *mut u8, length) };
}

/// `RtlCompareMemory`.
///
/// Returns the number of leading bytes that match, exactly as documented: a
/// caller compares the result with the length to decide whether they are equal.
#[no_mangle]
pub extern "win64" fn RtlCompareMemory(source1: LPCVOID, source2: LPCVOID, length: SIZE_T) -> SIZE_T {
    if source1.is_null() || source2.is_null() {
        return 0;
    }
    // SAFETY: the caller promised both ranges are valid for `length` bytes.
    let left = unsafe { core::slice::from_raw_parts(source1 as *const u8, length) };
    let right = unsafe { core::slice::from_raw_parts(source2 as *const u8, length) };
    left.iter().zip(right.iter()).take_while(|(a, b)| a == b).count()
}

/// `RtlGetLastWin32Error`.
#[no_mangle]
pub extern "win64" fn RtlGetLastWin32Error() -> DWORD {
    crate::kernel32::GetLastError()
}

/// `DbgPrint`.
#[no_mangle]
pub extern "win64" fn DbgPrint(message: *const u8) -> DWORD {
    if message.is_null() {
        return 0;
    }
    // SAFETY: the caller promised a NUL terminated ANSI string.
    let mut length = 0usize;
    while unsafe { *message.add(length) } != 0 {
        length += 1;
        if length > 4096 {
            break;
        }
    }
    let bytes = unsafe { core::slice::from_raw_parts(message, length) };
    if let Ok(text) = core::str::from_utf8(bytes) {
        kdebug!("{text}");
    }
    0
}
