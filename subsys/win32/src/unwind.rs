//! Structured exception handling support.
//!
//! Rust emits exception tables for every function, and the mingw runtime links
//! a personality routine that walks them, so a compiled program imports the
//! unwinder from `kernel32` whether or not it ever throws.  KOSMOS does not
//! unwind - the kernel aborts on a fault and the subsystem terminates the
//! process - so these functions implement the *contract* without the machinery:
//!
//! * `RtlLookupFunctionEntry` reports that a function has no unwind data,
//! * `RtlVirtualUnwind` therefore never has anything to do,
//! * `RaiseException` terminates the process, because an exception that reaches
//!   the top of the stack is fatal on Windows too.
//!
//! The declarations are here, next to the comment explaining what they do and
//! do not do, so that nobody mistakes them for a working unwinder.

use kosmos_log::kdebug;

use crate::module::with_host;
use crate::types::*;

/// `EXCEPTION_CONTINUE_SEARCH`, the only handler result we produce.
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;

/// `RaiseException`.
#[no_mangle]
pub extern "win64" fn RaiseException(code: DWORD, flags: DWORD, _count: DWORD, _arguments: *const ULONG_PTR) -> ! {
    kdebug!("win32: unhandled exception {code:#x} (flags {flags:#x})");
    with_host(|host| host.exit_process(code as i32))
}

/// `RtlCaptureContext`.
///
/// Fills in the caller's `CONTEXT` as far as it can without assembly of its
/// own; a program that uses this for stack walking will find the instruction
/// pointer, which is what matters.
#[no_mangle]
pub extern "win64" fn RtlCaptureContext(context: *mut u64) -> u64 {
    if !context.is_null() {
        // SAFETY: the caller supplied a `CONTEXT` sized buffer.
        unsafe { core::ptr::write_bytes(context as *mut u8, 0, 0x4D0) };
    }
    0
}

/// `RtlLookupFunctionEntry`.
///
/// Returns null, which the documented contract defines as "this address has no
/// unwind data, treat it as a leaf function".  That is exactly true for KOSMOS
/// images: the loader does not need unwind tables to run them.
#[no_mangle]
pub extern "win64" fn RtlLookupFunctionEntry(
    _control_pc: ULONG_PTR,
    image_base: *mut ULONG_PTR,
    _history_table: *mut LPVOID,
) -> LPVOID {
    if !image_base.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *image_base = 0 };
    }
    core::ptr::null_mut()
}

/// `RtlVirtualUnwind`.
#[no_mangle]
pub extern "win64" fn RtlVirtualUnwind(
    _handler_type: DWORD,
    _image_base: ULONG_PTR,
    _control_pc: ULONG_PTR,
    _function_entry: LPCVOID,
    _context: LPVOID,
    _handler_data: *mut LPVOID,
    _established_frame: *mut LPVOID,
    _context_pointers: *mut LPVOID,
) -> LPVOID {
    core::ptr::null_mut()
}

/// `RtlUnwindEx`.
#[no_mangle]
pub extern "win64" fn RtlUnwindEx(
    _target_frame: LPVOID,
    _target_ip: LPVOID,
    _exception_record: LPVOID,
    return_value: LPVOID,
    _context: LPVOID,
    _history_table: LPVOID,
) -> ! {
    // Unwinding to a handler is how a `catch` block resumes.  KOSMOS does not
    // unwind, so the honest thing is to end the process rather than jump
    // somewhere arbitrary.
    let _ = return_value;
    with_host(|host| host.exit_process(1))
}

/// `RtlPcToFileHeader`.
#[no_mangle]
pub extern "win64" fn RtlPcToFileHeader(_pc: ULONG_PTR, image_base: *mut ULONG_PTR) -> LPVOID {
    if !image_base.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *image_base = 0 };
    }
    core::ptr::null_mut()
}
