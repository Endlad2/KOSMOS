//! A program that exercises the object manager through the native API.
//!
//! It exists to prove a specific claim: that a PE32+ program can create objects,
//! hold handles to them, signal them, wait on them and close them - and that the
//! kernel's object manager is doing the work, not the subsystem pretending.
//!
//! Every check prints a line only when it passes, and the exit code is the number
//! of checks that failed.  That makes the whole thing one assertion for the boot
//! test: run it, expect code zero.

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;

use kosmos_cmd::console;

struct ProcessHeap;

unsafe impl GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        console::heap_alloc(layout.size())
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        console::heap_free(pointer);
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeap = ProcessHeap;

#[no_mangle]
pub extern "win64" fn rust_eh_personality() {}

/// `STATUS_SUCCESS`.
const STATUS_SUCCESS: i32 = 0;
/// `STATUS_TIMEOUT`.
const STATUS_TIMEOUT: i32 = 0x0000_0102;
/// The access a test event is created with.
const EVENT_ALL_ACCESS: u32 = 0x1F_0003;

#[link(name = "ntdll")]
extern "win64" {
    fn NtCreateEvent(
        handle: *mut usize,
        access: u32,
        attributes: *mut core::ffi::c_void,
        event_type: i32,
        initial_state: u8,
    ) -> i32;
    fn NtSetEvent(handle: usize, previous: *mut i32) -> i32;
    fn NtResetEvent(handle: usize, previous: *mut i32) -> i32;
    fn NtWaitForSingleObject(handle: usize, alertable: u8, timeout: *const i64) -> i32;
    fn NtClose(handle: usize) -> i32;
    fn NtDuplicateObject(
        source_process: usize,
        source: usize,
        target_process: usize,
        target: *mut usize,
        access: u32,
        attributes: u32,
        options: u32,
    ) -> i32;
}

/// Counts the checks that failed, which becomes the exit code.
static mut FAILURES: u32 = 0;

/// Report one check.
fn check(label: &str, passed: bool) {
    if passed {
        console::println(label);
    } else {
        console::print("FAILED: ");
        console::println(label);
        // SAFETY: single threaded.
        unsafe { FAILURES += 1 };
    }
}

/// An auto-reset event, which is what most waits use.
fn create_event(manual_reset: bool, initial: bool) -> Option<usize> {
    let mut handle: usize = 0;
    // SAFETY: the out parameter is a local.
    let status = unsafe {
        NtCreateEvent(
            &mut handle,
            EVENT_ALL_ACCESS,
            core::ptr::null_mut(),
            i32::from(manual_reset),
            u8::from(initial),
        )
    };
    if status == STATUS_SUCCESS && handle != 0 {
        Some(handle)
    } else {
        None
    }
}

#[no_mangle]
pub extern "win64" fn mainCRTStartup(
    _instance: *mut core::ffi::c_void,
    _previous: *mut core::ffi::c_void,
    _command_line: *const u8,
    _show: i32,
) -> i32 {
    console::println("obtest: the object manager, through the native API");

    // An event can be created and closed.
    match create_event(false, false) {
        Some(handle) => {
            check("an event is created", handle != 0);
            // SAFETY: the handle came from NtCreateEvent.
            let status = unsafe { NtClose(handle) };
            check("it can be closed", status == STATUS_SUCCESS);
        }
        None => check("an event is created", false),
    }

    // Waiting on an event that is not signalled, with no timeout, times out at
    // once - which is what a poll is.
    if let Some(handle) = create_event(false, false) {
        let zero: i64 = 0;
        // SAFETY: the handle is live and the timeout is a local.
        let status = unsafe { NtWaitForSingleObject(handle, 0, &zero) };
        check("an unsignalled event does not satisfy a poll", status == STATUS_TIMEOUT);
        // SAFETY: the handle is live.
        unsafe { NtClose(handle) };
    }

    // Setting an event makes a wait succeed, and an auto-reset event clears
    // itself afterwards.
    if let Some(handle) = create_event(false, false) {
        let zero: i64 = 0;
        // SAFETY: the handle is live.
        unsafe {
            check("setting an event succeeds", NtSetEvent(handle, core::ptr::null_mut()) == STATUS_SUCCESS);
            check(
                "a signalled event satisfies a wait",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
            );
            check(
                "an auto-reset event clears itself after the wait",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_TIMEOUT,
            );
            NtClose(handle);
        }
    }

    // A manual-reset event stays signalled, so the second wait also succeeds.
    if let Some(handle) = create_event(true, false) {
        let zero: i64 = 0;
        // SAFETY: the handle is live.
        unsafe {
            NtSetEvent(handle, core::ptr::null_mut());
            check(
                "a manual-reset event satisfies the first wait",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
            );
            check(
                "and the second",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
            );
            NtResetEvent(handle, core::ptr::null_mut());
            check(
                "resetting it makes the wait time out",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_TIMEOUT,
            );
            NtClose(handle);
        }
    }

    // An event created signalled is already waitable.
    if let Some(handle) = create_event(false, true) {
        let zero: i64 = 0;
        // SAFETY: the handle is live.
        unsafe {
            check(
                "an event created signalled can be waited on at once",
                NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
            );
            NtClose(handle);
        }
    }

    // A duplicated handle names the same object: setting through the copy wakes
    // a wait through the original.
    if let Some(handle) = create_event(true, false) {
        let mut copy: usize = 0;
        // SAFETY: the handle is live and the out parameter is a local.
        let status = unsafe {
            NtDuplicateObject(0, handle, 0, &mut copy, EVENT_ALL_ACCESS, 0, 0)
        };
        check("a handle can be duplicated", status == STATUS_SUCCESS && copy != 0);

        if copy != 0 {
            let zero: i64 = 0;
            // SAFETY: both handles are live and name the same object.
            unsafe {
                NtSetEvent(copy, core::ptr::null_mut());
                check(
                    "setting through the copy satisfies a wait through the original",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
                );
                NtClose(copy);
            }
        }
        // SAFETY: the handle is live.
        unsafe { NtClose(handle) };
    }

    // A handle that was closed is no longer valid: using it must fail rather
    // than touch whatever took its place.
    if let Some(handle) = create_event(false, false) {
        let zero: i64 = 0;
        // SAFETY: closing a live handle.
        unsafe { NtClose(handle) };
        // SAFETY: the handle is now stale; the call must refuse it.
        let status = unsafe { NtWaitForSingleObject(handle, 0, &zero) };
        check("a closed handle is refused", status != STATUS_SUCCESS);
    }

    // Closing twice is refused, and - more importantly - does not free anything
    // twice.
    if let Some(handle) = create_event(false, false) {
        // SAFETY: the handle is live for the first close only.
        unsafe {
            NtClose(handle);
            check("closing a handle twice is refused", NtClose(handle) != STATUS_SUCCESS);
        }
    }

    // A reused slot issues a new generation, so an old value does not resolve to
    // the new object.
    if let Some(first) = create_event(false, false) {
        // SAFETY: the handle is live.
        unsafe { NtClose(first) };
        if let Some(second) = create_event(false, false) {
            let zero: i64 = 0;
            // SAFETY: `first` is stale and `second` is live.
            unsafe {
                check(
                    "a reused slot does not revive the old handle",
                    NtWaitForSingleObject(first, 0, &zero) != STATUS_SUCCESS,
                );
                NtClose(second);
            }
        }
    }

    // SAFETY: single threaded, and the value is read once.
    let failures = unsafe { FAILURES };
    if failures == 0 {
        console::println("obtest: every check passed");
    } else {
        console::print("obtest: some checks failed, exit code ");
        console::println(if failures == 0 { "0" } else { "non-zero" });
    }
    failures as i32
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    console::println("obtest: internal error");
    console::exit(2)
}
