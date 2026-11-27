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
    fn NtCreateMutant(
        handle: *mut usize,
        access: u32,
        attributes: *mut core::ffi::c_void,
        initial_owner: u8,
    ) -> i32;
    fn NtReleaseMutant(handle: usize, previous: *mut i32) -> i32;
    fn NtCreateSemaphore(
        handle: *mut usize,
        access: u32,
        attributes: *mut core::ffi::c_void,
        initial: i32,
        limit: i32,
    ) -> i32;
    fn NtReleaseSemaphore(handle: usize, count: i32, previous: *mut i32) -> i32;
    fn NtWaitForMultipleObjects(
        count: u32,
        handles: *const usize,
        wait_type: i32,
        alertable: u8,
        timeout: *const i64,
    ) -> i32;
    fn NtYieldExecution() -> i32;
    fn NtCreateThreadEx(
        handle: *mut usize,
        access: u32,
        attributes: *mut core::ffi::c_void,
        process: usize,
        start: u64,
        parameter: u64,
        flags: u32,
        zero_bits: usize,
        stack_reserve: usize,
        stack_commit: usize,
        attribute_list: *mut core::ffi::c_void,
    ) -> i32;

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

    // A mutant is signalled when nobody owns it, and releasing it wakes a waiter.
    {
        let mut handle: usize = 0;
        // SAFETY: the out parameter is a local.
        let created = unsafe {
            NtCreateMutant(&mut handle, 0x1F_0001, core::ptr::null_mut(), 0)
        };
        check("a mutant is created unowned", created == STATUS_SUCCESS && handle != 0);
        if handle != 0 {
            let zero: i64 = 0;
            // SAFETY: the handle is live.
            unsafe {
                check(
                    "an unowned mutant can be taken",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
                );
                check(
                    "a taken mutant is no longer free",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_TIMEOUT,
                );
                let mut previous: i32 = 0;
                check(
                    "releasing it succeeds",
                    NtReleaseMutant(handle, &mut previous) == STATUS_SUCCESS,
                );
                check(
                    "after the release it can be taken again",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
                );
                NtReleaseMutant(handle, core::ptr::null_mut());
                NtClose(handle);
            }
        }
    }

    // A semaphore counts, and releasing it raises the count.
    {
        let mut handle: usize = 0;
        // SAFETY: the out parameter is a local.
        let created = unsafe {
            NtCreateSemaphore(&mut handle, 0x1F_0003, core::ptr::null_mut(), 1, 3)
        };
        check("a semaphore is created", created == STATUS_SUCCESS && handle != 0);
        if handle != 0 {
            let zero: i64 = 0;
            // SAFETY: the handle is live.
            unsafe {
                check(
                    "a semaphore with a count can be taken",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
                );
                check(
                    "and is empty at zero",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_TIMEOUT,
                );
                let mut previous: i32 = 0;
                NtReleaseSemaphore(handle, 2, &mut previous);
                check(
                    "after releasing two it can be taken",
                    NtWaitForSingleObject(handle, 0, &zero) == STATUS_SUCCESS,
                );
                NtClose(handle);
            }
        }
    }

    // Waiting on several objects: "any" returns the index that was ready.
    {
        let mut first: usize = 0;
        let mut second: usize = 0;
        // SAFETY: the out parameters are locals.
        unsafe {
            NtCreateEvent(&mut first, EVENT_ALL_ACCESS, core::ptr::null_mut(), 1, 0);
            NtCreateEvent(&mut second, EVENT_ALL_ACCESS, core::ptr::null_mut(), 1, 0);
        }
        if first != 0 && second != 0 {
            let handles: [usize; 2] = [first, second];
            let zero: i64 = 0;
            // SAFETY: both handles are live.
            unsafe {
                // Neither is signalled: the wait times out.
                check(
                    "waiting on several with none ready times out",
                    NtWaitForMultipleObjects(2, handles.as_ptr(), 0, 0, &zero) == STATUS_TIMEOUT,
                );
                // Signal the second one only.
                NtSetEvent(second, core::ptr::null_mut());
                let result = NtWaitForMultipleObjects(2, handles.as_ptr(), 0, 0, &zero);
                check("waiting for any returns the one that was ready", result == 1);

                // "Wait for all" needs both.
                check(
                    "waiting for all refuses while one is not ready",
                    NtWaitForMultipleObjects(2, handles.as_ptr(), 1, 0, &zero) == STATUS_TIMEOUT,
                );
                NtResetEvent(second, core::ptr::null_mut());
                NtSetEvent(first, core::ptr::null_mut());
                NtSetEvent(second, core::ptr::null_mut());
                check(
                    "and succeeds when both are",
                    NtWaitForMultipleObjects(2, handles.as_ptr(), 1, 0, &zero) == STATUS_SUCCESS,
                );
                NtClose(first);
                NtClose(second);
            }
        }
    }

    // Yielding is allowed and does nothing when a program is alone.
    // SAFETY: no arguments.
    check("yielding succeeds", unsafe { NtYieldExecution() } == STATUS_SUCCESS);

    // A thread really runs in user space, and its parameter arrives where a
    // Windows thread procedure expects it.
    {
        static mut THREAD_SAW: u64 = 0;
        static mut THREAD_RAN: u32 = 0;

        extern "win64" fn thread_main(parameter: u64) -> u32 {
            // SAFETY: this static is only written by this thread, once.
            unsafe {
                THREAD_SAW = parameter;
                THREAD_RAN = 1;
            }
            0
        }

        let mut handle: usize = 0;
        // SAFETY: the out parameter is a local.
        let created = unsafe {
            NtCreateThreadEx(
                &mut handle,
                0x1F_FFFF,
                core::ptr::null_mut(),
                0,
                thread_main as usize as u64,
                0xC0FFEE,
                0,
                0,
                0,
                0,
                core::ptr::null_mut(),
            )
        };
        check("a thread is created", created == STATUS_SUCCESS && handle != 0);

        if handle != 0 {
            // SAFETY: the handle is live.
            unsafe {
                // A thread is a waitable object, so the ordinary wait runs it and
                // returns when it has finished.
                check(
                    "waiting for it succeeds",
                    NtWaitForSingleObject(handle, 0, core::ptr::null()) == STATUS_SUCCESS,
                );
                check("the thread actually ran", THREAD_RAN == 1);
                check("it received its parameter", THREAD_SAW == 0xC0FFEE);
                NtClose(handle);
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
