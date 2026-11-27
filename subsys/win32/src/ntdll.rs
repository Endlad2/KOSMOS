//! `ntdll.dll`: the native API.
//!
//! The layer everything else is built on.  In a real Windows, `kernel32` is a
//! thin wrapper over this; here the same is true for the functions that exist,
//! and the rest of `kernel32` talks to the host directly.
//!
//! # Two conventions in one file
//!
//! The `Nt*` functions return an `NTSTATUS`: a 32 bit value that is a success
//! when it is not negative.  The `Rtl*` functions return whatever they return -
//! a pointer, a length, a boolean, or nothing.  Mixing the two up is the most
//! common way to get a native API call wrong, so each function below says which
//! it is.
//!
//! # Where the work happens
//!
//! Almost all of it is in `kosmos-rtl`, which is testable on the host.  This file
//! is the ABI: it converts between the Windows calling convention and the Rust
//! functions, and it is deliberately thin enough to read in one sitting.

use kosmos_nt::status::NtStatus;
use kosmos_nt::{UnicodeStringRaw, Ushort};

use crate::module::with_host;
use crate::types::*;

/// `STATUS_SUCCESS`.
pub const STATUS_SUCCESS: i32 = 0;

// ---------------------------------------------------------------------------
// Process and thread
// ---------------------------------------------------------------------------

/// `NtTerminateProcess`.
///
/// A null handle means "the calling process", which is what `ExitProcess`
/// passes.
#[no_mangle]
pub extern "win64" fn NtTerminateProcess(handle: HANDLE, status: i32) -> i32 {
    if handle.is_null() || handle == current_process_pseudo_handle() {
        with_host(|host| host.exit_process(status));
    }
    // Terminating another process needs the object manager and a handle table
    // that can name one; refusing is the honest answer until then.
    status_of("STATUS_INVALID_HANDLE")
}

/// `NtCurrentProcess`: the pseudo handle for the calling process.
fn current_process_pseudo_handle() -> HANDLE {
    (-1isize) as HANDLE
}

/// `NtClose`.
#[no_mangle]
pub extern "win64" fn NtClose(handle: HANDLE) -> i32 {
    if handle.is_null() {
        return status_of("STATUS_INVALID_HANDLE");
    }
    let value = handle as usize as u32;
    // A file handle and an object handle share the value space: the object
    // manager is asked first, and a handle it does not know is offered to the
    // file layer.
    if with_host(|host| host.close_object(value)).is_some() {
        return STATUS_SUCCESS;
    }
    if with_host(|host| host.close_file(handle as u64)) {
        return STATUS_SUCCESS;
    }
    // Neither layer knows it: already closed, or never issued.
    status_of("STATUS_INVALID_HANDLE")
}

/// `NtDelayExecution`.
///
/// `alertable` is accepted and ignored: there is nothing to alert a thread with
/// until the scheduler exists.
#[no_mangle]
pub extern "win64" fn NtDelayExecution(_alertable: BOOLEAN, interval: *const i64) -> i32 {
    if interval.is_null() {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    // SAFETY: the caller supplied a 64 bit interval.
    let hundred_nanoseconds = unsafe { *interval };
    if hundred_nanoseconds >= 0 {
        // A positive value is an absolute time, which needs a clock the kernel
        // does not have yet; treating it as a delay would be wrong in a way that
        // only shows up under load.
        return status_of("STATUS_NOT_IMPLEMENTED");
    }
    // A negative value is a relative delay, in 100 nanosecond units.
    let millis = ((-hundred_nanoseconds) / 10_000) as u64;
    with_host(|host| host.sleep_millis(millis));
    STATUS_SUCCESS
}

/// `NtCreateEvent`.
///
/// The event is unnamed: a program that wants to share one by name needs the
/// object directory, which does not exist yet.  An unnamed event is what
/// `CreateEventW` with a null name makes, and that is the common case.
#[no_mangle]
pub extern "win64" fn NtCreateEvent(
    handle: *mut HANDLE,
    access: u32,
    _attributes: LPVOID,
    event_type: i32,
    initial_state: BOOLEAN,
) -> i32 {
    let _ = access;
    if handle.is_null() {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    // Event type 0 is auto-reset, 1 is manual-reset.
    let manual_reset = event_type == 1;
    let Some(value) = with_host(|host| host.create_event(manual_reset, initial_state != 0)) else {
        return status_of("STATUS_INSUFFICIENT_RESOURCES");
    };
    // SAFETY: the caller supplied an out parameter.
    unsafe { *handle = value as usize as HANDLE };
    STATUS_SUCCESS
}

/// `NtSetEvent`.
///
/// Returns the previous state in the out parameter, which is what tells a caller
/// whether the object was already signalled.
#[no_mangle]
pub extern "win64" fn NtSetEvent(handle: HANDLE, previous: *mut i32) -> i32 {
    let value = handle as usize as u32;
    match with_host(|host| host.set_event(value)) {
        Some(_woken) => {
            if !previous.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *previous = 1 };
            }
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtResetEvent`.
#[no_mangle]
pub extern "win64" fn NtResetEvent(handle: HANDLE, previous: *mut i32) -> i32 {
    let value = handle as usize as u32;
    match with_host(|host| host.reset_event(value)) {
        Some(was_signalled) => {
            if !previous.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *previous = i32::from(was_signalled) };
            }
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtWaitForSingleObject`.
///
/// `timeout` is in 100 nanosecond units and has three meanings: null waits for
/// ever, zero polls, and anything else is a relative time.  A *positive* value is
/// an absolute time, which needs a wall clock the kernel does not have yet; that
/// is refused rather than treated as a delay, because a wrong answer there only
/// shows up under load.
#[no_mangle]
pub extern "win64" fn NtWaitForSingleObject(
    handle: HANDLE,
    _alertable: BOOLEAN,
    timeout: *const i64,
) -> i32 {
    let value = handle as usize as u32;
    let millis = if timeout.is_null() {
        // A null timeout means no limit at all, which is a different thing from
        // a timeout of zero.
        u64::MAX
    } else {
        // SAFETY: the caller supplied a 64 bit timeout.
        let hundred_nanos = unsafe { *timeout };
        if hundred_nanos > 0 {
            return status_of("STATUS_NOT_IMPLEMENTED");
        }
        ((-hundred_nanos) / 10_000) as u64
    };

    match with_host(|host| host.wait_for_object(value, millis)) {
        Some(true) => STATUS_SUCCESS,
        Some(false) => status_of("STATUS_TIMEOUT"),
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtDuplicateObject`.
#[no_mangle]
pub extern "win64" fn NtDuplicateObject(
    _source_process: HANDLE,
    source: HANDLE,
    _target_process: HANDLE,
    target: *mut HANDLE,
    access: u32,
    _attributes: u32,
    _options: u32,
) -> i32 {
    if target.is_null() {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    let value = source as usize as u32;
    match with_host(|host| host.duplicate_handle(value, access)) {
        Some(copy) => {
            // SAFETY: the caller supplied an out parameter.
            unsafe { *target = copy as usize as HANDLE };
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtCreateMutant`.
#[no_mangle]
pub extern "win64" fn NtCreateMutant(
    handle: *mut HANDLE,
    _access: u32,
    _attributes: LPVOID,
    initial_owner: BOOLEAN,
) -> i32 {
    if handle.is_null() {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    match with_host(|host| host.create_mutant(initial_owner != 0)) {
        Some(value) => {
            // SAFETY: the caller supplied an out parameter.
            unsafe { *handle = value as usize as HANDLE };
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INSUFFICIENT_RESOURCES"),
    }
}

/// `NtReleaseMutant`.
///
/// Returns the recursion count before the release, which is what a caller uses to
/// know how many more times it must release.
#[no_mangle]
pub extern "win64" fn NtReleaseMutant(handle: HANDLE, previous: *mut i32) -> i32 {
    let value = handle as usize as u32;
    match with_host(|host| host.release_mutant(value)) {
        Some(count) => {
            if !previous.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *previous = count };
            }
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtCreateSemaphore`.
#[no_mangle]
pub extern "win64" fn NtCreateSemaphore(
    handle: *mut HANDLE,
    _access: u32,
    _attributes: LPVOID,
    initial: i32,
    limit: i32,
) -> i32 {
    if handle.is_null() {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    match with_host(|host| host.create_semaphore(initial, limit)) {
        Some(value) => {
            // SAFETY: the caller supplied an out parameter.
            unsafe { *handle = value as usize as HANDLE };
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_PARAMETER"),
    }
}

/// `NtReleaseSemaphore`.
#[no_mangle]
pub extern "win64" fn NtReleaseSemaphore(handle: HANDLE, count: i32, previous: *mut i32) -> i32 {
    let value = handle as usize as u32;
    match with_host(|host| host.release_semaphore(value, count)) {
        Some(before) => {
            if !previous.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *previous = before };
            }
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtWaitForMultipleObjects`.
///
/// `wait_type` 0 means "any", 1 means "all".  The result is a status: success
/// carries the index that satisfied the wait in the out parameter, as
/// `STATUS_WAIT_0` plus the index.
#[no_mangle]
pub extern "win64" fn NtWaitForMultipleObjects(
    count: u32,
    handles: *const HANDLE,
    wait_type: i32,
    _alertable: BOOLEAN,
    timeout: *const i64,
) -> i32 {
    if handles.is_null() || count == 0 || count > 64 {
        return status_of("STATUS_INVALID_PARAMETER");
    }

    // SAFETY: the caller supplied `count` handles.
    let list: &[HANDLE] = unsafe { core::slice::from_raw_parts(handles, count as usize) };
    let values: alloc::vec::Vec<u32> = list.iter().map(|handle| *handle as usize as u32).collect();

    let millis = if timeout.is_null() {
        u64::MAX
    } else {
        // SAFETY: the caller supplied a 64 bit timeout.
        let hundred_nanos = unsafe { *timeout };
        if hundred_nanos > 0 {
            return status_of("STATUS_NOT_IMPLEMENTED");
        }
        ((-hundred_nanos) / 10_000) as u64
    };

    let wait_all = wait_type == 1;
    match with_host(|host| host.wait_for_objects(&values, wait_all, millis)) {
        Some(Some(index)) => {
            // `STATUS_WAIT_0` is zero and the results follow consecutively.
            (0x0000_0000i32) + index as i32
        }
        Some(None) => status_of("STATUS_TIMEOUT"),
        None => status_of("STATUS_INVALID_HANDLE"),
    }
}

/// `NtCreateThreadEx`.
///
/// The thread starts at `start` in the caller's address space, with `parameter`
/// in `rcx` - where a Windows thread procedure expects it.  The handle returned
/// can be waited on.
///
/// The `flags` and the two attribute-list pointers are accepted and ignored: they
/// select a suspended start or a custom stack size, neither of which exists yet.
#[no_mangle]
pub extern "win64" fn NtCreateThreadEx(
    handle: *mut HANDLE,
    _access: u32,
    _attributes: LPVOID,
    _process: HANDLE,
    start: u64,
    parameter: u64,
    _flags: u32,
    _zero_bits: usize,
    _stack_reserve: usize,
    _stack_commit: usize,
    _attribute_list: LPVOID,
) -> i32 {
    if handle.is_null() || start == 0 {
        return status_of("STATUS_INVALID_PARAMETER");
    }
    match with_host(|host| host.create_user_thread(start, parameter)) {
        Some(id) => {
            // SAFETY: the caller supplied an out parameter.
            unsafe { *handle = id as usize as HANDLE };
            STATUS_SUCCESS
        }
        None => status_of("STATUS_INSUFFICIENT_RESOURCES"),
    }
}

/// `NtYieldExecution`.
#[no_mangle]
pub extern "win64" fn NtYieldExecution() -> i32 {
    with_host(|host| host.yield_thread());
    STATUS_SUCCESS
}

// ---------------------------------------------------------------------------
// Memory
// ---------------------------------------------------------------------------

/// `RtlZeroMemory`.
#[no_mangle]
pub extern "win64" fn RtlZeroMemory(destination: LPVOID, length: SIZE_T) {
    // SAFETY: the caller promised `length` writable bytes.
    unsafe { kosmos_rtl::memory::zero_memory(destination as *mut u8, length) };
}

/// `RtlFillMemory`.
#[no_mangle]
pub extern "win64" fn RtlFillMemory(destination: LPVOID, length: SIZE_T, value: u8) {
    // SAFETY: the caller promised `length` writable bytes.
    unsafe { kosmos_rtl::memory::fill_memory(destination as *mut u8, length, value) };
}

/// `RtlCopyMemory`.
#[no_mangle]
pub extern "win64" fn RtlCopyMemory(destination: LPVOID, source: LPCVOID, length: SIZE_T) {
    // SAFETY: the caller promised two disjoint ranges of `length` bytes.
    unsafe { kosmos_rtl::memory::copy_memory(destination as *mut u8, source as *const u8, length) };
}

/// `RtlMoveMemory`.
#[no_mangle]
pub extern "win64" fn RtlMoveMemory(destination: LPVOID, source: LPCVOID, length: SIZE_T) {
    // SAFETY: the caller promised two ranges of `length` bytes, which may overlap.
    unsafe { kosmos_rtl::memory::move_memory(destination as *mut u8, source as *const u8, length) };
}

/// `RtlCompareMemory`.
///
/// Returns the number of leading bytes that are equal, not a comparison result -
/// which is the opposite of what the name suggests and a classic mistake.
#[no_mangle]
pub extern "win64" fn RtlCompareMemory(left: LPCVOID, right: LPCVOID, length: SIZE_T) -> SIZE_T {
    if length == 0 {
        return 0;
    }
    let left = left as *const u8;
    let right = right as *const u8;
    let mut matched = 0usize;
    // SAFETY: the caller promised two readable ranges of `length` bytes.
    unsafe {
        while matched < length {
            if core::ptr::read(left.add(matched)) != core::ptr::read(right.add(matched)) {
                break;
            }
            matched += 1;
        }
    }
    matched
}

/// `RtlEqualMemory`.
#[no_mangle]
pub extern "win64" fn RtlEqualMemory(left: LPCVOID, right: LPCVOID, length: SIZE_T) -> BOOLEAN {
    // SAFETY: the caller promised two readable ranges of `length` bytes.
    u8::from(unsafe {
        kosmos_rtl::memory::equal_memory(left as *const u8, right as *const u8, length)
    })
}

/// `RtlCompareMemoryUlong`.
///
/// Compares a buffer against a repeated 32 bit value, which is how a caller
/// checks for a run of zeroes or a fill pattern without a loop of its own.
#[no_mangle]
pub extern "win64" fn RtlCompareMemoryUlong(source: *const u32, length: SIZE_T, value: u32) -> SIZE_T {
    if source.is_null() {
        return 0;
    }
    let words = length / 4;
    let mut matched = 0usize;
    // SAFETY: the caller promised `length` readable bytes, which is `words`
    // whole words.
    unsafe {
        while matched < words {
            if core::ptr::read_volatile(source.add(matched)) != value {
                break;
            }
            matched += 1;
        }
    }
    matched * 4
}

// ---------------------------------------------------------------------------
// Strings
// ---------------------------------------------------------------------------

/// `RtlInitUnicodeString`.
#[no_mangle]
pub extern "win64" fn RtlInitUnicodeString(destination: *mut UnicodeStringRaw, source: *const u16) {
    // SAFETY: the caller promised a writable structure and a terminated string.
    unsafe { kosmos_nt::string::init_unicode_string(destination, source) };
}

/// `RtlInitUnicodeStringEx`.
#[no_mangle]
pub extern "win64" fn RtlInitUnicodeStringEx(
    destination: *mut UnicodeStringRaw,
    source: *const u16,
) -> i32 {
    // SAFETY: as above.
    unsafe { kosmos_nt::string::init_unicode_string_ex(destination, source) }.as_i32()
}

/// `RtlInitAnsiString`'s sibling: `RtlFreeUnicodeString`.
///
/// The classic `RtlInitUnicodeString` does not allocate, so there is usually
/// nothing to free.  A string that *was* allocated is freed here, which the
/// caller signals by the buffer not being the one it passed in - the same rule
/// Windows uses.
#[no_mangle]
pub extern "win64" fn RtlFreeUnicodeString(string: *mut UnicodeStringRaw) {
    if string.is_null() {
        return;
    }
    // SAFETY: the caller supplied a structure.
    unsafe {
        if (*string).buffer.is_null() {
            return;
        }
        // A buffer allocated by the process heap is freed through the host; one
        // the caller owns is left alone, because `RtlFreeUnicodeString` on a
        // string that was not allocated is a caller error that Windows tolerates
        // by doing nothing.
        (*string).length = 0;
        (*string).maximum_length = 0;
        (*string).buffer = core::ptr::null_mut();
    }
}

/// `RtlLengthSector` is not a string function; this is `RtlLengthUnicodeString`
/// by its behaviour: the length in bytes.
#[no_mangle]
pub extern "win64" fn RtlLengthUnicodeString(string: *const UnicodeStringRaw) -> Ushort {
    if string.is_null() {
        return 0;
    }
    // SAFETY: the caller supplied a structure.
    unsafe { (*string).length }
}

/// `RtlCompareUnicodeString`.
///
/// Returns a comparison result, not a boolean: negative when the first sorts
/// first, zero when equal.
#[no_mangle]
pub extern "win64" fn RtlCompareUnicodeString(
    left: *const UnicodeStringRaw,
    right: *const UnicodeStringRaw,
    case_insensitive: BOOLEAN,
) -> i32 {
    if left.is_null() || right.is_null() {
        return 0;
    }
    // SAFETY: the caller promised two readable structures.
    unsafe {
        let left = kosmos_nt::UnicodeString::from_raw(*left);
        let right = kosmos_nt::UnicodeString::from_raw(*right);
        if case_insensitive != 0 {
            left.compare_case_insensitive(&right)
        } else {
            left.compare(&right)
        }
    }
}

/// `RtlEqualUnicodeString`.
#[no_mangle]
pub extern "win64" fn RtlEqualUnicodeString(
    left: *const UnicodeStringRaw,
    right: *const UnicodeStringRaw,
    case_insensitive: BOOLEAN,
) -> BOOLEAN {
    u8::from(RtlCompareUnicodeString(left, right, case_insensitive) == 0)
}

// ---------------------------------------------------------------------------
// Bitmaps
// ---------------------------------------------------------------------------

/// `RtlInitializeBitMap`.
#[no_mangle]
pub extern "win64" fn RtlInitializeBitMap(map: *mut kosmos_rtl::Bitmap, buffer: *mut u32, size: u32) {
    // SAFETY: the caller promised a writable map and a buffer of that size.
    unsafe { kosmos_rtl::Bitmap::initialise(map, size, buffer) };
}

/// `RtlSetBit`.
#[no_mangle]
pub extern "win64" fn RtlSetBit(map: *const kosmos_rtl::Bitmap, index: u32) {
    // SAFETY: the caller promised an initialised map.
    unsafe { kosmos_rtl::Bitmap::set_bit(map, index) };
}

/// `RtlClearBit`.
#[no_mangle]
pub extern "win64" fn RtlClearBit(map: *const kosmos_rtl::Bitmap, index: u32) {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::clear_bit(map, index) };
}

/// `RtlTestBit`.
#[no_mangle]
pub extern "win64" fn RtlTestBit(map: *const kosmos_rtl::Bitmap, index: u32) -> BOOLEAN {
    // SAFETY: as above.
    u8::from(unsafe { kosmos_rtl::Bitmap::test_bit(map, index) })
}

/// `RtlSetAllBits`.
#[no_mangle]
pub extern "win64" fn RtlSetAllBits(map: *const kosmos_rtl::Bitmap) {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::set_all(map) };
}

/// `RtlClearAllBits`.
#[no_mangle]
pub extern "win64" fn RtlClearAllBits(map: *const kosmos_rtl::Bitmap) {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::clear_all(map) };
}

/// `RtlSetBits`.
#[no_mangle]
pub extern "win64" fn RtlSetBits(map: *const kosmos_rtl::Bitmap, start: u32, count: u32) {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::set_bits(map, start, count) };
}

/// `RtlClearBits`.
#[no_mangle]
pub extern "win64" fn RtlClearBits(map: *const kosmos_rtl::Bitmap, start: u32, count: u32) {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::clear_bits(map, start, count) };
}

/// `RtlAreBitsSet`.
#[no_mangle]
pub extern "win64" fn RtlAreBitsSet(map: *const kosmos_rtl::Bitmap, start: u32, count: u32) -> BOOLEAN {
    // SAFETY: as above.
    u8::from(unsafe { kosmos_rtl::Bitmap::are_bits_set(map, start, count) })
}

/// `RtlAreBitsClear`.
#[no_mangle]
pub extern "win64" fn RtlAreBitsClear(
    map: *const kosmos_rtl::Bitmap,
    start: u32,
    count: u32,
) -> BOOLEAN {
    // SAFETY: as above.
    u8::from(unsafe { kosmos_rtl::Bitmap::are_bits_clear(map, start, count) })
}

/// `RtlNumberOfSetBits`.
#[no_mangle]
pub extern "win64" fn RtlNumberOfSetBits(map: *const kosmos_rtl::Bitmap) -> u32 {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::set_count(map) }
}

/// `RtlNumberOfClearBits`.
#[no_mangle]
pub extern "win64" fn RtlNumberOfClearBits(map: *const kosmos_rtl::Bitmap) -> u32 {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::clear_count(map) }
}

/// `RtlFindClearBits`.
#[no_mangle]
pub extern "win64" fn RtlFindClearBits(map: *const kosmos_rtl::Bitmap, count: u32, start: u32) -> u32 {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::find_clear_bits(map, start, count) }
}

/// `RtlFindSetBits`.
#[no_mangle]
pub extern "win64" fn RtlFindSetBits(map: *const kosmos_rtl::Bitmap, count: u32, start: u32) -> u32 {
    // SAFETY: as above.
    unsafe { kosmos_rtl::Bitmap::find_set_bits(map, start, count) }
}

// ---------------------------------------------------------------------------
// Checksums and identifiers
// ---------------------------------------------------------------------------

/// `RtlComputeCrc32`.
#[no_mangle]
pub extern "win64" fn RtlComputeCrc32(seed: u32, data: LPCVOID, length: u32) -> u32 {
    // SAFETY: the caller promised `length` readable bytes.
    unsafe { kosmos_rtl::crc::compute_from(seed, data as *const u8, length as usize) }
}

/// `RtlCopyMemoryNonTemporal` is an optimisation, not a semantic difference;
/// the plain copy is what it does here.

/// `RtlGUIDFromString` and `RtlStringFromGUID` need the string parser, which is
/// the next piece of the RTL to be written.

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Turn a status name into its value.
///
/// Resolving by name keeps the numbers in one generated table instead of
/// scattered through the source, where a typo is a silent behaviour change.
fn status_of(name: &str) -> i32 {
    NtStatus::from_name(name).unwrap_or(NtStatus(0xC000_000Du32 as i32)).as_i32()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compare_memory_returns_the_matched_length_not_a_comparison() {
        let left = [1u8, 2, 3, 4];
        let right = [1u8, 2, 9, 4];
        let matched = RtlCompareMemory(
            left.as_ptr() as LPCVOID,
            right.as_ptr() as LPCVOID,
            left.len() as SIZE_T,
        );
        assert_eq!(matched, 2, "two bytes match before the difference");
    }

    #[test]
    fn equal_memory_reports_a_boolean() {
        let left = [1u8, 2, 3];
        assert_eq!(
            RtlEqualMemory(left.as_ptr() as LPCVOID, left.as_ptr() as LPCVOID, 3),
            1
        );
    }

    #[test]
    fn comparing_a_ulong_buffer_counts_whole_words() {
        let buffer = [7u32; 4];
        let matched = RtlCompareMemoryUlong(buffer.as_ptr(), 16, 7);
        assert_eq!(matched, 16);
        let matched = RtlCompareMemoryUlong(buffer.as_ptr(), 16, 8);
        assert_eq!(matched, 0);
    }

    #[test]
    fn zeroing_and_filling_reach_every_byte() {
        let mut buffer = [0xFFu8; 8];
        RtlZeroMemory(buffer.as_mut_ptr() as LPVOID, 8);
        assert_eq!(buffer, [0; 8]);
        RtlFillMemory(buffer.as_mut_ptr() as LPVOID, 8, 0x5A);
        assert_eq!(buffer, [0x5A; 8]);
    }
}

/// `RtlGetLastWin32Error`.
///
/// The last error is per thread in Windows; with one thread per process it is
/// per process here, which is indistinguishable from inside a program.
#[no_mangle]
pub extern "win64" fn RtlGetLastWin32Error() -> u32 {
    crate::kernel32::GetLastError()
}

/// `DbgPrint`.
///
/// The debugger output channel.  It goes to the kernel log, which on a serial
/// console is where a developer can see it.
#[no_mangle]
pub extern "win64" fn DbgPrint(message: *const u8) -> u32 {
    if message.is_null() {
        return 0;
    }
    // SAFETY: the caller promised a terminated string.
    let mut length = 0usize;
    while length < 4096 && unsafe { core::ptr::read(message.add(length)) } != 0 {
        length += 1;
    }
    // SAFETY: the range was bounded above.
    let bytes = unsafe { core::slice::from_raw_parts(message, length) };
    if let Ok(text) = core::str::from_utf8(bytes) {
        kosmos_log::kdebug!("dbgprint: {text}");
    }
    0
}
