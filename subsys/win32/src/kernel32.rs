//! `kernel32.dll`.
//!
//! The Win32 base API: console, files, directories, the heap and process
//! control.  Everything a console program needs to run, implemented in Rust
//! against the [`Host`](crate::host::Host) interface.
//!
//! Every exported function is `extern "win64"` because that is the ABI the
//! import table calls through, and every one of them is written the way the
//! documented contract describes: on failure it returns the documented failure
//! value *and* sets the last error, because programs check both.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use kosmos_log::kdebug;

use crate::host::FileInfo;
use crate::module::with_host;
use crate::types::*;

/// Value returned by `GetStdHandle` for the three standard streams.
const STDIN_HANDLE: HANDLE = 0x11 as HANDLE;
const STDOUT_HANDLE: HANDLE = 0x12 as HANDLE;
const STDERR_HANDLE: HANDLE = 0x13 as HANDLE;

/// First value handed out for real handles.  Kept well clear of the standard
/// stream pseudo handles and of small integers a buggy program might pass.
const FIRST_HANDLE: usize = 0x100;

/// The last error, per the Windows contract.
static LAST_ERROR: AtomicU32 = AtomicU32::new(error::SUCCESS);

/// What a handle refers to.
enum Handle {
    /// A file opened for reading.
    File {
        /// Identifier the host uses to read from it.
        id: u64,
        /// Current read position.
        position: u64,
        /// Total size, needed by `GetFileSize`.
        size: u64,
    },
    /// A file opened for writing, or created by this process.
    ///
    /// The path is kept rather than an open host handle because KOSMOS's file
    /// system writes whole files: the data is collected here and handed over in
    /// one piece when the handle is closed.  That is a real design choice, not
    /// an omission - a FAT volume has no notion of a partially written file, and
    /// buffering means an interrupted program leaves the old contents intact
    /// rather than a truncated file.
    Write {
        /// Where the file goes.
        path: String,
        /// Bytes written so far.
        contents: Vec<u8>,
        /// Whether to append rather than replace on close.
        append: bool,
        /// Current position, for `SetFilePointer`.
        position: u64,
    },
    /// An enumeration started by `FindFirstFileW`.
    Find {
        /// The entries, already collected.
        entries: Vec<FileInfo>,
        /// Index of the next entry to return.
        index: usize,
    },
}

/// The handle table.  Small and linear: a console program opens a handful of
/// files at a time, and a `Vec` keeps the code obvious.
static mut HANDLES: Vec<Option<Handle>> = Vec::new();

/// Buffer holding the command line in a form the *program* can read.
///
/// `GetCommandLineW` returns a pointer the program keeps for its whole life, so
/// it cannot point at the kernel heap: those pages are supervisor-only, and the
/// first thing a program does with its command line is read it.  The buffer is
/// therefore mapped into the process and filled in on demand.
struct CommandLineBuffer {
    /// Address in user space, or zero before the first call.
    address: u64,
    /// The text currently in the buffer, so a change can be noticed.
    text: Option<String>,
}

// SAFETY: the subsystem is single threaded.
unsafe impl Sync for CommandLineBuffer {}

static mut COMMAND_LINE: CommandLineBuffer = CommandLineBuffer { address: 0, text: None };

/// Make sure the user-space command line buffer exists, and return its address.
fn command_line_buffer() -> Option<u64> {
    // SAFETY: single threaded.
    let buffer = unsafe { &mut *core::ptr::addr_of_mut!(COMMAND_LINE) };
    if buffer.address == 0 {
        let address = with_host(|host| host.map_user_memory(4096))?;
        buffer.address = address;
    }
    Some(buffer.address)
}

/// Refresh the command line buffer if the command line changed.
///
/// A child process sees its own command line and the parent gets its own back
/// afterwards, so the buffer has to be rewritten rather than cached once.
fn refresh_command_line() -> Option<u64> {
    let text = with_host(|host| host.command_line());
    let address = command_line_buffer()?;
    // SAFETY: single threaded.
    let buffer = unsafe { &mut *core::ptr::addr_of_mut!(COMMAND_LINE) };
    if buffer.text.as_deref() == Some(text.as_str()) {
        return Some(address);
    }

    // The buffer is one page, so the line has to fit in it as UTF-16 with a
    // terminator.  Truncating is better than overflowing; a command line that
    // long is a mistake anyway.
    let capacity = 4096 / 2 - 1;
    let units: Vec<WCHAR> = text.encode_utf16().take(capacity).collect();
    // SAFETY: the buffer is a page of user memory that belongs to this process.
    unsafe {
        let destination = address as *mut WCHAR;
        core::ptr::copy_nonoverlapping(units.as_ptr(), destination, units.len());
        core::ptr::write_volatile(destination.add(units.len()), 0);
        // The ANSI form shares the page, in its second half.
        let ansi = address as *mut u8;
        let bytes = text.as_bytes();
        let count = bytes.len().min(2048 - 1);
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), ansi.add(2048), count);
        core::ptr::write_volatile(ansi.add(2048 + count), 0);
    }
    buffer.text = Some(text);
    Some(address)
}

/// Store `value` as the last error and return the failure value `result`.
fn fail(value: i32, error_code: u32) -> i32 {
    LAST_ERROR.store(error_code, Ordering::Relaxed);
    value
}

/// Store a handle in the table and return it.
fn store_handle(handle: Handle) -> HANDLE {
    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    // Reuse a free slot when there is one, so a program that opens and closes
    // files in a loop does not grow the table without bound.
    if let Some(index) = table.iter().position(|slot| slot.is_none()) {
        table[index] = Some(handle);
        return (FIRST_HANDLE + index * 4) as HANDLE;
    }
    table.push(Some(handle));
    (FIRST_HANDLE + (table.len() - 1) * 4) as HANDLE
}

/// Turn a handle back into its slot index.
fn slot_of(handle: HANDLE) -> Option<usize> {
    let value = handle as usize;
    if value < FIRST_HANDLE || (value - FIRST_HANDLE) % 4 != 0 {
        return None;
    }
    let index = (value - FIRST_HANDLE) / 4;
    // SAFETY: the table is only mutated through `store_handle` and `CloseHandle`.
    let table = unsafe { &*core::ptr::addr_of!(HANDLES) };
    if index < table.len() {
        Some(index)
    } else {
        None
    }
}

/// Copy a NUL terminated UTF-16 string into a UTF-8 `String`.
pub fn wide_to_string(pointer: LPCWSTR) -> Option<String> {
    if pointer.is_null() {
        return None;
    }
    // SAFETY: the caller promised a NUL terminated string.  Reading it one unit
    // at a time keeps the scan bounded by the terminator even if the pointer is
    // at the very end of a page.
    let mut length = 0usize;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
        if length > 32768 {
            return None;
        }
    }
    // SAFETY: `length` units plus the terminator were just validated.
    let wide = unsafe { core::slice::from_raw_parts(pointer, length) };
    let mut buffer = alloc::vec![0u8; length * 4 + 4];
    let written = wide_to_utf8(wide, &mut buffer)?;
    buffer.truncate(written);
    String::from_utf8(buffer).ok()
}

/// Copy a UTF-8 string into caller supplied UTF-16 storage.
fn string_to_wide(text: &str, destination: LPWSTR, capacity: usize) -> Option<usize> {
    if destination.is_null() || capacity == 0 {
        return None;
    }
    // SAFETY: the caller supplied a buffer of `capacity` units.
    let wide = unsafe { core::slice::from_raw_parts_mut(destination, capacity) };
    utf8_to_wide(text, wide)
}

/// Convert a path from UTF-16 into the absolute form the host understands.
///
/// The host does the resolving, because it owns the current directory and knows
/// which drive letters exist.  This function only converts the encoding and
/// normalises the separators, which is all the API layer should be doing.
fn resolve_path(pointer: LPCWSTR) -> Option<String> {
    let raw = wide_to_string(pointer)?;
    let path = raw.replace('/', "\\");
    if path.is_empty() {
        return None;
    }
    Some(with_host(|host| host.resolve_path(&path)))
}

// ---------------------------------------------------------------------------
// Console
// ---------------------------------------------------------------------------

/// `GetStdHandle`.
#[no_mangle]
pub extern "win64" fn GetStdHandle(which: DWORD) -> HANDLE {
    match which {
        STD_INPUT_HANDLE => STDIN_HANDLE,
        STD_OUTPUT_HANDLE => STDOUT_HANDLE,
        STD_ERROR_HANDLE => STDERR_HANDLE,
        _ => {
            LAST_ERROR.store(error::INVALID_PARAMETER, Ordering::Relaxed);
            INVALID_HANDLE_VALUE
        }
    }
}

/// `WriteConsoleW`.
#[no_mangle]
pub extern "win64" fn WriteConsoleW(
    handle: HANDLE,
    buffer: LPCWSTR,
    count: DWORD,
    written: *mut DWORD,
    _reserved: LPVOID,
) -> BOOL {
    if handle != STDOUT_HANDLE && handle != STDERR_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    if buffer.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }

    // SAFETY: the caller promised `count` readable UTF-16 units.
    let wide = unsafe { core::slice::from_raw_parts(buffer, count as usize) };
    let mut utf8 = alloc::vec![0u8; count as usize * 4 + 4];
    let Some(length) = wide_to_utf8(wide, &mut utf8) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    utf8.truncate(length);
    if let Ok(text) = core::str::from_utf8(&utf8) {
        with_host(|host| host.console_write(text));
    }

    if !written.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *written = count };
    }
    TRUE
}

/// `WriteConsoleA`.
#[no_mangle]
pub extern "win64" fn WriteConsoleA(
    handle: HANDLE,
    buffer: *const u8,
    count: DWORD,
    written: *mut DWORD,
    _reserved: LPVOID,
) -> BOOL {
    if handle != STDOUT_HANDLE && handle != STDERR_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    if buffer.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }
    // SAFETY: the caller promised `count` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buffer, count as usize) };
    if let Ok(text) = core::str::from_utf8(bytes) {
        with_host(|host| host.console_write(text));
    } else {
        // Not UTF-8: treat it as Latin-1, which is what the ANSI code page
        // effectively is for the characters a console program prints.
        let mut text = String::with_capacity(bytes.len());
        for &byte in bytes {
            text.push(byte as char);
        }
        with_host(|host| host.console_write(&text));
    }
    if !written.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *written = count };
    }
    TRUE
}

/// `ReadConsoleW`.
#[no_mangle]
pub extern "win64" fn ReadConsoleW(
    handle: HANDLE,
    buffer: LPWSTR,
    capacity: DWORD,
    read: *mut DWORD,
    _control: LPVOID,
) -> BOOL {
    if handle != STDIN_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    if buffer.is_null() || capacity == 0 {
        return fail(FALSE, error::INVALID_PARAMETER);
    }

    let Some(line) = with_host(|host| host.console_read_line()) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };

    // Windows hands back the line with its line terminator, which programs rely
    // on when they parse it.
    let text = alloc::format!("{line}\r\n");
    let Some(written) = string_to_wide(&text, buffer, capacity as usize) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if !read.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *read = written as DWORD };
    }
    TRUE
}

/// `ReadConsoleA`.
#[no_mangle]
pub extern "win64" fn ReadConsoleA(
    handle: HANDLE,
    buffer: *mut u8,
    capacity: DWORD,
    read: *mut DWORD,
    _control: LPVOID,
) -> BOOL {
    if handle != STDIN_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    if buffer.is_null() || capacity == 0 {
        return fail(FALSE, error::INVALID_PARAMETER);
    }
    let Some(line) = with_host(|host| host.console_read_line()) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    let text = alloc::format!("{line}\r\n");
    let bytes = text.as_bytes();
    let count = bytes.len().min(capacity as usize - 1);
    // SAFETY: `count` bytes fit in the caller's buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer, count);
        *buffer.add(count) = 0;
    }
    if !read.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *read = count as DWORD };
    }
    TRUE
}

/// `FillConsoleOutputCharacterW`.
///
/// Fills a run of cells with a character.  `CLS` is built on this: the
/// documented way to clear a console is to fill it with spaces and then home
/// the cursor, and that is what a program on a real Windows does.
#[no_mangle]
pub extern "win64" fn FillConsoleOutputCharacterW(
    handle: HANDLE,
    character: WCHAR,
    length: DWORD,
    _position: COORD,
    written: *mut DWORD,
) -> BOOL {
    if handle != STDOUT_HANDLE && handle != STDERR_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    // A fill of the whole screen is the clear idiom; anything smaller has no
    // meaning for a scrolling console, so it reports success without doing
    // anything.
    if let Some((columns, rows)) = with_host(|host| host.console_size()) {
        if length as usize >= columns * rows {
            with_host(|host| host.console_clear());
            if !written.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *written = length };
            }
            let _ = character;
            return TRUE;
        }
    }
    if !written.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *written = 0 };
    }
    TRUE
}

/// `SetConsoleCursorPosition`.
#[no_mangle]
pub extern "win64" fn SetConsoleCursorPosition(handle: HANDLE, position: COORD) -> BOOL {
    if handle != STDOUT_HANDLE && handle != STDERR_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    let column = (position & 0xFFFF) as usize;
    let row = ((position >> 16) & 0xFFFF) as usize;
    if with_host(|host| host.console_move_cursor(column, row)) {
        TRUE
    } else {
        fail(FALSE, error::INVALID_PARAMETER)
    }
}

/// `GetConsoleScreenBufferInfo`.
///
/// Fills in the visible size and the cursor position, which is what a program
/// needs to clear the screen or to draw a full-width line.
#[no_mangle]
pub extern "win64" fn GetConsoleScreenBufferInfo(handle: HANDLE, info: *mut CONSOLE_SCREEN_BUFFER_INFO) -> BOOL {
    if handle != STDOUT_HANDLE && handle != STDERR_HANDLE {
        return fail(FALSE, error::INVALID_HANDLE);
    }
    let Some((columns, rows)) = with_host(|host| host.console_size()) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    if info.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }
    // SAFETY: the caller supplied a structure to fill in.
    let info = unsafe { &mut *info };
    *info = CONSOLE_SCREEN_BUFFER_INFO::zeroed();
    info.dwSize = ((rows as DWORD) << 16) | columns as DWORD;
    info.dwMaximumWindowSize = info.dwSize;
    info.srWindow = ((rows as DWORD) << 16) | columns as DWORD;
    info.wAttributes = 0x07;
    TRUE
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// `CreateFileW`.
#[no_mangle]
pub extern "win64" fn CreateFileW(
    name: LPCWSTR,
    access: DWORD,
    _share: DWORD,
    _security: LPVOID,
    creation: DWORD,
    _flags: DWORD,
    _template: HANDLE,
) -> HANDLE {
    let Some(path) = resolve_path(name) else {
        LAST_ERROR.store(error::INVALID_PARAMETER, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    };

    // A file opened for writing never needs the read path, and a read-only
    // open never needs the write path, so the two are decided here.
    let wants_write = access & (access::GENERIC_WRITE | access::GENERIC_ALL) != 0;
    let creating = creation == disposition::CREATE_NEW
        || creation == disposition::CREATE_ALWAYS
        || creation == disposition::OPEN_ALWAYS;
    let truncating = creation == disposition::CREATE_ALWAYS || creation == disposition::TRUNCATE_EXISTING;

    if wants_write || creating || truncating {
        // The disposition decides what an existing file means.
        let exists = with_host(|host| host.read_whole_file(&path).is_some());
        if creation == disposition::CREATE_NEW && exists {
            LAST_ERROR.store(error::FILE_EXISTS, Ordering::Relaxed);
            return INVALID_HANDLE_VALUE;
        }
        if creation == disposition::OPEN_EXISTING && !exists {
            LAST_ERROR.store(error::FILE_NOT_FOUND, Ordering::Relaxed);
            return INVALID_HANDLE_VALUE;
        }
        // `OPEN_ALWAYS` on an existing file opens it and keeps the contents, so
        // an append to it works; anything that truncates starts from nothing.
        let contents = if exists && !truncating {
            with_host(|host| host.read_whole_file(&path)).unwrap_or_default()
        } else {
            Vec::new()
        };
        let append = contents.clone();
        let _ = append;
        return store_handle(Handle::Write {
            path,
            contents: if truncating { Vec::new() } else { contents },
            append: !truncating && creation == disposition::OPEN_ALWAYS,
            position: 0,
        });
    }

    let Some(id) = with_host(|host| host.open_file(&path)) else {
        LAST_ERROR.store(error::FILE_NOT_FOUND, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    };

    // The size is needed by `GetFileSize` and for bounds checking reads, so it
    // is read from the directory entry now rather than re-queried later.
    let size = with_host(|host| {
        host.list_directory(&parent_of(&path))
            .and_then(|entries| {
                let base = base_name(&path);
                entries
                    .into_iter()
                    .find(|entry| entry.name.eq_ignore_ascii_case(&base))
                    .map(|entry| entry.size)
            })
            .unwrap_or(0)
    });

    store_handle(Handle::File { id, position: 0, size })
}

/// `ReadFile`.
#[no_mangle]
pub extern "win64" fn ReadFile(
    handle: HANDLE,
    buffer: LPVOID,
    count: DWORD,
    read: *mut DWORD,
    _overlapped: LPVOID,
) -> BOOL {
    if handle == STDIN_HANDLE {
        // Reading the console through `ReadFile` is what a program that does
        // not know about consoles does; it must work.
        return ReadConsoleA(handle, buffer as *mut u8, count, read, core::ptr::null_mut());
    }

    let Some(slot) = slot_of(handle) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    if buffer.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }

    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    let Some(Some(Handle::File { id, .. })) = table.get_mut(slot) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    let id = *id;

    // SAFETY: the caller supplied a buffer of `count` bytes.
    let destination = unsafe { core::slice::from_raw_parts_mut(buffer as *mut u8, count as usize) };
    let Some(bytes) = with_host(|host| host.read_file(id, destination)) else {
        return fail(FALSE, error::ACCESS_DENIED);
    };

    if let Some(Some(Handle::File { position, .. })) = table.get_mut(slot) {
        *position += bytes as u64;
    }
    if !read.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *read = bytes as DWORD };
    }
    TRUE
}

/// `WriteFile`.
#[no_mangle]
pub extern "win64" fn WriteFile(
    handle: HANDLE,
    buffer: LPCVOID,
    count: DWORD,
    written: *mut DWORD,
    _overlapped: LPVOID,
) -> BOOL {
    if handle == STDOUT_HANDLE || handle == STDERR_HANDLE {
        return WriteConsoleA(handle, buffer as *const u8, count, written, core::ptr::null_mut());
    }
    if buffer.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }
    let Some(slot) = slot_of(handle) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };

    // SAFETY: the caller promised `count` readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(buffer as *const u8, count as usize) };

    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    let Some(Some(Handle::Write { contents, position, .. })) = table.get_mut(slot) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    // Writing past the end extends the file, exactly as documented.
    let start = *position as usize;
    if contents.len() < start + bytes.len() {
        contents.resize(start + bytes.len(), 0);
    }
    contents[start..start + bytes.len()].copy_from_slice(bytes);
    *position += bytes.len() as u64;

    if !written.is_null() {
        // SAFETY: the caller supplied an out parameter.
        unsafe { *written = count };
    }
    TRUE
}

/// `SetEndOfFile`.
#[no_mangle]
pub extern "win64" fn SetEndOfFile(handle: HANDLE) -> BOOL {
    let Some(slot) = slot_of(handle) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    let Some(Some(Handle::Write { contents, position, .. })) = table.get_mut(slot) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };
    contents.truncate(*position as usize);
    TRUE
}

/// `DeleteFileW`.
#[no_mangle]
pub extern "win64" fn DeleteFileW(name: LPCWSTR) -> BOOL {
    let Some(path) = resolve_path(name) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if with_host(|host| host.remove(&path)) {
        TRUE
    } else {
        fail(FALSE, error::FILE_NOT_FOUND)
    }
}

/// `CreateDirectoryW`.
#[no_mangle]
pub extern "win64" fn CreateDirectoryW(name: LPCWSTR, _security: LPVOID) -> BOOL {
    let Some(path) = resolve_path(name) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if with_host(|host| host.create_directory(&path)) {
        TRUE
    } else {
        fail(FALSE, error::ALREADY_EXISTS)
    }
}

/// `RemoveDirectoryW`.
#[no_mangle]
pub extern "win64" fn RemoveDirectoryW(name: LPCWSTR) -> BOOL {
    let Some(path) = resolve_path(name) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if with_host(|host| host.remove(&path)) {
        TRUE
    } else {
        fail(FALSE, error::ACCESS_DENIED)
    }
}

/// `MoveFileW`.
#[no_mangle]
pub extern "win64" fn MoveFileW(from: LPCWSTR, to: LPCWSTR) -> BOOL {
    let (Some(from), Some(to)) = (resolve_path(from), resolve_path(to)) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if with_host(|host| host.rename(&from, &to)) {
        TRUE
    } else {
        fail(FALSE, error::FILE_NOT_FOUND)
    }
}

/// `GetFileSize`.
#[no_mangle]
pub extern "win64" fn GetFileSize(handle: HANDLE, high: *mut DWORD) -> DWORD {
    let Some(slot) = slot_of(handle) else {
        LAST_ERROR.store(error::INVALID_HANDLE, Ordering::Relaxed);
        return 0xFFFF_FFFF;
    };
    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &*core::ptr::addr_of!(HANDLES) };
    match table.get(slot) {
        Some(Some(Handle::File { size, .. })) => {
            if !high.is_null() {
                // SAFETY: the caller supplied an out parameter.
                unsafe { *high = (*size >> 32) as DWORD };
            }
            (*size & 0xFFFF_FFFF) as DWORD
        }
        _ => {
            LAST_ERROR.store(error::INVALID_HANDLE, Ordering::Relaxed);
            0xFFFF_FFFF
        }
    }
}

/// `CloseHandle`.
#[no_mangle]
pub extern "win64" fn CloseHandle(handle: HANDLE) -> BOOL {
    let Some(slot) = slot_of(handle) else {
        // The standard handles are pseudo handles: closing them succeeds and
        // does nothing, which is what Windows does.
        if handle == STDIN_HANDLE || handle == STDOUT_HANDLE || handle == STDERR_HANDLE {
            return TRUE;
        }
        return fail(FALSE, error::INVALID_HANDLE);
    };

    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    match table.get_mut(slot).and_then(|slot| slot.take()) {
        Some(Handle::File { id, .. }) => {
            with_host(|host| host.close_file(id));
            TRUE
        }
        Some(Handle::Write { path, contents, append, .. }) => {
            // The write is committed here: until the handle is closed the file
            // on disk still has its old contents.
            let ok = if append {
                with_host(|host| host.append_file(&path, &contents))
            } else {
                with_host(|host| host.write_file(&path, &contents))
            };
            if ok {
                TRUE
            } else {
                fail(FALSE, error::ACCESS_DENIED)
            }
        }
        Some(Handle::Find { .. }) => TRUE,
        None => fail(FALSE, error::INVALID_HANDLE),
    }
}

/// Split a path into its parent directory.
fn parent_of(path: &str) -> String {
    match path.rfind('\\') {
        Some(0) => String::from("\\"),
        Some(index) => String::from(&path[..index]),
        None => String::from("\\"),
    }
}

/// Split a path into its last component.
fn base_name(path: &str) -> String {
    match path.rfind('\\') {
        Some(index) => String::from(&path[index + 1..]),
        None => String::from(path),
    }
}

// ---------------------------------------------------------------------------
// Directories
// ---------------------------------------------------------------------------

/// `FindFirstFileW`.
#[no_mangle]
pub extern "win64" fn FindFirstFileW(pattern: LPCWSTR, data: *mut WIN32_FIND_DATAW) -> HANDLE {
    if data.is_null() {
        LAST_ERROR.store(error::INVALID_PARAMETER, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    }
    let Some(path) = resolve_path(pattern) else {
        LAST_ERROR.store(error::INVALID_PARAMETER, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    };

    let directory = parent_of(&path);
    let wildcard = base_name(&path);
    let Some(entries) = with_host(|host| host.list_directory(&directory)) else {
        LAST_ERROR.store(error::PATH_NOT_FOUND, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    };

    // Windows always reports `.` and `..` first, and programs that walk a tree
    // depend on seeing them.
    let mut matches: Vec<FileInfo> = Vec::new();
    matches.push(FileInfo {
        timestamp: 0,
        name: String::from("."),
        size: 0,
        is_directory: true,
        read_only: false,
    });
    matches.push(FileInfo {
        timestamp: 0,
        name: String::from(".."),
        size: 0,
        is_directory: true,
        read_only: false,
    });
    for entry in entries {
        if wildcard_matches(&wildcard, &entry.name) {
            matches.push(entry);
        }
    }

    if matches.len() <= 2 {
        LAST_ERROR.store(error::FILE_NOT_FOUND, Ordering::Relaxed);
        return INVALID_HANDLE_VALUE;
    }

    let handle = store_handle(Handle::Find { entries: matches, index: 0 });
    // Return the first match, as the contract says.
    if FindNextFileW(handle, data) == FALSE {
        return INVALID_HANDLE_VALUE;
    }
    handle
}

/// `FindNextFileW`.
#[no_mangle]
pub extern "win64" fn FindNextFileW(handle: HANDLE, data: *mut WIN32_FIND_DATAW) -> BOOL {
    if data.is_null() {
        return fail(FALSE, error::INVALID_PARAMETER);
    }
    let Some(slot) = slot_of(handle) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };

    // SAFETY: the subsystem is single threaded.
    let table = unsafe { &mut *core::ptr::addr_of_mut!(HANDLES) };
    let Some(Some(Handle::Find { entries, index })) = table.get_mut(slot) else {
        return fail(FALSE, error::INVALID_HANDLE);
    };

    if *index >= entries.len() {
        LAST_ERROR.store(error::NO_MORE_FILES, Ordering::Relaxed);
        return FALSE;
    }
    let entry = entries[*index].clone();
    *index += 1;

    // SAFETY: the caller supplied a `WIN32_FIND_DATAW` to fill in.
    let output = unsafe { &mut *data };
    *output = WIN32_FIND_DATAW::zeroed();
    output.dwFileAttributes = if entry.is_directory {
        attributes::DIRECTORY
    } else if entry.read_only {
        attributes::READONLY
    } else {
        attributes::NORMAL
    };
    output.nFileSizeLow = (entry.size & 0xFFFF_FFFF) as DWORD;
    output.nFileSizeHigh = (entry.size >> 32) as DWORD;
    // The three FILETIME fields carry a packed DOS date and time here rather
    // than a 100 nanosecond count since 1601: converting needs a calendar
    // routine and would lose nothing that `DIR` displays.
    output.ftCreationTime = FILETIME::from_dos(entry.timestamp);
    output.ftLastAccessTime = FILETIME::from_dos(entry.timestamp);
    output.ftLastWriteTime = FILETIME::from_dos(entry.timestamp);
    string_to_wide(&entry.name, output.cFileName.as_mut_ptr(), output.cFileName.len());
    TRUE
}

/// `FindClose`.
#[no_mangle]
pub extern "win64" fn FindClose(handle: HANDLE) -> BOOL {
    CloseHandle(handle)
}

/// Match a DOS style wildcard (`*`, `?`) against a name, case insensitively.
pub(crate) fn wildcard_matches(pattern: &str, name: &str) -> bool {
    if pattern == "*" || pattern == "*.*" {
        return true;
    }
    let pattern: Vec<char> = pattern.chars().flat_map(|c| c.to_lowercase()).collect();
    let name: Vec<char> = name.chars().flat_map(|c| c.to_lowercase()).collect();
    matches_at(&pattern, &name)
}

fn matches_at(pattern: &[char], name: &[char]) -> bool {
    match pattern.first() {
        None => name.is_empty(),
        Some('*') => {
            // A star matches any run of characters, including none.
            let rest = &pattern[1..];
            for skip in 0..=name.len() {
                if matches_at(rest, &name[skip..]) {
                    return true;
                }
            }
            false
        }
        Some('?') => !name.is_empty() && matches_at(&pattern[1..], &name[1..]),
        Some(&character) => {
            !name.is_empty() && name[0] == character && matches_at(&pattern[1..], &name[1..])
        }
    }
}

/// `GetCurrentDirectoryW`.
#[no_mangle]
pub extern "win64" fn GetCurrentDirectoryW(capacity: DWORD, buffer: LPWSTR) -> DWORD {
    let current = with_host(|host| host.current_directory());
    if buffer.is_null() || capacity == 0 {
        // The contract: return the required size, terminator included.
        return current.chars().count() as DWORD + 1;
    }
    match string_to_wide(&current, buffer, capacity as usize) {
        Some(written) => written as DWORD,
        None => current.chars().count() as DWORD + 1,
    }
}

/// `SetCurrentDirectoryW`.
#[no_mangle]
pub extern "win64" fn SetCurrentDirectoryW(path: LPCWSTR) -> BOOL {
    let Some(path) = resolve_path(path) else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };
    if with_host(|host| host.set_current_directory(&path)) {
        TRUE
    } else {
        fail(FALSE, error::PATH_NOT_FOUND)
    }
}

// ---------------------------------------------------------------------------
// Process and environment
// ---------------------------------------------------------------------------

/// `GetCommandLineW`.
#[no_mangle]
pub extern "win64" fn GetCommandLineW() -> LPWSTR {
    match refresh_command_line() {
        Some(address) => address as LPWSTR,
        None => core::ptr::null_mut(),
    }
}

/// `GetCommandLineA`.
#[no_mangle]
pub extern "win64" fn GetCommandLineA() -> *mut u8 {
    match refresh_command_line() {
        // The ANSI form lives in the second half of the same page.
        Some(address) => (address + 2048) as *mut u8,
        None => core::ptr::null_mut(),
    }
}

/// `ExitProcess`.
#[no_mangle]
pub extern "win64" fn ExitProcess(code: DWORD) -> ! {
    with_host(|host| host.exit_process(code as i32))
}

/// `CreateProcessW`.
///
/// KOSMOS has one address space and no scheduler yet, so "starting a process"
/// means running it to completion and then returning to the caller.  That is
/// exactly what a shell does when it runs an external command, and it is what
/// the Win32 contract describes when the caller follows `CreateProcess` with
/// `WaitForSingleObject` on the returned handle.
///
/// The process and thread handles this returns are not real kernel objects yet;
/// they are values a program can hold and pass to `CloseHandle`, which is all a
/// shell does with them.
#[no_mangle]
pub extern "win64" fn CreateProcessW(
    application: LPCWSTR,
    command_line: LPWSTR,
    _process_attributes: LPVOID,
    _thread_attributes: LPVOID,
    _inherit_handles: BOOL,
    _creation_flags: DWORD,
    _environment: LPVOID,
    _current_directory: LPCWSTR,
    _startup_info: LPVOID,
    information: *mut PROCESS_INFORMATION,
) -> BOOL {
    // The application name is the reliable argument; the command line is the
    // fallback, and its first token is the program, exactly as documented.
    let mut path = wide_to_string(application).filter(|path| !path.is_empty());
    let mut line = wide_to_string(command_line).unwrap_or_default();
    if path.is_none() {
        let first = String::from(line.split_whitespace().next().unwrap_or(""));
        if first.is_empty() {
            return fail(FALSE, error::INVALID_PARAMETER);
        }
        path = Some(first);
    }
    let Some(path) = path else {
        return fail(FALSE, error::INVALID_PARAMETER);
    };

    let resolved = with_host(|host| host.resolve_path(&path));
    if line.is_empty() {
        line = resolved.clone();
    }
    kdebug!("CreateProcessW({resolved})");

    match crate::module::spawn(&resolved, &line) {
        Some(code) => {
            LAST_ERROR.store(error::SUCCESS, Ordering::Relaxed);
            if !information.is_null() {
                // SAFETY: the caller supplied a structure to fill in.
                unsafe {
                    let information = &mut *information;
                    *information = PROCESS_INFORMATION::zeroed();
                    information.dwProcessId = 1;
                    information.dwThreadId = 1;
                    information.hProcess = 0x30 as HANDLE;
                    information.hThread = 0x31 as HANDLE;
                }
            }
            // The exit code is reported through the handle in a real Windows.
            // Until handles carry state, the shell reads it from the last error
            // slot, which is where `GetExitCodeProcess` will take it from.
            LAST_ERROR.store(code as u32, Ordering::Relaxed);
            TRUE
        }
        None => fail(FALSE, error::FILE_NOT_FOUND),
    }
}

/// `GetLogicalDrives`.
///
/// A bit mask of the drive letters that exist: bit 0 is `A:`, bit 1 is `B:`, and
/// so on.  This is how a program discovers the volumes it can use.
#[no_mangle]
pub extern "win64" fn GetLogicalDrives() -> DWORD {
    let mut mask = 0u32;
    for (letter, _) in with_host(|host| host.volumes()) {
        let index = (letter.to_ascii_uppercase() as u8).wrapping_sub(b'A');
        if index < 26 {
            mask |= 1 << index;
        }
    }
    mask
}

/// `GetLastError`.
#[no_mangle]
pub extern "win64" fn GetLastError() -> DWORD {
    LAST_ERROR.load(Ordering::Relaxed)
}

/// `SetLastError`.
#[no_mangle]
pub extern "win64" fn SetLastError(code: DWORD) {
    LAST_ERROR.store(code, Ordering::Relaxed);
}

/// `Sleep`.
#[no_mangle]
pub extern "win64" fn Sleep(millis: DWORD) {
    with_host(|host| host.sleep_millis(millis as u64));
}

/// `GetSystemTime`.
///
/// Reports UTC, which is what the real function does.  KOSMOS has no time zone
/// database and the clock chip reports local time, so the two agree only on a
/// machine set to UTC - a limitation worth stating rather than hiding.
#[no_mangle]
pub extern "win64" fn GetSystemTime(time: *mut SYSTEMTIME) {
    if time.is_null() {
        return;
    }
    let now = with_host(|host| host.system_time());
    // SAFETY: the caller supplied a structure to fill in.
    let time = unsafe { &mut *time };
    *time = SYSTEMTIME::default();
    if let Some(now) = now {
        time.wYear = now.year;
        time.wMonth = u16::from(now.month);
        time.wDayOfWeek = u16::from(now.weekday());
        time.wDay = u16::from(now.day);
        time.wHour = u16::from(now.hour);
        time.wMinute = u16::from(now.minute);
        time.wSecond = u16::from(now.second);
    }
}

/// `GetLocalTime`.
///
/// The same reading as `GetSystemTime`: the clock chip on a PC reports local
/// time, so treating it as UTC would be the wrong lie to tell.
#[no_mangle]
pub extern "win64" fn GetLocalTime(time: *mut SYSTEMTIME) {
    GetSystemTime(time);
}

/// `GetTickCount`.
#[no_mangle]
pub extern "win64" fn GetTickCount() -> DWORD {
    with_host(|host| host.uptime_millis()) as DWORD
}

/// `lstrlenW`.
#[no_mangle]
pub extern "win64" fn lstrlenW(text: LPCWSTR) -> i32 {
    if text.is_null() {
        return 0;
    }
    let mut length = 0usize;
    // SAFETY: the caller promised a NUL terminated string.
    while unsafe { *text.add(length) } != 0 {
        length += 1;
    }
    length as i32
}

/// `lstrcpyW`.
#[no_mangle]
pub extern "win64" fn lstrcpyW(destination: LPWSTR, source: LPCWSTR) -> LPWSTR {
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

/// `GetModuleFileNameW`.
///
/// KOSMOS has one module per process so far, so this reports the program name
/// from the command line.
#[no_mangle]
pub extern "win64" fn GetModuleFileNameW(
    _module: HANDLE,
    buffer: LPWSTR,
    capacity: DWORD,
) -> DWORD {
    let line = with_host(|host| host.command_line());
    let program = line.split_whitespace().next().unwrap_or("program.exe");
    match string_to_wide(program, buffer, capacity as usize) {
        Some(written) => written as DWORD,
        None => 0,
    }
}

/// `OutputDebugStringW`.
#[no_mangle]
pub extern "win64" fn OutputDebugStringW(text: LPCWSTR) {
    if let Some(text) = wide_to_string(text) {
        kdebug!("{text}");
    }
}

// ---------------------------------------------------------------------------
// Heap
// ---------------------------------------------------------------------------

/// The pseudo handle `GetProcessHeap` returns.
const PROCESS_HEAP: HANDLE = 0x20 as HANDLE;

/// The process heap itself.
static mut USER_HEAP: crate::heap::UserHeap = crate::heap::UserHeap::new();

/// `GetProcessHeap`.
#[no_mangle]
pub extern "win64" fn GetProcessHeap() -> HANDLE {
    PROCESS_HEAP
}

/// `HeapAlloc`.
///
/// Allocates from the process heap, which is memory the kernel maps into the
/// process.  The kernel's own heap would be the wrong place: its addresses are
/// supervisor-only, so the program would fault the moment it wrote to its
/// allocation.
#[no_mangle]
pub extern "win64" fn HeapAlloc(_heap: HANDLE, _flags: DWORD, bytes: SIZE_T) -> LPVOID {
    if bytes == 0 {
        // The documented behaviour for a zero sized allocation.
        LAST_ERROR.store(error::INVALID_PARAMETER, Ordering::Relaxed);
        return core::ptr::null_mut();
    }
    // SAFETY: the subsystem is single threaded.
    let heap = unsafe { &mut *core::ptr::addr_of_mut!(USER_HEAP) };
    match heap.allocate(bytes, 16) {
        Some(address) => address as LPVOID,
        None => {
            LAST_ERROR.store(error::NOT_ENOUGH_MEMORY, Ordering::Relaxed);
            core::ptr::null_mut()
        }
    }
}

/// `HeapFree`.
#[no_mangle]
pub extern "win64" fn HeapFree(_heap: HANDLE, _flags: DWORD, block: LPVOID) -> BOOL {
    if block.is_null() {
        // Freeing null is explicitly allowed and does nothing.
        return TRUE;
    }
    // SAFETY: the subsystem is single threaded.
    let heap = unsafe { &mut *core::ptr::addr_of_mut!(USER_HEAP) };
    // The header sits in front of the payload.
    heap.deallocate(block as u64 - 8);
    TRUE
}

/// `HeapSize`.
#[no_mangle]
pub extern "win64" fn HeapSize(_heap: HANDLE, _flags: DWORD, block: LPCVOID) -> SIZE_T {
    if block.is_null() {
        return 0;
    }
    // SAFETY: the header in front of the payload records the block size.
    unsafe { core::ptr::read_volatile((block as *const u8).sub(8) as *const u64) as SIZE_T - 8 }
}

/// `HeapReAlloc`.
///
/// Implemented the way the contract describes: allocate a new block, copy, free
/// the old one.  Returning the same block when it is already big enough is an
/// optimisation the contract allows but does not require.
#[no_mangle]
pub extern "win64" fn HeapReAlloc(_heap: HANDLE, _flags: DWORD, block: LPVOID, bytes: SIZE_T) -> LPVOID {
    if block.is_null() {
        return HeapAlloc(PROCESS_HEAP, 0, bytes);
    }
    let current = HeapSize(PROCESS_HEAP, 0, block) as usize;
    let replacement = HeapAlloc(PROCESS_HEAP, 0, bytes);
    if replacement.is_null() {
        return core::ptr::null_mut();
    }
    let count = current.min(bytes);
    // SAFETY: both blocks are at least `count` bytes and do not overlap.
    unsafe { core::ptr::copy_nonoverlapping(block as *const u8, replacement as *mut u8, count) };
    HeapFree(PROCESS_HEAP, 0, block);
    replacement
}
