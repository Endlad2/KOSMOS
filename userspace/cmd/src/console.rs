//! Console access through `kernel32.dll`.
//!
//! The only way this program can talk to the outside world.  The functions
//! declared here are the imports the PE loader binds when the image is loaded;
//! the names, signatures and calling convention are the Windows ones, because
//! that is what the kernel implements.

use alloc::string::String;
use alloc::vec::Vec;

/// A Windows handle.
pub type Handle = *mut core::ffi::c_void;
/// A 32 bit unsigned integer.
pub type Dword = u32;

/// Standard output.
pub const STD_OUTPUT_HANDLE: Dword = -11i32 as Dword;
/// Standard input.
pub const STD_INPUT_HANDLE: Dword = -10i32 as Dword;

// The `kernel32.dll` functions this program calls.
//
// Declaring them as an `extern` block rather than linking a stub library is what
// makes the program honest: the PE import table is built from exactly this
// list, and a missing implementation shows up as a load failure instead of a
// crash.
#[link(name = "kernel32")]
extern "win64" {
    pub fn GetStdHandle(which: Dword) -> Handle;

    pub fn WriteConsoleW(
        handle: Handle,
        buffer: *const u16,
        count: Dword,
        written: *mut Dword,
        reserved: *mut core::ffi::c_void,
    ) -> i32;

    pub fn ReadConsoleW(
        handle: Handle,
        buffer: *mut u16,
        capacity: Dword,
        read: *mut Dword,
        control: *mut core::ffi::c_void,
    ) -> i32;

    pub fn GetCommandLineW() -> *const u16;

    pub fn ExitProcess(code: Dword) -> !;

    pub fn GetCurrentDirectoryW(capacity: Dword, buffer: *mut u16) -> Dword;
    pub fn SetCurrentDirectoryW(path: *const u16) -> i32;

    pub fn CreateFileW(
        name: *const u16,
        access: Dword,
        share: Dword,
        security: *mut core::ffi::c_void,
        creation: Dword,
        flags: Dword,
        template: Handle,
    ) -> Handle;

    pub fn ReadFile(
        handle: Handle,
        buffer: *mut u8,
        count: Dword,
        read: *mut Dword,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;

    pub fn CloseHandle(handle: Handle) -> i32;

    pub fn GetFileSize(handle: Handle, high: *mut Dword) -> Dword;

    pub fn FindFirstFileW(pattern: *const u16, data: *mut Win32FindData) -> Handle;
    pub fn FindNextFileW(handle: Handle, data: *mut Win32FindData) -> i32;
    pub fn FindClose(handle: Handle) -> i32;

    pub fn GetLastError() -> Dword;
    pub fn GetTickCount() -> Dword;
    pub fn GetLocalTime(time: *mut SystemTime);
    pub fn Sleep(millis: Dword);

    pub fn FillConsoleOutputCharacterW(
        handle: Handle,
        character: u16,
        length: Dword,
        position: Dword,
        written: *mut Dword,
    ) -> i32;

    pub fn SetConsoleCursorPosition(handle: Handle, position: Dword) -> i32;

    pub fn GetConsoleScreenBufferInfo(
        handle: Handle,
        info: *mut ConsoleScreenBufferInfo,
    ) -> i32;

    pub fn GetLogicalDrives() -> Dword;

    pub fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut core::ffi::c_void,
        thread_attributes: *mut core::ffi::c_void,
        inherit_handles: i32,
        creation_flags: Dword,
        environment: *mut core::ffi::c_void,
        current_directory: *const u16,
        startup_info: *mut core::ffi::c_void,
        information: *mut ProcessInformation,
    ) -> i32;

    pub fn DeleteFileW(name: *const u16) -> i32;
    pub fn CreateDirectoryW(name: *const u16, security: *mut core::ffi::c_void) -> i32;
    pub fn RemoveDirectoryW(name: *const u16) -> i32;
    pub fn MoveFileW(from: *const u16, to: *const u16) -> i32;
    pub fn SetEndOfFile(handle: Handle) -> i32;

    pub fn WriteFile(
        handle: Handle,
        buffer: *const u8,
        count: Dword,
        written: *mut Dword,
        overlapped: *mut core::ffi::c_void,
    ) -> i32;
    pub fn GetProcessHeap() -> Handle;
    pub fn HeapAlloc(heap: Handle, flags: Dword, bytes: usize) -> *mut u8;
    pub fn HeapFree(heap: Handle, flags: Dword, block: *mut u8) -> i32;
}

/// `WIN32_FIND_DATAW`, the structure `FindFirstFileW` fills in.
///
/// The layout is fixed by the Windows ABI: 44 bytes of metadata followed by two
/// fixed size name buffers.  It must not be reordered.
#[repr(C)]
pub struct Win32FindData {
    pub attributes: Dword,
    pub creation_low: Dword,
    pub creation_high: Dword,
    pub access_low: Dword,
    pub access_high: Dword,
    pub write_low: Dword,
    pub write_high: Dword,
    pub size_high: Dword,
    pub size_low: Dword,
    pub reserved0: Dword,
    pub reserved1: Dword,
    pub name: [u16; 260],
    pub alternate_name: [u16; 14],
}

impl Win32FindData {
    pub const fn zeroed() -> Self {
        Self {
            attributes: 0,
            creation_low: 0,
            creation_high: 0,
            access_low: 0,
            access_high: 0,
            write_low: 0,
            write_high: 0,
            size_high: 0,
            size_low: 0,
            reserved0: 0,
            reserved1: 0,
            name: [0; 260],
            alternate_name: [0; 14],
        }
    }

    /// The entry's name as UTF-8.
    pub fn name_string(&self) -> String {
        wide_to_string(&self.name)
    }

    /// The entry's last write time, packed as DOS stores it.
    pub fn write_time(&self) -> u32 {
        // The three `FILETIME` fields carry the packed date and time; see the
        // note on `FILETIME::from_dos` in the Win32 subsystem.
        self.write_low
    }

    /// The entry's size in bytes.
    pub fn size(&self) -> u64 {
        (u64::from(self.size_high) << 32) | u64::from(self.size_low)
    }

    /// Whether the entry is a directory.
    pub fn is_directory(&self) -> bool {
        self.attributes & 0x10 != 0
    }
}

/// File attribute constants.
pub mod attributes {
    /// The entry is a directory.
    pub const DIRECTORY: u32 = 0x10;
}

/// Convert a NUL terminated UTF-16 string into a UTF-8 `String`.
pub fn wide_to_string(wide: &[u16]) -> String {
    let length = wide.iter().position(|&unit| unit == 0).unwrap_or(wide.len());
    let mut text = String::with_capacity(length);
    let mut index = 0usize;
    while index < length {
        let unit = wide[index];
        if (0xD800..0xDC00).contains(&unit) && index + 1 < length {
            let low = wide[index + 1];
            if (0xDC00..0xE000).contains(&low) {
                let value =
                    0x1_0000 + ((u32::from(unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
                if let Some(character) = char::from_u32(value) {
                    text.push(character);
                }
                index += 2;
                continue;
            }
        }
        // Anything that is not a valid surrogate is rendered as the replacement
        // character rather than dropped, so a broken name is visible.
        text.push(char::from_u32(u32::from(unit)).unwrap_or('\u{FFFD}'));
        index += 1;
    }
    text
}

/// Convert a UTF-8 string into a NUL terminated UTF-16 buffer.
pub fn to_wide(text: &str) -> Vec<u16> {
    let mut wide: Vec<u16> = text.encode_utf16().collect();
    wide.push(0);
    wide
}

/// Where output goes while a command is being redirected.
///
/// A raw pointer rather than a `&mut` because the console functions are free
/// functions with no state of their own; the lifetime is bounded by
/// [`begin_capture`] and [`end_capture`], which are called around exactly one
/// command on one thread.
static mut CAPTURE: *mut alloc::string::String = core::ptr::null_mut();

/// Divert output into `buffer` until [`end_capture`].
///
/// # Safety
/// `buffer` must outlive the matching `end_capture`, and captures must not nest.
pub unsafe fn begin_capture(buffer: &mut alloc::string::String) {
    CAPTURE = buffer;
}

/// Stop diverting output.
///
/// # Safety
/// Must follow a matching [`begin_capture`].
pub unsafe fn end_capture() {
    CAPTURE = core::ptr::null_mut();
}

/// Print a string to standard output.
pub fn print(text: &str) {
    if text.is_empty() {
        return;
    }
    // SAFETY: `CAPTURE` is either null or points at a live buffer; see
    // `begin_capture`.
    unsafe {
        if let Some(buffer) = CAPTURE.as_mut() {
            buffer.push_str(text);
            return;
        }
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    let mut written = 0u32;
    // SAFETY: the handle comes from the API, and `wide` is valid for its own
    // length.
    unsafe {
        WriteConsoleW(
            GetStdHandle(STD_OUTPUT_HANDLE),
            wide.as_ptr(),
            wide.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        );
    }
}

/// Print a string followed by a newline.
pub fn println(text: &str) {
    print(text);
    print("\r\n");
}

/// Read one line from standard input, without its terminator.
///
/// Returns `None` when the user signals end of input (or the read fails).
pub fn read_line() -> Option<String> {
    let mut buffer = [0u16; 1024];
    let mut read = 0u32;
    // SAFETY: `buffer` is valid for its length.
    let ok = unsafe {
        ReadConsoleW(
            GetStdHandle(STD_INPUT_HANDLE),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
            &mut read,
            core::ptr::null_mut(),
        )
    };
    if ok == 0 || read == 0 {
        return None;
    }

    let mut length = read as usize;
    // The API returns the line with its terminator; strip it.
    while length > 0 && (buffer[length - 1] == b'\n' as u16 || buffer[length - 1] == b'\r' as u16) {
        length -= 1;
    }
    let mut line = wide_to_string(&buffer[..length]);
    // A trailing `\0` can survive when the caller passed a shorter buffer.
    if line.ends_with('\0') {
        line.pop();
    }
    Some(line)
}

/// The command line the program was started with.
pub fn command_line() -> String {
    // SAFETY: the API returns a pointer to a NUL terminated string owned by the
    // process, valid for its whole lifetime.
    let pointer = unsafe { GetCommandLineW() };
    if pointer.is_null() {
        return String::new();
    }
    let mut length = 0usize;
    // SAFETY: the pointer is NUL terminated by contract.
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }
    // SAFETY: `length` units were just validated.
    wide_to_string(unsafe { core::slice::from_raw_parts(pointer, length) })
}

/// The current directory.
pub fn current_directory() -> String {
    let mut buffer = [0u16; 512];
    // SAFETY: `buffer` is valid for its length.
    let written = unsafe { GetCurrentDirectoryW(buffer.len() as u32, buffer.as_mut_ptr()) };
    if written == 0 || written as usize > buffer.len() {
        return String::from("\\");
    }
    wide_to_string(&buffer[..written as usize])
}

/// Change the current directory.
pub fn set_current_directory(path: &str) -> bool {
    let wide = to_wide(path);
    // SAFETY: `wide` is NUL terminated.
    unsafe { SetCurrentDirectoryW(wide.as_ptr()) != 0 }
}

/// Terminate the process.
pub fn exit(code: i32) -> ! {
    // SAFETY: `ExitProcess` does not return.
    unsafe { ExitProcess(code as u32) }
}

/// Milliseconds since boot.
pub fn uptime_millis() -> u32 {
    // SAFETY: no arguments, no pointers.
    unsafe { GetTickCount() }
}

/// Sleep for a while.
pub fn sleep(millis: u32) {
    // SAFETY: no arguments, no pointers.
    unsafe { Sleep(millis) }
}

/// Allocate `bytes` from the process heap.
///
/// This is the only allocation path the shell uses: even the Rust `alloc`
/// collections in `shell.rs` end up here, through the `GlobalAlloc`
/// implementation in `main.rs`.
pub fn heap_alloc(bytes: usize) -> *mut u8 {
    // SAFETY: the heap handle comes from the API.
    unsafe { HeapAlloc(GetProcessHeap(), 0, bytes) }
}

/// Return memory to the process heap.
///
/// # Safety
/// `block` must have come from [`heap_alloc`] and not been freed already.
pub unsafe fn heap_free(block: *mut u8) {
    HeapFree(GetProcessHeap(), 0, block);
}

/// `CONSOLE_SCREEN_BUFFER_INFO`.
///
/// The layout is the Windows one: buffer size, cursor position, attributes,
/// visible window, maximum window size.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConsoleScreenBufferInfo {
    pub size: Dword,
    pub cursor: Dword,
    pub attributes: u16,
    pub window: Dword,
    pub maximum_window: Dword,
}

impl ConsoleScreenBufferInfo {
    pub const fn zeroed() -> Self {
        Self { size: 0, cursor: 0, attributes: 0, window: 0, maximum_window: 0 }
    }
}

/// Clear the screen.
///
/// This is the documented sequence, and the one the real `cmd.exe` uses: ask the
/// console how big it is, fill every cell with a space, then home the cursor.
/// Writing an ANSI escape sequence would be shorter but would depend on the
/// console understanding one, and the Win32 API is the interface a program on
/// this system is supposed to use.
pub fn clear_screen() {
    let handle = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    let mut info = ConsoleScreenBufferInfo::zeroed();
    // SAFETY: `info` is a valid out parameter.
    let ok = unsafe { GetConsoleScreenBufferInfo(handle, &mut info) };
    if ok == 0 {
        return;
    }
    let columns = (info.size & 0xFFFF) as Dword;
    let rows = (info.size >> 16) as Dword;
    let cells = columns.saturating_mul(rows);

    let mut written = 0u32;
    // SAFETY: the handle is valid and `written` is a valid out parameter.
    unsafe {
        FillConsoleOutputCharacterW(handle, b' ' as u16, cells, 0, &mut written);
        SetConsoleCursorPosition(handle, 0);
    }
}

/// The drive letters that exist, as `(letter, "X:")` pairs.
///
/// `GetLogicalDrives` returns a bit mask: bit 0 is `A:`, bit 1 is `B:`, and so
/// on.  That is the documented way to ask, and it means the shell learns about a
/// new volume without being told about it.
pub fn drives() -> alloc::vec::Vec<(char, alloc::string::String)> {
    let mut drives = alloc::vec::Vec::new();
    // SAFETY: no arguments, no pointers.
    let mask = unsafe { GetLogicalDrives() };
    for bit in 0..26u32 {
        if mask & (1 << bit) != 0 {
            let letter = (b'A' + bit as u8) as char;
            drives.push((letter, alloc::format!("{letter}:")));
        }
    }
    drives
}

/// `PROCESS_INFORMATION`.
#[repr(C)]
pub struct ProcessInformation {
    pub process: Handle,
    pub thread: Handle,
    pub process_id: Dword,
    pub thread_id: Dword,
}

impl ProcessInformation {
    pub const fn zeroed() -> Self {
        Self {
            process: core::ptr::null_mut(),
            thread: core::ptr::null_mut(),
            process_id: 0,
            thread_id: 0,
        }
    }
}

/// Run a program and wait for it to finish.
///
/// Returns its exit code, or `None` when it could not be started.  The wait is
/// what `CreateProcessW` does on KOSMOS today: the child runs to completion
/// before this returns.
pub fn run_program(program: &str, command_line: &str) -> Option<i32> {
    let application = to_wide(program);
    let mut line = to_wide(command_line);
    let mut information = ProcessInformation::zeroed();
    // SAFETY: both strings are NUL terminated, the out parameter is valid, and
    // the unused arguments are the documented null/zero values.
    let ok = unsafe {
        CreateProcessW(
            application.as_ptr(),
            line.as_mut_ptr(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            0,
            0,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            &mut information,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the call succeeded, so the exit code is in the last error slot.
    Some(unsafe { GetLastError() } as i32)
}

/// Access mode: write.
pub const GENERIC_WRITE: Dword = 0x4000_0000;

/// Disposition: create the file, replacing an existing one.
const CREATE_ALWAYS: Dword = 2;

/// Write `data` to a file, creating or replacing it.
pub fn write_file(path: &str, data: &[u8]) -> bool {
    let wide = to_wide(path);
    // SAFETY: the path is NUL terminated; the other arguments are the
    // documented values for "create and write".
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE,
            0,
            core::ptr::null_mut(),
            CREATE_ALWAYS,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return false;
    }
    let mut written = 0u32;
    // SAFETY: the handle is valid and the buffer is readable for its length.
    let ok = unsafe {
        WriteFile(handle, data.as_ptr(), data.len() as u32, &mut written, core::ptr::null_mut())
    };
    // SAFETY: the handle came from `CreateFileW`.
    unsafe { CloseHandle(handle) };
    ok != 0 && written as usize == data.len()
}

/// Append `data` to a file, creating it when it does not exist.
pub fn append_file(path: &str, data: &[u8]) -> bool {
    // Read what is there, then write it back with the addition.  A FAT volume
    // has no way to grow a file in place that is worth the complexity for the
    // sizes a shell deals with.
    let mut contents = crate::files::read(path).unwrap_or_default();
    contents.extend_from_slice(data);
    write_file(path, &contents)
}

/// Create a directory.
pub fn create_directory(path: &str) -> bool {
    let wide = to_wide(path);
    // SAFETY: the path is NUL terminated.
    unsafe { CreateDirectoryW(wide.as_ptr(), core::ptr::null_mut()) != 0 }
}

/// Delete a file.
pub fn delete(path: &str) -> bool {
    let wide = to_wide(path);
    // SAFETY: the path is NUL terminated.
    unsafe { DeleteFileW(wide.as_ptr()) != 0 }
}

/// Delete an empty directory.
pub fn remove_directory(path: &str) -> bool {
    let wide = to_wide(path);
    // SAFETY: the path is NUL terminated.
    unsafe { RemoveDirectoryW(wide.as_ptr()) != 0 }
}

/// Move or rename a file.
pub fn rename(from: &str, to: &str) -> bool {
    let from = to_wide(from);
    let to = to_wide(to);
    // SAFETY: both paths are NUL terminated.
    unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) != 0 }
}


/// `SYSTEMTIME`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SystemTime {
    pub year: u16,
    pub month: u16,
    pub day_of_week: u16,
    pub day: u16,
    pub hour: u16,
    pub minute: u16,
    pub second: u16,
    pub milliseconds: u16,
}

/// The current local date and time.
pub fn now() -> SystemTime {
    let mut time = SystemTime::default();
    // SAFETY: `time` is a valid out parameter.
    unsafe { GetLocalTime(&mut time) };
    time
}

/// Day of the week name, three letters.
pub fn weekday_name(day_of_week: u16) -> &'static str {
    const NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    NAMES[(day_of_week as usize) % 7]
}
