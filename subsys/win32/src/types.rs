//! Windows ABI types.
//!
//! KOSMOS implements the Win32 API, so it has to speak the Windows ABI
//! exactly: the same integer widths, the same handle representation, the same
//! structure layouts.  Getting one of these wrong is not a style problem, it is
//! a buffer overflow in somebody else's process, so they are spelled out here
//! once and used everywhere.

// The names in this file are the names the Windows ABI uses.  Renaming
// `dwFileAttributes` to `dw_file_attributes` would make the code harder to
// match against the documentation, which is the only reason the field exists.
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

/// A Windows handle.  Zero is never a valid handle.
pub type HANDLE = *mut core::ffi::c_void;
/// A 32 bit unsigned integer.
pub type DWORD = u32;
/// A 32 bit signed integer.
pub type LONG = i32;
/// A 16 bit unsigned integer.
pub type WORD = u16;
/// A 16 bit signed integer.
pub type SHORT = i16;
/// A single byte.
pub type BYTE = u8;
/// A boolean, 32 bits wide in the Windows ABI.
pub type BOOL = i32;
/// A size type.
pub type SIZE_T = usize;
/// A byte sized boolean, as the native API uses.
pub type BOOLEAN = u8;
/// A pointer-sized unsigned integer.
pub type ULONG_PTR = usize;
/// A UTF-16 code unit.
pub type WCHAR = u16;
/// A pointer to UTF-16 text.
pub type LPWSTR = *mut WCHAR;
/// A pointer to constant UTF-16 text.
pub type LPCWSTR = *const WCHAR;
/// A pointer to bytes.
pub type LPVOID = *mut core::ffi::c_void;
/// A pointer to constant bytes.
pub type LPCVOID = *const core::ffi::c_void;
/// An error code.
pub type WIN32_ERROR = u32;

/// `TRUE`, as Windows spells it.
pub const TRUE: BOOL = 1;
/// `FALSE`, as Windows spells it.
pub const FALSE: BOOL = 0;

/// A handle to standard input.
pub const STD_INPUT_HANDLE: DWORD = -10i32 as DWORD;
/// A handle to standard output.
pub const STD_OUTPUT_HANDLE: DWORD = -11i32 as DWORD;
/// A handle to standard error.
pub const STD_ERROR_HANDLE: DWORD = -12i32 as DWORD;

/// The invalid handle value.
pub const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

/// `GetLastError` codes we produce.
pub mod error {
    /// The operation completed successfully.
    pub const SUCCESS: u32 = 0;
    /// The system cannot find the file specified.
    pub const FILE_NOT_FOUND: u32 = 2;
    /// Access is denied.
    pub const ACCESS_DENIED: u32 = 5;
    /// The handle is invalid.
    pub const INVALID_HANDLE: u32 = 6;
    /// Not enough storage is available.
    pub const NOT_ENOUGH_MEMORY: u32 = 8;
    /// The parameter is incorrect.
    pub const INVALID_PARAMETER: u32 = 87;
    /// The filename or extension is too long.
    pub const FILENAME_EXCED_RANGE: u32 = 206;
    /// The system cannot find the path specified.
    pub const PATH_NOT_FOUND: u32 = 3;
    /// The file already exists.
    pub const FILE_EXISTS: u32 = 80;
    /// The directory already exists.
    pub const ALREADY_EXISTS: u32 = 183;
    /// The directory is not empty.
    pub const DIR_NOT_EMPTY: u32 = 145;
    /// The disk is full.
    pub const DISK_FULL: u32 = 112;
    /// There are no more files.
    pub const NO_MORE_FILES: u32 = 18;
    /// The process cannot access the file because it is being used by another
    /// process.
    pub const SHARING_VIOLATION: u32 = 32;
    /// This function is not implemented.
    pub const NOT_IMPLEMENTED: u32 = 120;
    /// The parameter is incorrect (alias used by some callers).
    pub const INVALID_HANDLE_VALUE_ERROR: u32 = 6;
}

/// The `WIN32_FIND_DATAW` structure returned by `FindFirstFileW`.
///
/// The layout is fixed by the ABI and must not be reordered.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WIN32_FIND_DATAW {
    pub dwFileAttributes: DWORD,
    pub ftCreationTime: FILETIME,
    pub ftLastAccessTime: FILETIME,
    pub ftLastWriteTime: FILETIME,
    pub nFileSizeHigh: DWORD,
    pub nFileSizeLow: DWORD,
    pub dwReserved0: DWORD,
    pub dwReserved1: DWORD,
    pub cFileName: [WCHAR; 260],
    pub cAlternateFileName: [WCHAR; 14],
}

impl WIN32_FIND_DATAW {
    pub const fn zeroed() -> Self {
        Self {
            dwFileAttributes: 0,
            ftCreationTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            ftLastAccessTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            ftLastWriteTime: FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 },
            nFileSizeHigh: 0,
            nFileSizeLow: 0,
            dwReserved0: 0,
            dwReserved1: 0,
            cFileName: [0; 260],
            cAlternateFileName: [0; 14],
        }
    }
}

/// A 64 bit timestamp, in 100 nanosecond units since 1601.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}

impl FILETIME {
    /// A file time carrying a packed DOS date and time.
    ///
    /// Windows stores file times as a count of 100 nanosecond intervals since
    /// 1601.  KOSMOS keeps the DOS packing instead, because converting needs a
    /// calendar routine and every consumer of this field - `FindNextFileW`,
    /// `GetFileTime`, the shell's `DIR` - displays a date and time rather than
    /// arithmetic on the count.  The value is therefore not a real `FILETIME`;
    /// it is documented here so that nobody converts it by mistake.
    pub const fn from_dos(packed: u32) -> FILETIME {
        FILETIME { dwLowDateTime: packed, dwHighDateTime: 0 }
    }

    /// The packed DOS date and time this file time carries.
    pub const fn to_dos(self) -> u32 {
        self.dwLowDateTime
    }
}

/// File attributes.
pub mod attributes {
    /// The entry is read only.
    pub const READONLY: u32 = 0x01;
    /// The entry is hidden.
    pub const HIDDEN: u32 = 0x02;
    /// The entry is a system file.
    pub const SYSTEM: u32 = 0x04;
    /// The entry is a directory.
    pub const DIRECTORY: u32 = 0x10;
    /// The entry is a normal file.
    pub const NORMAL: u32 = 0x80;
    /// A wildcard that matches everything.
    pub const ALL: u32 = 0xFFFF_FFFF;
}

/// Access rights used by `CreateFileW`.
pub mod access {
    /// Read access.
    pub const GENERIC_READ: u32 = 0x8000_0000;
    /// Write access.
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    /// Read and write access.
    pub const GENERIC_READ_WRITE: u32 = GENERIC_READ | GENERIC_WRITE;
    /// Every access right.
    pub const GENERIC_ALL: u32 = 0x1000_0000;
}

/// Disposition values used by `CreateFileW`.
pub mod disposition {
    /// Open an existing file, failing when it does not exist.
    pub const OPEN_EXISTING: u32 = 3;
    /// Create a new file, failing when it already exists.
    pub const CREATE_NEW: u32 = 1;
    /// Create a file, overwriting an existing one.
    pub const CREATE_ALWAYS: u32 = 2;
    /// Open a file, creating it when it does not exist.
    pub const OPEN_ALWAYS: u32 = 4;
    /// Truncate an existing file.
    pub const TRUNCATE_EXISTING: u32 = 5;
}

/// Convert a NUL terminated UTF-16 string into UTF-8 in `buffer`.
///
/// Returns the number of bytes written, or `None` when the buffer is too small
/// or the string is not valid UTF-16.
pub fn wide_to_utf8(wide: &[WCHAR], buffer: &mut [u8]) -> Option<usize> {
    let mut written = 0usize;
    let mut index = 0usize;
    while index < wide.len() {
        let unit = wide[index];
        if unit == 0 {
            break;
        }
        let (character, consumed) = if (0xD800..0xDC00).contains(&unit) {
            // High surrogate: must be followed by a low surrogate.
            let low = *wide.get(index + 1)?;
            if !(0xDC00..0xE000).contains(&low) {
                return None;
            }
            let value = 0x1_0000
                + ((u32::from(unit) - 0xD800) << 10)
                + (u32::from(low) - 0xDC00);
            (char::from_u32(value)?, 2)
        } else {
            (char::from_u32(u32::from(unit))?, 1)
        };

        let mut encoded = [0u8; 4];
        let text = character.encode_utf8(&mut encoded);
        if written + text.len() > buffer.len() {
            return None;
        }
        buffer[written..written + text.len()].copy_from_slice(text.as_bytes());
        written += text.len();
        index += consumed;
    }
    Some(written)
}

/// Length of a NUL terminated UTF-16 string.
pub fn wide_len(wide: &[WCHAR]) -> usize {
    wide.iter().position(|&unit| unit == 0).unwrap_or(wide.len())
}

/// Copy a UTF-8 string into `wide` as UTF-16, NUL terminated.
///
/// Returns the number of code units written, excluding the terminator, or
/// `None` when the string does not fit.
pub fn utf8_to_wide(text: &str, wide: &mut [WCHAR]) -> Option<usize> {
    let mut written = 0usize;
    for character in text.chars() {
        let mut encoded = [0u16; 2];
        let units = character.encode_utf16(&mut encoded);
        if written + units.len() >= wide.len() {
            return None;
        }
        for &unit in units.iter() {
            wide[written] = unit;
            written += 1;
        }
    }
    wide[written] = 0;
    Some(written)
}

/// A cell position: the column in the low word, the row in the high word.
pub type COORD = DWORD;

/// The console screen buffer description.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CONSOLE_SCREEN_BUFFER_INFO {
    /// Buffer size: columns in the low word, rows in the high word.
    pub dwSize: DWORD,
    /// Cursor position.
    pub dwCursorPosition: COORD,
    /// Attributes used by `WriteConsole`.
    pub wAttributes: WORD,
    /// Visible window, in buffer coordinates.
    pub srWindow: DWORD,
    /// Largest window size the console allows.
    pub dwMaximumWindowSize: DWORD,
}

impl CONSOLE_SCREEN_BUFFER_INFO {
    /// A structure with every field zero.
    pub const fn zeroed() -> Self {
        Self { dwSize: 0, dwCursorPosition: 0, wAttributes: 0, srWindow: 0, dwMaximumWindowSize: 0 }
    }
}

/// The information `CreateProcessW` returns about the process it started.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PROCESS_INFORMATION {
    /// Handle to the new process.
    pub hProcess: HANDLE,
    /// Handle to its first thread.
    pub hThread: HANDLE,
    /// Its identifier.
    pub dwProcessId: DWORD,
    /// The thread's identifier.
    pub dwThreadId: DWORD,
}

impl PROCESS_INFORMATION {
    /// A structure with every field zero.
    pub const fn zeroed() -> Self {
        Self { hProcess: 0 as HANDLE, hThread: 0 as HANDLE, dwProcessId: 0, dwThreadId: 0 }
    }
}

/// A date and time, as `GetSystemTime` reports it.
///
/// The field order and sizes are the Windows ones; it is deliberately not a
/// `#[repr(Rust)]` struct, because a program reads these fields by offset.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SYSTEMTIME {
    /// Full year, e.g. 2026.
    pub wYear: WORD,
    /// Month, 1 to 12.
    pub wMonth: WORD,
    /// Day of the week, 0 for Sunday.
    pub wDayOfWeek: WORD,
    /// Day of the month, 1 to 31.
    pub wDay: WORD,
    /// Hour, 0 to 23.
    pub wHour: WORD,
    /// Minute, 0 to 59.
    pub wMinute: WORD,
    /// Second, 0 to 59.
    pub wSecond: WORD,
    /// Milliseconds, always a multiple of the clock's resolution.
    pub wMilliseconds: WORD,
}

// ---------------------------------------------------------------------------
// Windowing
// ---------------------------------------------------------------------------

/// A window handle.
pub type HWND = *mut core::ffi::c_void;
/// A device context handle.
pub type HDC = *mut core::ffi::c_void;
/// A brush handle.
pub type HBRUSH = *mut core::ffi::c_void;
/// A pen handle.
pub type HPEN = *mut core::ffi::c_void;
/// Any GDI object.
pub type HGDIOBJ = *mut core::ffi::c_void;
/// A colour: `0x00BBGGRR`, red in the low byte, as Windows stores it.
pub type COLORREF = u32;
/// A message result.
pub type LRESULT = isize;
/// A message parameter.
pub type WPARAM = usize;
/// The other message parameter.
pub type LPARAM = isize;

/// A window procedure.
pub type WNDPROC = extern "win64" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT;

/// A point.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct POINT {
    /// Horizontal position.
    pub x: i32,
    /// Vertical position.
    pub y: i32,
}

/// A width and a height.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct SIZE {
    /// Width.
    pub cx: i32,
    /// Height.
    pub cy: i32,
}

/// A message.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MSG {
    /// The window it is for, or null when it is for the thread.
    pub hwnd: HWND,
    /// The message number.
    pub message: u32,
    /// First parameter.
    pub wParam: WPARAM,
    /// Second parameter.
    pub lParam: LPARAM,
    /// When it was posted, in milliseconds.
    pub time: DWORD,
    /// Where the pointer was.
    pub pt: POINT,
}

/// The description a window class is registered with.
#[repr(C)]
pub struct WNDCLASSW {
    /// Style flags.
    pub style: u32,
    /// The window procedure every window of this class uses.
    pub lpfnWndProc: WNDPROC,
    /// Extra bytes to allocate after the class structure.
    pub cbClsExtra: i32,
    /// Extra bytes to allocate after each window.
    pub cbWndExtra: i32,
    /// The instance that owns the class.
    pub hInstance: HINSTANCE,
    /// The icon.
    pub hIcon: LPVOID,
    /// The cursor.
    pub hCursor: LPVOID,
    /// The background brush.
    pub hbrBackground: HBRUSH,
    /// The menu name.
    pub lpszMenuName: LPCWSTR,
    /// The class name.
    pub lpszClassName: LPCWSTR,
}

/// A module instance handle.
pub type HINSTANCE = *mut core::ffi::c_void;

/// What `BeginPaint` fills in.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PAINTSTRUCT {
    /// The device context to paint with.
    pub hdc: HDC,
    /// Whether the background was erased.
    pub fErase: BOOL,
    /// The rectangle that needs painting.
    pub rcPaint: crate::gdi32::RECT,
    /// Whether the update region is empty.
    pub fRestore: BOOL,
    /// Reserved.
    pub fIncUpdate: BOOL,
    /// Reserved.
    pub rgbReserved: [u8; 32],
}

/// Window styles.
pub mod style {
    /// A child window.
    pub const CHILD: u32 = 0x4000_0000;
    /// A popup window: not a child, and not decorated by the parent.
    pub const POPUP: u32 = 0x8000_0000;
    /// Visible when created.
    pub const VISIBLE: u32 = 0x1000_0000;
    /// Has a title bar.
    pub const CAPTION: u32 = 0x00C0_0000;
    /// Has a system menu.
    pub const SYSMENU: u32 = 0x0008_0000;
    /// Has a thick frame.
    pub const THICKFRAME: u32 = 0x0004_0000;
    /// Can be minimised.
    pub const MINIMIZEBOX: u32 = 0x0002_0000;
    /// Can be maximised.
    pub const MAXIMIZEBOX: u32 = 0x0001_0000;
    /// Has a vertical scroll bar.
    pub const VSCROLL: u32 = 0x0020_0000;
    /// Has a horizontal scroll bar.
    pub const HSCROLL: u32 = 0x0010_0000;
    /// The default overlay style for a top level window.
    pub const OVERLAPPEDWINDOW: u32 =
        CAPTION | SYSMENU | THICKFRAME | MINIMIZEBOX | MAXIMIZEBOX;
}

/// Messages.
pub mod message {
    /// The window has been created.
    pub const WM_CREATE: u32 = 0x0001;
    /// The window should be destroyed.
    pub const WM_DESTROY: u32 = 0x0002;
    /// The window has moved.
    pub const WM_MOVE: u32 = 0x0003;
    /// The window has been resized.
    pub const WM_SIZE: u32 = 0x0005;
    /// The window needs painting.
    pub const WM_PAINT: u32 = 0x000F;
    /// The window should close.
    pub const WM_CLOSE: u32 = 0x0010;
    /// The background should be erased.
    pub const WM_ERASEBKGND: u32 = 0x0014;
    /// The window should stop.
    pub const WM_QUIT: u32 = 0x0012;
    /// A key has been pressed.
    pub const WM_KEYDOWN: u32 = 0x0100;
    /// A key has been released.
    pub const WM_KEYUP: u32 = 0x0101;
    /// A character has been typed.
    pub const WM_CHAR: u32 = 0x0102;
    /// A timer has expired.
    pub const WM_TIMER: u32 = 0x0113;
    /// The pointer has moved.
    pub const WM_MOUSEMOVE: u32 = 0x0200;
    /// The left button has been pressed.
    pub const WM_LBUTTONDOWN: u32 = 0x0201;
    /// The left button has been released.
    pub const WM_LBUTTONUP: u32 = 0x0202;
    /// The left button has been double clicked.
    pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
    /// The right button has been pressed.
    pub const WM_RBUTTONDOWN: u32 = 0x0204;
    /// The right button has been released.
    pub const WM_RBUTTONUP: u32 = 0x0205;
    /// The pointer has left the window.
    pub const WM_MOUSELEAVE: u32 = 0x02A3;
    /// A system command, such as a shortcut the shell defines.
    pub const WM_SYSCOMMAND: u32 = 0x0112;
    /// A user defined message, the first of the range.
    pub const WM_USER: u32 = 0x0400;
}

/// `ShowWindow` commands.
pub mod show {
    /// Hide the window.
    pub const HIDE: i32 = 0;
    /// Show the window at its normal size.
    pub const NORMAL: i32 = 1;
    /// Show the window minimised.
    pub const MINIMIZE: i32 = 6;
    /// Show the window maximised.
    pub const MAXIMIZE: i32 = 3;
    /// Show the window without changing its activation.
    pub const NOACTIVATE: i32 = 4;
}

/// `GetSystemMetrics` indices.
pub mod metric {
    /// Screen width in pixels.
    pub const SCREEN_WIDTH: i32 = 0;
    /// Screen height in pixels.
    pub const SCREEN_HEIGHT: i32 = 1;
    /// Width of a vertical scroll bar.
    pub const VSCROLL_WIDTH: i32 = 2;
    /// Height of the title bar.
    pub const CAPTION_HEIGHT: i32 = 4;
    /// Width of a window border.
    pub const BORDER_WIDTH: i32 = 5;
    /// Height of a horizontal scroll bar.
    pub const HSCROLL_HEIGHT: i32 = 3;
    /// Width of the mouse cursor.
    pub const CURSOR_WIDTH: i32 = 13;
    /// Height of the mouse cursor.
    pub const CURSOR_HEIGHT: i32 = 14;
    /// Number of mouse buttons.
    pub const MOUSE_BUTTONS: i32 = 43;
}
