//! The module tables.
//!
//! Each entry is a DLL KOSMOS provides and the symbols it exports.  The tables
//! are plain arrays of `(name, address)` pairs, which is all an import
//! resolver needs: no parsing, no hashing, no allocation at load time.
//!
//! Adding a function to the Win32 API means adding one line here and one
//! `extern "win64"` function in the corresponding module.

use crate::export;
use crate::module::Export;

/// `kernel32.dll` exports.
static KERNEL32: &[Export] = &[
    // Console.
    export!("GetStdHandle", crate::kernel32::GetStdHandle),
    export!("WriteConsoleW", crate::kernel32::WriteConsoleW),
    export!("WriteConsoleA", crate::kernel32::WriteConsoleA),
    export!("ReadConsoleW", crate::kernel32::ReadConsoleW),
    export!("ReadConsoleA", crate::kernel32::ReadConsoleA),
    export!("WriteFile", crate::kernel32::WriteFile),
    export!("SetEndOfFile", crate::kernel32::SetEndOfFile),
    export!("DeleteFileW", crate::kernel32::DeleteFileW),
    export!("CreateDirectoryW", crate::kernel32::CreateDirectoryW),
    export!("RemoveDirectoryW", crate::kernel32::RemoveDirectoryW),
    export!("MoveFileW", crate::kernel32::MoveFileW),
    export!("FillConsoleOutputCharacterW", crate::kernel32::FillConsoleOutputCharacterW),
    export!("SetConsoleCursorPosition", crate::kernel32::SetConsoleCursorPosition),
    export!("GetConsoleScreenBufferInfo", crate::kernel32::GetConsoleScreenBufferInfo),
    export!("ReadFile", crate::kernel32::ReadFile),
    // Files.
    export!("CreateFileW", crate::kernel32::CreateFileW),
    export!("CloseHandle", crate::kernel32::CloseHandle),
    export!("GetFileSize", crate::kernel32::GetFileSize),
    export!("FindFirstFileW", crate::kernel32::FindFirstFileW),
    export!("FindNextFileW", crate::kernel32::FindNextFileW),
    export!("FindClose", crate::kernel32::FindClose),
    // Directories.
    export!("GetCurrentDirectoryW", crate::kernel32::GetCurrentDirectoryW),
    export!("SetCurrentDirectoryW", crate::kernel32::SetCurrentDirectoryW),
    // Process and environment.
    export!("GetCommandLineW", crate::kernel32::GetCommandLineW),
    export!("GetCommandLineA", crate::kernel32::GetCommandLineA),
    export!("ExitProcess", crate::kernel32::ExitProcess),
    export!("GetLogicalDrives", crate::kernel32::GetLogicalDrives),
    export!("CreateProcessW", crate::kernel32::CreateProcessW),
    export!("GetLastError", crate::kernel32::GetLastError),
    export!("SetLastError", crate::kernel32::SetLastError),
    export!("Sleep", crate::kernel32::Sleep),
    export!("GetTickCount", crate::kernel32::GetTickCount),
    export!("GetSystemTime", crate::kernel32::GetSystemTime),
    export!("GetLocalTime", crate::kernel32::GetLocalTime),
    export!("GetModuleFileNameW", crate::kernel32::GetModuleFileNameW),
    export!("OutputDebugStringW", crate::kernel32::OutputDebugStringW),
    // Strings.
    export!("lstrlenW", crate::kernel32::lstrlenW),
    export!("lstrcpyW", crate::kernel32::lstrcpyW),
    // Structured exception handling.  Present because the compiler links the
    // unwinder; see `unwind.rs` for what they do and do not do.
    export!("RaiseException", crate::unwind::RaiseException),
    export!("RtlCaptureContext", crate::unwind::RtlCaptureContext),
    export!("RtlLookupFunctionEntry", crate::unwind::RtlLookupFunctionEntry),
    export!("RtlVirtualUnwind", crate::unwind::RtlVirtualUnwind),
    export!("RtlUnwindEx", crate::unwind::RtlUnwindEx),
    export!("RtlPcToFileHeader", crate::unwind::RtlPcToFileHeader),
    // Heap.
    export!("GetProcessHeap", crate::kernel32::GetProcessHeap),
    export!("HeapAlloc", crate::kernel32::HeapAlloc),
    export!("HeapFree", crate::kernel32::HeapFree),
    export!("HeapSize", crate::kernel32::HeapSize),
    export!("HeapReAlloc", crate::kernel32::HeapReAlloc),
];

/// `ntdll.dll` exports.
///
/// Only the parts a console program reaches through `kernel32` are here; the
/// full native API comes with the object manager.
static NTDLL: &[Export] = &[
    export!("NtTerminateProcess", crate::ntdll::NtTerminateProcess),
    export!("RtlZeroMemory", crate::ntdll::RtlZeroMemory),
    export!("RtlCopyMemory", crate::ntdll::RtlCopyMemory),
    export!("RtlCompareMemory", crate::ntdll::RtlCompareMemory),
    export!("RtlGetLastWin32Error", crate::ntdll::RtlGetLastWin32Error),
    export!("DbgPrint", crate::ntdll::DbgPrint),
];

/// `msvcrt.dll` exports.
///
/// The C runtime functions a compiled program references whether or not it calls
/// them: the compiler emits `memcpy` for a struct copy and `memset` for a zeroed
/// local.  They are implemented in Rust; there is no C runtime in KOSMOS.
static MSVCRT: &[Export] = &[
    export!("memset", crate::msvcrt::c_memset),
    export!("memcpy", crate::msvcrt::c_memcpy),
    export!("memmove", crate::msvcrt::c_memmove),
    export!("memcmp", crate::msvcrt::c_memcmp),
    export!("strlen", crate::msvcrt::c_strlen),
    export!("wcslen", crate::msvcrt::c_wcslen),
    export!("wcscpy", crate::msvcrt::c_wcscpy),
    export!("wcscmp", crate::msvcrt::c_wcscmp),
    export!("abort", crate::msvcrt::abort),
    export!("exit", crate::msvcrt::exit),
];

/// Every module KOSMOS provides, as `(name, exports)`.
static MODULES: &[(&str, &[Export])] =
    &[("kernel32", KERNEL32), ("ntdll", NTDLL), ("msvcrt", MSVCRT)];

/// Every module KOSMOS provides.
pub fn table() -> &'static [(&'static str, &'static [Export])] {
    MODULES
}
