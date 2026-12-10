//! The module tables.
//!
//! Each entry is a DLL KOSMOS provides and the symbols it exports.  The tables
//! are plain arrays of `(name, address)` pairs, which is all an import
//! resolver needs: no parsing, no hashing, no allocation at load time.
//!
//! Adding a function to the Win32 API means adding one line here and one
//! `extern "win64"` function in the corresponding module.

use crate::{export, fp_export};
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
    export!("GetModuleHandleA", crate::loader_api::GetModuleHandleA),
    export!("GetModuleHandleW", crate::loader_api::GetModuleHandleW),
    export!("LoadLibraryW", crate::loader_api::LoadLibraryW),
    export!("FreeLibrary", crate::loader_api::FreeLibrary),
    export!("GetProcAddress", crate::loader_api::GetProcAddress),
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
    // Process and thread.
    export!("NtTerminateProcess", crate::ntdll::NtTerminateProcess),
    export!("NtClose", crate::ntdll::NtClose),
    export!("NtDelayExecution", crate::ntdll::NtDelayExecution),
    export!("NtCreateEvent", crate::ntdll::NtCreateEvent),
    export!("NtSetEvent", crate::ntdll::NtSetEvent),
    export!("NtResetEvent", crate::ntdll::NtResetEvent),
    export!("NtWaitForSingleObject", crate::ntdll::NtWaitForSingleObject),
    export!("NtDuplicateObject", crate::ntdll::NtDuplicateObject),
    export!("NtCreateMutant", crate::ntdll::NtCreateMutant),
    export!("NtReleaseMutant", crate::ntdll::NtReleaseMutant),
    export!("NtCreateSemaphore", crate::ntdll::NtCreateSemaphore),
    export!("NtReleaseSemaphore", crate::ntdll::NtReleaseSemaphore),
    export!("NtWaitForMultipleObjects", crate::ntdll::NtWaitForMultipleObjects),
    export!("NtYieldExecution", crate::ntdll::NtYieldExecution),
    export!("NtCreateThreadEx", crate::ntdll::NtCreateThreadEx),

    export!("RtlGetLastWin32Error", crate::ntdll::RtlGetLastWin32Error),
    export!("DbgPrint", crate::ntdll::DbgPrint),
    // Memory.
    export!("RtlZeroMemory", crate::ntdll::RtlZeroMemory),
    export!("RtlFillMemory", crate::ntdll::RtlFillMemory),
    export!("RtlCopyMemory", crate::ntdll::RtlCopyMemory),
    export!("RtlMoveMemory", crate::ntdll::RtlMoveMemory),
    export!("RtlCompareMemory", crate::ntdll::RtlCompareMemory),
    export!("RtlEqualMemory", crate::ntdll::RtlEqualMemory),
    export!("RtlCompareMemoryUlong", crate::ntdll::RtlCompareMemoryUlong),
    // Strings.
    export!("RtlInitUnicodeString", crate::ntdll::RtlInitUnicodeString),
    export!("RtlInitUnicodeStringEx", crate::ntdll::RtlInitUnicodeStringEx),
    export!("RtlFreeUnicodeString", crate::ntdll::RtlFreeUnicodeString),
    export!("RtlLengthUnicodeString", crate::ntdll::RtlLengthUnicodeString),
    export!("RtlCompareUnicodeString", crate::ntdll::RtlCompareUnicodeString),
    export!("RtlEqualUnicodeString", crate::ntdll::RtlEqualUnicodeString),
    // Bitmaps.
    export!("RtlInitializeBitMap", crate::ntdll::RtlInitializeBitMap),
    export!("RtlSetBit", crate::ntdll::RtlSetBit),
    export!("RtlClearBit", crate::ntdll::RtlClearBit),
    export!("RtlTestBit", crate::ntdll::RtlTestBit),
    export!("RtlSetAllBits", crate::ntdll::RtlSetAllBits),
    export!("RtlClearAllBits", crate::ntdll::RtlClearAllBits),
    export!("RtlSetBits", crate::ntdll::RtlSetBits),
    export!("RtlClearBits", crate::ntdll::RtlClearBits),
    export!("RtlAreBitsSet", crate::ntdll::RtlAreBitsSet),
    export!("RtlAreBitsClear", crate::ntdll::RtlAreBitsClear),
    export!("RtlNumberOfSetBits", crate::ntdll::RtlNumberOfSetBits),
    export!("RtlNumberOfClearBits", crate::ntdll::RtlNumberOfClearBits),
    export!("RtlFindClearBits", crate::ntdll::RtlFindClearBits),
    export!("RtlFindSetBits", crate::ntdll::RtlFindSetBits),
    // Checksums.
    export!("RtlComputeCrc32", crate::ntdll::RtlComputeCrc32),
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
    export!("malloc", crate::msvcrt::c_malloc),
    export!("free", crate::msvcrt::c_free),
    export!("_strdup", crate::msvcrt::c_strdup),
    export!("_strupr", crate::msvcrt::c_strupr),
    export!("_wcsicmp", crate::msvcrt::c_wcsicmp),
    export!("wcschr", crate::msvcrt::c_wcschr),
    fp_export!("acos", crate::msvcrt::c_acos, 0x11),
    fp_export!("asin", crate::msvcrt::c_asin, 0x11),
    fp_export!("atan", crate::msvcrt::c_atan, 0x11),
    fp_export!("ceil", crate::msvcrt::c_ceil, 0x11),
    fp_export!("cos", crate::msvcrt::c_cos, 0x11),
    fp_export!("cosh", crate::msvcrt::c_cosh, 0x11),
    fp_export!("exp", crate::msvcrt::c_exp, 0x11),
    fp_export!("fabs", crate::msvcrt::c_fabs, 0x11),
    fp_export!("log", crate::msvcrt::c_log, 0x11),
    fp_export!("log10", crate::msvcrt::c_log10, 0x11),
    fp_export!("sin", crate::msvcrt::c_sin, 0x11),
    fp_export!("sinh", crate::msvcrt::c_sinh, 0x11),
    fp_export!("sqrt", crate::msvcrt::c_sqrt, 0x11),
    fp_export!("tan", crate::msvcrt::c_tan, 0x11),
    fp_export!("tanh", crate::msvcrt::c_tanh, 0x11),
    fp_export!("fmod", crate::msvcrt::c_fmod, 0x13),
    fp_export!("pow", crate::msvcrt::c_pow, 0x13),
    fp_export!("modf", crate::msvcrt::c_modf, 0x11),
    fp_export!("_isnan", crate::msvcrt::c_isnan, 0x01),
    fp_export!("_finite", crate::msvcrt::c_finite, 0x01),
];

/// `user32.dll` exports.
///
/// The windowing layer: classes, windows, the message loop and the pointer.
static USER32: &[Export] = &[
    export!("RegisterClassW", crate::user32::RegisterClassW),
    export!("CreateWindowExW", crate::user32::CreateWindowExW),
    export!("DestroyWindow", crate::user32::DestroyWindow),
    export!("ShowWindow", crate::user32::ShowWindow),
    export!("UpdateWindow", crate::user32::UpdateWindow),
    export!("InvalidateRect", crate::user32::InvalidateRect),
    export!("GetMessageW", crate::user32::GetMessageW),
    export!("PeekMessageW", crate::user32::PeekMessageW),
    export!("TranslateMessage", crate::user32::TranslateMessage),
    export!("DispatchMessageW", crate::user32::DispatchMessageW),
    export!("PostQuitMessage", crate::user32::PostQuitMessage),
    export!("PostMessageW", crate::user32::PostMessageW),
    export!("SendMessageW", crate::user32::SendMessageW),
    export!("DefWindowProcW", crate::user32::DefWindowProcW),
    export!("BeginPaint", crate::user32::BeginPaint),
    export!("EndPaint", crate::user32::EndPaint),
    export!("GetClientRect", crate::user32::GetClientRect),
    export!("GetWindowRect", crate::user32::GetWindowRect),
    export!("GetSystemMetrics", crate::user32::GetSystemMetrics),
    export!("SetWindowTextW", crate::user32::SetWindowTextW),
    export!("GetWindowTextW", crate::user32::GetWindowTextW),
    export!("SetFocus", crate::user32::SetFocus),
    export!("GetFocus", crate::user32::GetFocus),
    export!("GetCursorPos", crate::user32::GetCursorPos),
    export!("SetCursorPos", crate::user32::SetCursorPos),
    export!("LoadCursorW", crate::user32::LoadCursorW),
    export!("SetCursor", crate::user32::SetCursor),
    export!("GetModuleHandleW", crate::loader_api::GetModuleHandleW),
    export!("LoadStringW", crate::loader_api::LoadStringW),
    export!("MessageBoxW", crate::user32::MessageBoxW),
    // Painting helpers that take a rectangle.  These live in user32 on Windows,
    // not gdi32, and a program's import table says so - which is how this was
    // discovered: the linker refused to bind them to the wrong DLL.
    export!("FillRect", crate::gdi32::FillRect),
    export!("FrameRect", crate::gdi32::FrameRect),
    export!("DrawTextW", crate::gdi32::DrawTextW),
    export!("BeginPaint", crate::user32::BeginPaint),
    export!("EndPaint", crate::user32::EndPaint),
    export!("GetDC", crate::gdi32::GetDC),
    export!("ReleaseDC", crate::gdi32::ReleaseDC),
];

/// `gdi32.dll` exports.
///
/// Drawing: rectangles, frames, text and the device contexts they go into.
static GDI32: &[Export] = &[
    export!("CreateSolidBrush", crate::gdi32::CreateSolidBrush),
    export!("CreatePen", crate::gdi32::CreatePen),
    export!("DeleteObject", crate::gdi32::DeleteObject),
    export!("SelectObject", crate::gdi32::SelectObject),
    export!("Rectangle", crate::gdi32::Rectangle),
    export!("PatBlt", crate::gdi32::PatBlt),
    export!("SetTextColor", crate::gdi32::SetTextColor),
    export!("SetBkColor", crate::gdi32::SetBkColor),
    export!("SetBkMode", crate::gdi32::SetBkMode),
    export!("TextOutW", crate::gdi32::TextOutW),
    export!("GetTextExtentPoint32W", crate::gdi32::GetTextExtentPoint32W),
];

/// Every module KOSMOS provides, as `(name, exports)`.
static MODULES: &[(&str, &[Export])] = &[
    ("kernel32", KERNEL32),
    ("ntdll", NTDLL),
    ("msvcrt", MSVCRT),
    ("user32", USER32),
    ("gdi32", GDI32),
];

/// Every module KOSMOS provides.
pub fn table() -> &'static [(&'static str, &'static [Export])] {
    MODULES
}
