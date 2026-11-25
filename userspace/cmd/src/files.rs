//! File and directory access through `kernel32.dll`.

use alloc::string::String;
use alloc::vec::Vec;

use crate::console::{
    to_wide, CloseHandle, CreateFileW, FindClose, FindFirstFileW, FindNextFileW, GetFileSize,
    Handle, ReadFile, Win32FindData,
};

/// Access mode: read only.
const GENERIC_READ: u32 = 0x8000_0000;
/// Disposition: open an existing file.
const OPEN_EXISTING: u32 = 3;

/// One entry of a directory listing.
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub is_directory: bool,
    /// Last write time, as the packed DOS date and time Windows reports.
    pub timestamp: u32,
}

/// List a directory, or return `None` when it cannot be opened.
///
/// `path` may be a directory or a wildcard pattern; both are what the `dir`
/// command accepts.
pub fn list(path: &str) -> Option<Vec<Entry>> {
    let pattern = if path.contains('*') || path.contains('?') {
        String::from(path)
    } else if path.ends_with('\\') {
        alloc::format!("{path}*")
    } else {
        alloc::format!("{path}\\*")
    };

    let wide = to_wide(&pattern);
    let mut data = Win32FindData::zeroed();
    // SAFETY: `wide` is NUL terminated and `data` is a valid out parameter.
    let handle = unsafe { FindFirstFileW(wide.as_ptr(), &mut data) };
    if handle as isize == -1 {
        return None;
    }

    let mut entries = Vec::new();
    loop {
        entries.push(Entry {
            name: data.name_string(),
            size: data.size(),
            is_directory: data.is_directory(),
            timestamp: data.write_time(),
        });
        let mut next = Win32FindData::zeroed();
        // SAFETY: the handle is valid and `next` is a valid out parameter.
        if unsafe { FindNextFileW(handle, &mut next) } == 0 {
            break;
        }
        data = next;
    }
    // SAFETY: the handle came from `FindFirstFileW`.
    unsafe { FindClose(handle) };
    Some(entries)
}

/// Read a whole file, or return `None` when it cannot be opened.
pub fn read(path: &str) -> Option<Vec<u8>> {
    let wide = to_wide(path);
    // SAFETY: `wide` is NUL terminated; the other arguments are the documented
    // values for "open an existing file for reading".
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return None;
    }

    let mut high = 0u32;
    // SAFETY: the handle is valid.
    let low = unsafe { GetFileSize(handle, &mut high) };
    let size = (u64::from(high) << 32) | u64::from(low);

    let mut buffer = alloc::vec![0u8; size as usize];
    let mut read = 0u32;
    // SAFETY: `buffer` is valid for its length.
    let ok = unsafe {
        ReadFile(handle, buffer.as_mut_ptr(), buffer.len() as u32, &mut read, core::ptr::null_mut())
    };
    // SAFETY: the handle came from `CreateFileW`.
    unsafe { CloseHandle(handle) };

    if ok == 0 {
        return None;
    }
    buffer.truncate(read as usize);
    Some(buffer)
}

/// Whether `path` exists and is a directory.
pub fn is_directory(path: &str) -> bool {
    list(path).is_some()
}

/// Whether a file exists.
pub fn exists(path: &str) -> bool {
    let wide = to_wide(path);
    // SAFETY: `wide` is NUL terminated.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return false;
    }
    // SAFETY: the handle came from `CreateFileW`.
    unsafe { CloseHandle(handle) };
    true
}

/// The size of a file, or `None` when it cannot be opened.
pub fn size(path: &str) -> Option<u64> {
    let wide = to_wide(path);
    // SAFETY: `wide` is NUL terminated.
    let handle: Handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            0,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if handle as isize == -1 {
        return None;
    }
    let mut high = 0u32;
    // SAFETY: the handle is valid.
    let low = unsafe { GetFileSize(handle, &mut high) };
    // SAFETY: the handle came from `CreateFileW`.
    unsafe { CloseHandle(handle) };
    Some((u64::from(high) << 32) | u64::from(low))
}
