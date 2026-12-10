//! Queries against the executable and the system DLLs preloaded by KOSMOS.
//! This is not a general-purpose DLL loader; arbitrary DLLs, init routines and
//! ordinal lookups are not yet supported.

use alloc::string::String;

use crate::kernel32::SetLastError;
use crate::module::with_host;
use crate::types::*;

const ERROR_INVALID_HANDLE: u32 = 6;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_MOD_NOT_FOUND: u32 = 126;
const ERROR_PROC_NOT_FOUND: u32 = 127;

fn read_ascii(pointer: *const u8) -> Option<String> {
    let mut name = String::new();
    with_host(|host| {
        for offset in 0..1024 {
            let at = (pointer as usize).checked_add(offset)?;
            if !host.user_buffer(at, 1) {
                return None;
            }
            match unsafe { *(at as *const u8) } {
                0 => return Some(name),
                b if b.is_ascii() => name.push(char::from(b)),
                _ => return None,
            }
        }
        None
    })
}

fn read_wide(pointer: LPCWSTR) -> Option<String> {
    let mut name = alloc::vec::Vec::new();
    with_host(|host| {
        for offset in 0..1024 {
            let at = (pointer as usize).checked_add(2 * offset)?;
            if !host.user_buffer(at, 2) {
                return None;
            }
            let unit = unsafe { (at as *const u16).read_unaligned() };
            if unit == 0 {
                return String::from_utf16(&name).ok();
            }
            name.push(unit);
        }
        None
    })
}

fn module_handle(name: Option<&str>, pinned_dll: bool) -> HINSTANCE {
    if let Some(base) = with_host(|host| {
        let base = host.module_base(name)?;
        (!pinned_dll || host.is_system_module(base)).then_some(base)
    }) {
        base as HINSTANCE
    } else {
        SetLastError(ERROR_MOD_NOT_FOUND);
        core::ptr::null_mut()
    }
}

pub extern "win64" fn GetModuleHandleA(name: *const u8) -> HINSTANCE {
    if name.is_null() {
        return module_handle(None, false);
    }
    match read_ascii(name) {
        Some(name) => module_handle(Some(&name), false),
        None => {
            SetLastError(ERROR_INVALID_PARAMETER);
            core::ptr::null_mut()
        }
    }
}

pub extern "win64" fn GetModuleHandleW(name: LPCWSTR) -> HINSTANCE {
    if name.is_null() {
        return module_handle(None, false);
    }
    match read_wide(name) {
        Some(name) => module_handle(Some(&name), false),
        None => {
            SetLastError(ERROR_INVALID_PARAMETER);
            core::ptr::null_mut()
        }
    }
}

pub extern "win64" fn LoadLibraryW(name: LPCWSTR) -> HINSTANCE {
    match read_wide(name) {
        Some(name) => module_handle(Some(&name), true),
        None => {
            SetLastError(ERROR_INVALID_PARAMETER);
            core::ptr::null_mut()
        }
    }
}

pub extern "win64" fn FreeLibrary(module: HINSTANCE) -> BOOL {
    // All supported library mappings have a permanent boot-time reference.
    if with_host(|host| host.is_system_module(module as u64)) {
        TRUE
    } else {
        SetLastError(ERROR_INVALID_HANDLE);
        FALSE
    }
}

pub extern "win64" fn GetProcAddress(module: HINSTANCE, name: *const u8) -> LPVOID {
    if name as usize > u16::MAX as usize {
        if let Some(name) = read_ascii(name) {
            if let Some(address) = with_host(|host| host.module_proc(module as u64, &name)) {
                return address as LPVOID;
            }
        }
    }
    SetLastError(ERROR_PROC_NOT_FOUND);
    core::ptr::null_mut()
}

pub extern "win64" fn LoadStringW(
    instance: HINSTANCE,
    id: u32,
    buffer: LPWSTR,
    capacity: i32,
) -> i32 {
    if capacity < 0 {
        return 0;
    }
    with_host(|host| {
        let base = if instance.is_null() {
            host.module_base(None)
        } else {
            Some(instance as u64)
        };
        let resource = base.and_then(|base| host.string_resource(base, id as u16));
        if capacity == 0 {
            let (pointer, length) =
                resource.map_or((0, 0), |(pointer, units)| (pointer, units.len()));
            if host.user_buffer(buffer as usize, core::mem::size_of::<u64>()) {
                unsafe { buffer.cast::<u64>().write_unaligned(pointer) };
                return length as i32;
            }
            return 0;
        }
        let count = resource
            .as_ref()
            .map_or(0, |(_, units)| units.len())
            .min(capacity as usize - 1);
        if !host.user_buffer(buffer as usize, (count + 1) * 2) {
            return 0;
        }
        if let Some((_, units)) = resource {
            for (index, unit) in units[..count].iter().enumerate() {
                unsafe { buffer.add(index).write_unaligned(*unit) };
            }
        }
        unsafe { buffer.add(count).write_unaligned(0) };
        count as i32
    })
}
