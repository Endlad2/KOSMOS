//! Process identity, clocks, locale and startup information.
#![allow(non_snake_case)]
use crate::{kernel32::SetLastError, module::with_host, types::*};
use alloc::{string::String, vec::Vec};

pub(crate) fn load_wide(ptr: LPCWSTR, max: usize) -> Option<String> {
    let mut units = Vec::new();
    with_host(|h| {
        for i in 0..max {
            let at = (ptr as usize).checked_add(i * 2)?;
            if !h.user_buffer(at, 2) {
                return None;
            }
            let unit = unsafe { (at as LPCWSTR).read_unaligned() };
            if unit == 0 {
                return String::from_utf16(&units).ok();
            }
            units.push(unit);
        }
        None
    })
}
pub(crate) fn valid<T>(ptr: *const T) -> bool {
    !ptr.is_null() && with_host(|h| h.user_buffer(ptr as usize, core::mem::size_of::<T>()))
}

pub extern "win64" fn GetCurrentProcessId() -> DWORD {
    with_host(|h| h.process_id())
}
pub extern "win64" fn GetCurrentThreadId() -> DWORD {
    with_host(|h| h.thread_id())
}
pub extern "win64" fn QueryPerformanceCounter(out: *mut i64) -> BOOL {
    if !valid(out) {
        SetLastError(87);
        return FALSE;
    }
    unsafe { out.write_unaligned(with_host(|h| h.uptime_millis()) as i64) };
    TRUE
}
pub extern "win64" fn QueryPerformanceFrequency(out: *mut i64) -> BOOL {
    if !valid(out) {
        SetLastError(87);
        return FALSE;
    }
    unsafe { out.write_unaligned(1000) };
    TRUE
}

fn filetime(year: u16, month: u8, day: u8, hour: u8, minute: u8, second: u8) -> Option<u64> {
    if year < 1601
        || !(1..=12).contains(&month)
        || day == 0
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    const MONTH_LENGTHS: [u8; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let is_leap = |y: u16| y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let mut days = 0u64;
    for y in 1601..year {
        days += 365 + u64::from(is_leap(y));
    }
    for m in 1..month {
        days += u64::from(MONTH_LENGTHS[m as usize - 1]) + u64::from(m == 2 && is_leap(year));
    }
    if day > MONTH_LENGTHS[month as usize - 1] + u8::from(month == 2 && is_leap(year)) {
        return None;
    }
    days += u64::from(day - 1);
    (days * 86400 + u64::from(hour) * 3600 + u64::from(minute) * 60 + u64::from(second))
        .checked_mul(10_000_000)
}

pub extern "win64" fn GetSystemTimeAsFileTime(out: *mut u64) {
    if !valid(out) {
        return;
    }
    let time = with_host(|h| h.system_time())
        .and_then(|d| filetime(d.year, d.month, d.day, d.hour, d.minute, d.second))
        .unwrap_or(0);
    unsafe { out.write_unaligned(time) };
}

#[repr(C)]
pub struct StartupInfo {
    size: u32,
    reserved: LPWSTR,
    desktop: LPWSTR,
    title: LPWSTR,
    x: u32,
    y: u32,
    width: u32,
    height: u32,
    console_cols: u32,
    console_rows: u32,
    fill: u32,
    flags: u32,
    show: u16,
    reserved_bytes: u16,
    reserved_blob: *mut u8,
    stdin: HANDLE,
    stdout: HANDLE,
    stderr: HANDLE,
}

pub extern "win64" fn GetStartupInfoW(info: *mut StartupInfo) {
    if !valid(info) {
        return;
    }
    let mut startup: StartupInfo = unsafe { core::mem::zeroed() };
    startup.size = core::mem::size_of::<StartupInfo>() as u32;
    startup.show = 10; // SW_SHOWDEFAULT, no STARTF_USESHOWWINDOW override.
    startup.stdin = crate::kernel32::GetStdHandle(STD_INPUT_HANDLE);
    startup.stdout = crate::kernel32::GetStdHandle(STD_OUTPUT_HANDLE);
    startup.stderr = crate::kernel32::GetStdHandle(STD_ERROR_HANDLE);
    unsafe { info.write_unaligned(startup) };
}

/// Report the advertised NT Win32 personality, not the kernel's own version.
pub extern "win64" fn GetVersionExW(info: *mut u32) -> BOOL {
    if !valid(info) {
        SetLastError(87);
        return FALSE;
    }
    let bytes = unsafe { info.read_unaligned() } as usize;
    if !matches!(bytes, 276 | 284) || !with_host(|h| h.user_buffer(info as usize, bytes)) {
        SetLastError(87);
        return FALSE;
    }
    unsafe {
        info.cast::<u8>().add(4).write_bytes(0, bytes - 4);
        for (i, value) in [5, 2, 3790, 2].into_iter().enumerate() {
            info.add(i + 1).write_unaligned(value);
        }
        if bytes == 284 {
            info.cast::<u8>().add(282).write(1);
        } // VER_NT_WORKSTATION
    }
    TRUE
}

pub extern "win64" fn GetLocaleInfoW(locale: DWORD, kind: DWORD, out: LPWSTR, len: i32) -> i32 {
    // At present the console, keyboard and number format use en-US.
    if !matches!(locale, 0x0000 | 0x007f | 0x0400 | 0x0409 | 0x0800) || len < 0 {
        SetLastError(87);
        return 0;
    }
    let symbol = match kind {
        0x0e => b'.',
        0x0f => b',',
        _ => {
            SetLastError(1004);
            return 0;
        }
    };
    if len == 0 {
        return 2;
    }
    if len < 2 {
        SetLastError(122);
        return 0;
    }
    if !with_host(|h| h.user_buffer(out as usize, 4)) {
        SetLastError(87);
        return 0;
    }
    unsafe {
        out.write_unaligned(symbol as u16);
        out.add(1).write_unaligned(0);
    }
    2
}

#[cfg(test)]
mod tests {
    #[test]
    fn epochs_and_leap_dates() {
        assert_eq!(super::filetime(1601, 1, 1, 0, 0, 0), Some(0));
        assert_eq!(
            super::filetime(1970, 1, 1, 0, 0, 0),
            Some(116444736000000000)
        );
        assert!(super::filetime(2000, 2, 29, 0, 0, 0).is_some());
        assert!(super::filetime(1900, 2, 29, 0, 0, 0).is_none());
    }
}

struct CriticalSection {
    address: usize,
    process: u32,
    owner: u32,
    count: u32,
}
static mut CRITICAL: Vec<CriticalSection> = Vec::new();

fn critical() -> &'static mut Vec<CriticalSection> {
    unsafe { &mut *core::ptr::addr_of_mut!(CRITICAL) }
}
pub extern "win64" fn InitializeCriticalSection(ptr: LPVOID) {
    if !with_host(|h| h.user_buffer(ptr as usize, 40)) {
        return;
    }
    let process = GetCurrentProcessId();
    let address = ptr as usize;
    if critical()
        .iter()
        .any(|c| c.address == address && c.process == process)
    {
        return;
    }
    unsafe {
        ptr.cast::<u8>().write_bytes(0, 40);
        ptr.cast::<i32>().add(2).write_unaligned(-1); // LockCount starts unlocked
    };
    critical().push(CriticalSection {
        address,
        process,
        owner: 0,
        count: 0,
    });
}
pub extern "win64" fn EnterCriticalSection(ptr: LPVOID) {
    let (process, current) = (GetCurrentProcessId(), GetCurrentThreadId());
    loop {
        let Some(cs) = critical()
            .iter_mut()
            .find(|c| c.process == process && c.address == ptr as usize)
        else {
            return;
        };
        if cs.owner == 0 || cs.owner == current {
            cs.owner = current;
            cs.count = cs.count.saturating_add(1);
            return;
        }
        with_host(|h| h.yield_thread());
    }
}
pub extern "win64" fn LeaveCriticalSection(ptr: LPVOID) {
    let (process, current) = (GetCurrentProcessId(), GetCurrentThreadId());
    if let Some(cs) = critical()
        .iter_mut()
        .find(|c| c.process == process && c.owner == current && c.address == ptr as usize)
    {
        cs.count = cs.count.saturating_sub(1);
        if cs.count == 0 {
            cs.owner = 0;
        }
    }
}
pub extern "win64" fn DeleteCriticalSection(ptr: LPVOID) {
    let process = GetCurrentProcessId();
    critical().retain(|c| c.process != process || c.address != ptr as usize || c.count != 0);
}

#[derive(Default)]
struct Tls {
    owner: u32,
    index: u32,
    values: Vec<(u32, usize)>,
}
static mut TLS: Vec<Tls> = Vec::new();
fn tls() -> &'static mut Vec<Tls> {
    unsafe { &mut *core::ptr::addr_of_mut!(TLS) }
}

pub extern "win64" fn TlsAlloc() -> u32 {
    let owner = GetCurrentProcessId();
    let Some(index) =
        (0..1088).find(|index| !tls().iter().any(|s| s.owner == owner && s.index == *index))
    else {
        SetLastError(8);
        return u32::MAX;
    };
    tls().push(Tls {
        owner,
        index,
        values: Vec::new(),
    });
    index
}
pub extern "win64" fn TlsFree(index: u32) -> BOOL {
    let owner = GetCurrentProcessId();
    let Some(slot) = tls()
        .iter()
        .position(|s| s.index == index && s.owner == owner)
    else {
        SetLastError(87);
        return FALSE;
    };
    tls().swap_remove(slot);
    TRUE
}
pub extern "win64" fn TlsSetValue(index: u32, value: LPVOID) -> BOOL {
    let (owner, thread) = (GetCurrentProcessId(), GetCurrentThreadId());
    let Some(slot) = tls()
        .iter_mut()
        .find(|s| s.index == index && s.owner == owner)
    else {
        SetLastError(87);
        return FALSE;
    };
    if let Some((_, previous)) = slot.values.iter_mut().find(|(t, _)| *t == thread) {
        *previous = value as usize;
    } else {
        slot.values.push((thread, value as usize));
    }
    TRUE
}
pub extern "win64" fn TlsGetValue(index: u32) -> LPVOID {
    let (owner, thread) = (GetCurrentProcessId(), GetCurrentThreadId());
    let Some(slot) = tls().iter().find(|s| s.index == index && s.owner == owner) else {
        SetLastError(87);
        return core::ptr::null_mut();
    };
    SetLastError(0);
    slot.values
        .iter()
        .find(|(t, _)| *t == thread)
        .map_or(core::ptr::null_mut(), |(_, v)| *v as LPVOID)
}
