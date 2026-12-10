//! Per-process C runtime settings, exit handlers and signal dispositions.
use crate::{
    base_api::GetCurrentProcessId,
    module::{user_callback, with_host},
    msvcrt::{c_free, c_malloc},
    types::*,
};
use alloc::vec::Vec;

struct Process {
    id: u32,
    kind: i32,
    exits: Vec<usize>,
    signals: Vec<(i32, usize)>,
    matherr: usize,
    locale: usize,
    unsigned_fields: bool,
    filter: usize,
}
static mut STATES: Vec<Process> = Vec::new();

fn state() -> &'static mut Process {
    let owner = GetCurrentProcessId();
    let states = unsafe { &mut *core::ptr::addr_of_mut!(STATES) };
    if let Some(i) = states.iter().position(|p| p.id == owner) {
        return &mut states[i];
    }
    states.push(Process {
        id: owner,
        kind: 0,
        exits: Vec::new(),
        signals: Vec::new(),
        matherr: 0,
        locale: 0,
        unsigned_fields: false,
        filter: 0,
    });
    states.last_mut().unwrap()
}

pub fn cleanup(owner: u32) {
    let states = unsafe { &mut *core::ptr::addr_of_mut!(STATES) };
    if let Some(i) = states.iter().position(|p| p.id == owner) {
        let process = states.swap_remove(i);
        if process.locale != 0 {
            c_free(process.locale as LPVOID);
        }
    }
}

pub extern "win64" fn set_app_type(kind: i32) {
    if (0..=2).contains(&kind) {
        state().kind = kind;
    }
}

pub extern "win64" fn lconv_init() -> i32 {
    let p = state();
    p.unsigned_fields = true;
    if p.locale != 0 {
        unsafe {
            (p.locale as *mut u8).add(80).write_bytes(255, 8);
        }
    }
    0
}

pub extern "win64" fn localeconv() -> LPVOID {
    let p = state();
    if p.locale == 0 {
        let ptr = c_malloc(96).cast::<u8>();
        if ptr.is_null() {
            return core::ptr::null_mut();
        }
        unsafe {
            ptr.write_bytes(0, 96);
            ptr.add(88).write(b'.');
            ptr.cast::<usize>().write(ptr.add(88) as usize);
            for slot in 1..10 {
                ptr.cast::<usize>().add(slot).write(ptr.add(89) as usize);
            }
            ptr.add(80)
                .write_bytes(if p.unsigned_fields { 255 } else { 127 }, 8);
        }
        p.locale = ptr as usize;
    }
    p.locale as LPVOID
}

pub extern "win64" fn atexit(callback: usize) -> i32 {
    if !with_host(|h| h.user_buffer(callback, 1)) {
        return -1;
    }
    state().exits.push(callback);
    0
}

pub extern "win64" fn cexit() {
    while let Some(callback) = { state().exits.pop() } {
        user_callback(callback, [0; 4]);
    }
}

pub extern "win64" fn set_matherr(callback: usize) {
    if callback == 0 || with_host(|h| h.user_buffer(callback, 1)) {
        state().matherr = callback;
    }
}

/// Honour a custom _matherr handler for the domain/overflow return cases.
pub fn math_result(name: &str, x: f64, y: f64, result: f64) -> f64 {
    if !x.is_finite() || !y.is_finite() || result.is_finite() {
        return result;
    }
    let callback = state().matherr;
    if callback == 0 {
        return result;
    }
    let memory = c_malloc(40 + name.len() + 1).cast::<u64>();
    if memory.is_null() {
        return result;
    }
    unsafe {
        memory.write(if result.is_nan() { 1 } else { 3 });
        let string = memory.add(5).cast::<u8>();
        core::ptr::copy_nonoverlapping(name.as_ptr(), string, name.len());
        string.add(name.len()).write(0);
        memory.add(1).write(string as u64);
        memory.add(2).write(x.to_bits());
        memory.add(3).write(y.to_bits());
        memory.add(4).write(result.to_bits());
    }
    let handled = user_callback(callback, [memory as u64, 0, 0, 0]).unwrap_or(0) as i32;
    let retval = if handled != 0 {
        f64::from_bits(unsafe { memory.add(4).read() })
    } else {
        result
    };
    c_free(memory.cast());
    retval
}

pub extern "win64" fn signal(number: i32, action: usize) -> usize {
    if !matches!(number, 2 | 4 | 8 | 11 | 15 | 21 | 22)
        || (action > 1 && !with_host(|h| h.user_buffer(action, 1)))
    {
        return usize::MAX;
    }
    let p = state();
    if let Some((_, handler)) = p.signals.iter_mut().find(|(sig, _)| *sig == number) {
        return core::mem::replace(handler, action);
    }
    p.signals.push((number, action));
    0
}

pub extern "win64" fn raise(number: i32) -> i32 {
    if !matches!(number, 2 | 4 | 8 | 11 | 15 | 21 | 22) {
        return -1;
    }
    match signal(number, 0) {
        0 => with_host(|h| h.exit_process(3)),
        1 => {
            signal(number, 1);
        }
        callback => {
            user_callback(callback, [number as u64, 0, 0, 0]);
        }
    }
    0
}

pub fn exception_filter() -> usize {
    state().filter
}

pub extern "win64" fn set_filter(filter: usize) -> usize {
    if filter != 0 && !with_host(|h| h.user_buffer(filter, 1)) {
        return 0;
    }
    core::mem::replace(&mut state().filter, filter)
}

// The trap bridge applies this to the saved user environment, not to the
// kernel's current FPU registers. Bit 5 of the export's ABI tags the request.
pub extern "win64" fn request_fpreset() {}
