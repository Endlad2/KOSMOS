//! Synchronous Win64 app callbacks run at CPL 3 on their own user stack.
//! Suspending the calling system call lets the callback use Win32 normally.

use crate::arch::cpu::{idt::InterruptFrame, usermode};
use crate::memory::{
    frames,
    paging::{self, PAGE_SIZE},
};
use crate::process::{self, KernelStack};
use alloc::vec::Vec;

const MAX_CALLBACKS: usize = 8;
const STACK_STRIDE: u64 = 2 * 1024 * 1024;
const FIRST_TOP: u64 = process::STACK_TOP - 16 * STACK_STRIDE;

struct Callback {
    thread: Option<kosmos_sched::ThreadId>,
    process_depth: usize,
    return_ip: u64,
    exit: Option<i32>,
}

static mut ACTIVE: Vec<Callback> = Vec::new();

fn context_matches(c: &Callback) -> bool {
    c.thread == crate::thread::current() && c.process_depth == crate::spawn::depth()
}

/// Call a mapped address as a Windows user procedure; never branch to it in
/// supervisor mode. This boundary is shared by USER32 and CRT initializers.
pub(crate) fn invoke(entry: u64, mut args: [u64; 4], payload: Option<&[u8]>) -> Option<u64> {
    if payload.is_some_and(|p| p.len() > PAGE_SIZE as usize - 64) {
        return None;
    }
    crate::syscall::user_pointer(entry, 1)?;
    let depth = unsafe { (*core::ptr::addr_of!(ACTIVE)).len() };
    if depth >= MAX_CALLBACKS {
        return None;
    }
    let top = FIRST_TOP - depth as u64 * STACK_STRIDE;
    let base = top - process::STACK_SIZE;
    let mut mapped = Vec::new();
    for page in (base..=top).step_by(PAGE_SIZE as usize) {
        if paging::translate(page).is_some() {
            release(&mapped);
            return None;
        }
        let Some(frame) = frames::allocate_zeroed() else {
            release(&mapped);
            return None;
        };
        if !unsafe {
            paging::map_page(
                page,
                frame,
                paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
            )
        } {
            unsafe { frames::free(frame) };
            release(&mapped);
            return None;
        }
        mapped.push(page);
    }
    let Some(kernel_stack) = KernelStack::allocate() else {
        release(&mapped);
        return None;
    };
    // Place the Win64 return address and caller shadow space. Only the return
    // stub uses syscall 7; ordinary process termination still uses EXIT.
    let code = [
        0x48u8,
        0x89,
        0xc7,
        0xb8,
        crate::syscall::number::CALLBACK_RETURN as u8,
        0,
        0,
        0,
        0xcd,
        0x80,
    ];
    let rsp = top - 40;
    unsafe {
        (rsp as *mut u64).write(top);
        core::ptr::copy_nonoverlapping(code.as_ptr(), top as *mut u8, code.len());
        if let Some(data) = payload {
            let at = top + 64;
            core::ptr::copy_nonoverlapping(data.as_ptr(), at as *mut u8, data.len());
            args[3] = at;
        }
        (*core::ptr::addr_of_mut!(ACTIVE)).push(Callback {
            thread: crate::thread::current(),
            process_depth: crate::spawn::depth(),
            return_ip: top + code.len() as u64,
            exit: None,
        });
    }
    let value = unsafe { usermode::enter_nested_with_args(entry, rsp, kernel_stack.top, args) };
    let context = unsafe { (*core::ptr::addr_of_mut!(ACTIVE)).pop() }?;
    kernel_stack.release();
    release(&mapped);
    if let Some(exit) = context.exit {
        // Unwind all callback frames belonging to the process before leaving.
        process::exit(exit);
    }
    Some(value)
}

fn release(mapped: &[u64]) {
    for &page in mapped {
        if let Some(frame) = unsafe { paging::unmap_page(page) } {
            unsafe { frames::free(frame) };
        }
    }
}

pub(crate) fn returned(frame: &InterruptFrame) {
    let current = unsafe { (&*core::ptr::addr_of!(ACTIVE)).last() };
    if frame.cs & 3 == 3 && current.is_some_and(|c| context_matches(c) && c.return_ip == frame.rip)
    {
        unsafe { usermode::return_from_user(frame.rdi) }
    }
}

/// If ExitProcess was called inside a callback, unwind it first.
pub(crate) fn propagate_exit(code: i32) {
    let current = unsafe { (&mut *core::ptr::addr_of_mut!(ACTIVE)).last_mut() };
    if let Some(context) = current.filter(|c| context_matches(c)) {
        context.exit = Some(code);
        unsafe { usermode::return_from_user(0) }
    }
}
