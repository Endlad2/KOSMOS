//! System call policy.
//!
//! The mechanism lives in `arch::cpu::syscall`: it owns the interrupt gate, the
//! register frame and the trap into the kernel.  This module decides what the
//! calls *mean*, and is therefore portable.
//!
//! The ABI, in short:
//!
//! ```text
//! rax  call number          rdi  argument 1
//! rsi  argument 2           rdx  argument 3
//! rax  return value
//! ```

use kosmos_log::{kdebug, kwarn};

use crate::process;

/// First address that belongs to user space.
pub const USER_MIN: u64 = crate::process::IMAGE_BASE;
/// First address that belongs to the kernel.
pub const USER_MAX: u64 = 0x0000_00FF_0000_0000;

/// System call numbers.
pub mod number {
    /// Terminate the calling process.  `rdi` = exit code.
    pub const EXIT: u64 = 1;
    /// Write to a file descriptor.  `rdi` = fd, `rsi` = buffer, `rdx` = length.
    pub const WRITE: u64 = 2;
    /// Read from a file descriptor.  `rdi` = fd, `rsi` = buffer, `rdx` = length.
    pub const READ: u64 = 3;
    /// Process id of the caller.
    pub const GETPID: u64 = 4;
    /// Milliseconds since boot.
    pub const TICKS: u64 = 5;
    /// Give up the CPU.
    pub const YIELD: u64 = 6;
    pub const CALLBACK_RETURN: u64 = 7;
}

/// Negative return values.
pub mod error {
    /// Bad file descriptor.
    pub const BAD_FD: i64 = -1;
    /// Bad pointer or length.
    pub const FAULT: i64 = -2;
    /// Unknown system call number.
    pub const NO_SYSCALL: i64 = -3;
}

/// Handle one system call, returning the value to put in `rax`.
pub fn dispatch(call: u64, arg0: u64, arg1: u64, arg2: u64) -> i64 {
    match call {
        number::EXIT => process::exit(arg0 as i32),
        number::WRITE => write(arg0 as i32, arg1, arg2 as usize),
        number::READ => read(arg0 as i32, arg1, arg2 as usize),
        number::GETPID => 1,
        number::TICKS => {
            (crate::arch::ticks() * (1000 / crate::arch::cpu::TIMER_HZ as u64)) as i64
        }
        number::YIELD => 0,
        other => {
            kwarn!("unknown system call {other}");
            error::NO_SYSCALL
        }
    }
}

/// Write to a file descriptor.
fn write(fd: i32, pointer: u64, length: usize) -> i64 {
    if fd != 1 && fd != 2 {
        return error::BAD_FD;
    }
    let Some(bytes) = user_pointer(pointer, length) else {
        return error::FAULT;
    };
    // SAFETY: `user_pointer` checked that the whole range is mapped.
    let slice = unsafe { core::slice::from_raw_parts(bytes, length) };
    kosmos_log::write_bytes(slice);
    length as i64
}

/// Read from a file descriptor.
///
/// Reading from the console blocks until at least one byte is available, like a
/// real terminal: a program that asks for input should wait for it, not spin.
fn read(fd: i32, pointer: u64, length: usize) -> i64 {
    if fd != 0 {
        return error::BAD_FD;
    }
    let Some(bytes) = user_pointer(pointer, length) else {
        return error::FAULT;
    };
    if length == 0 {
        return 0;
    }

    // Wait for the first byte with interrupts enabled, so the keyboard can
    // actually deliver it.
    let first = loop {
        if let Some(byte) = crate::arch::cpu::irq::read_char() {
            break byte;
        }
        // SAFETY: the IDT is installed and every unmasked line has a handler.
        unsafe { crate::arch::cpu::enable_interrupts() };
        crate::arch::cpu::halt();
    };

    let mut count = 0usize;
    let mut byte = first;
    loop {
        // SAFETY: `user_pointer` checked the range, and we stay inside it.
        unsafe { core::ptr::write_volatile(bytes.add(count), byte) };
        count += 1;
        if byte == b'\n' || count == length {
            break;
        }
        // Keep waiting for the rest of the line: a program that asked for a
        // line should get a whole line, not whatever happened to be buffered.
        loop {
            if let Some(next) = crate::arch::cpu::irq::read_char() {
                byte = next;
                break;
            }
            // SAFETY: see above.
            unsafe { crate::arch::cpu::enable_interrupts() };
            crate::arch::cpu::halt();
        }
    }
    kdebug!("read {count} bytes from the console");
    count as i64
}

/// Validate a user supplied buffer and return it as a raw pointer.
///
/// Returns `None` when any page of the range is outside user space or is not
/// mapped.  Every page is checked, not just the first one: a buffer that starts
/// in user space and ends in kernel memory is exactly the attack this stops.
pub(crate) fn user_pointer(pointer: u64, length: usize) -> Option<*mut u8> {
    if length == 0 {
        return Some(pointer as *mut u8);
    }
    let end = pointer.checked_add(length as u64)?;
    if pointer < USER_MIN || end > USER_MAX {
        return None;
    }
    let mut page = pointer & !0xFFF;
    while page < end {
        if crate::memory::paging::translate(page).is_none() {
            return None;
        }
        page += crate::memory::paging::PAGE_SIZE;
    }
    Some(pointer as *mut u8)
}
