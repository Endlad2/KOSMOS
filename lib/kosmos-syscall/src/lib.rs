//! User space side of the KOSMOS system call interface.
//!
//! Programs built for KOSMOS link this crate to talk to the kernel.  The
//! wrapper functions are the only place that knows about `int 0x80` and the
//! register convention, so a program written against this crate keeps working
//! when the kernel switches to `syscall`/`sysret`, or to a completely different
//! instruction on another architecture.
//!
//! ```ignore
//! use kosmos_syscall as sys;
//!
//! sys::write(1, b"hello\n");
//! sys::exit(0);
//! ```

#![no_std]

/// Terminate the process with `code`.
pub fn exit(code: i32) -> ! {
    // SAFETY: the kernel never returns from `exit`.
    unsafe {
        syscall0(1, code as u64);
    }
    loop {
        core::hint::spin_loop();
    }
}

/// Write `buffer` to file descriptor `fd`, returning the number of bytes
/// written or a negative error code.
pub fn write(fd: i32, buffer: &[u8]) -> i64 {
    // SAFETY: the kernel validates the pointer and length before touching them.
    unsafe { syscall3(2, fd as u64, buffer.as_ptr() as u64, buffer.len() as u64) as i64 }
}

/// Read into `buffer` from file descriptor `fd`.
pub fn read(fd: i32, buffer: &mut [u8]) -> i64 {
    // SAFETY: see `write`.
    unsafe { syscall3(3, fd as u64, buffer.as_mut_ptr() as u64, buffer.len() as u64) as i64 }
}

/// Identifier of the calling process.
pub fn getpid() -> u64 {
    // SAFETY: no arguments, no pointers.
    unsafe { syscall0(4, 0) }
}

/// Milliseconds since boot.
pub fn ticks() -> u64 {
    // SAFETY: no arguments, no pointers.
    unsafe { syscall0(5, 0) }
}

/// Give up the CPU.
pub fn yield_now() {
    // SAFETY: no arguments, no pointers.
    unsafe {
        syscall0(6, 0);
    }
}

/// Print a string to standard output.
pub fn print(text: &str) {
    write(1, text.as_bytes());
}

/// Enter the kernel with one argument in `rdi`.
///
/// # Safety
/// `number` must be a valid system call number and `arg` must match what it
/// expects.
#[inline]
unsafe fn syscall0(number: u64, arg: u64) -> u64 {
    let result: u64;
    core::arch::asm!(
        "int 0x80",
        inlateout("rax") number => result,
        in("rdi") arg,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    result
}

/// Enter the kernel with three arguments.
///
/// # Safety
/// See [`syscall0`].
#[inline]
unsafe fn syscall3(number: u64, a: u64, b: u64, c: u64) -> u64 {
    let result: u64;
    core::arch::asm!(
        "int 0x80",
        inlateout("rax") number => result,
        in("rdi") a,
        in("rsi") b,
        in("rdx") c,
        lateout("rcx") _,
        lateout("r11") _,
        options(nostack),
    );
    result
}
