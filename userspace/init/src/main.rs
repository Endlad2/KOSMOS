//! KOSMOS init.
//!
//! The first program the kernel runs in ring 3.  It has no access to kernel
//! memory, no way to touch hardware, and can only reach the outside world
//! through the system call interface - which is exactly the point: if this runs,
//! the user/kernel boundary works.
//!
//! It is linked as a flat binary at [`IMAGE_BASE`] so that the kernel can map it
//! straight into a process.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use kosmos_syscall as sys;

/// The entry point.
///
/// The linker script places this at the very start of the image, so the kernel
/// can jump to `IMAGE_BASE` directly.
#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    sys::print("KOSMOS init: hello from ring 3\n");
    sys::print("KOSMOS init: this text was printed by a user program\n");

    let mut buffer = [0u8; 64];
    let pid = sys::getpid();
    let start = sys::ticks();

    sys::print("KOSMOS init: reading a line from the console...\n");
    let count = sys::read(0, &mut buffer);
    if count > 0 {
        sys::print("KOSMOS init: you typed: ");
        sys::write(1, &buffer[..count as usize]);
        sys::print("\n");
    } else {
        sys::print("KOSMOS init: no input, continuing\n");
    }

    let elapsed = sys::ticks().saturating_sub(start);
    if pid == 1 {
        sys::print("KOSMOS init: user mode is working, exiting with code 0\n");
        sys::exit(0);
    }

    let _ = elapsed;
    sys::exit(1)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    sys::print("KOSMOS init: panic\n");
    sys::exit(101)
}
