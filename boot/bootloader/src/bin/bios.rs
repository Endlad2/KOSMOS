//! BIOS stage 2 entry point.
//!
//! The fasm stage 2 jumps here in long mode with a flat 4 GiB identity map,
//! interrupts disabled and a valid stack.  This file is linked at
//! [`STAGE2_LOAD_ADDR`] as a flat binary and is placed on the disk right after
//! the 32 KiB fasm stage 2.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use kosmos_bootinfo::{BootInfo, STAGE2_LOAD_ADDR};

extern "C" {
    static __bss_start: u8;
    static __bss_end: u8;
}

/// Physical address this image is linked at, checked against the protocol.
const _: () = assert!(STAGE2_LOAD_ADDR == 0x1_0000);

/// Zero the `.bss` section: the flat binary we were loaded from does not carry
/// it, and we cannot rely on the firmware having cleared that memory.
unsafe fn zero_bss() {
    let start = core::ptr::addr_of!(__bss_start) as *mut u8;
    let end = core::ptr::addr_of!(__bss_end) as *mut u8;
    let mut p = start;
    while p < end {
        core::ptr::write_volatile(p, 0);
        p = p.add(1);
    }
}

/// Rust entry point.
#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // SAFETY: we are the only code running, and `.bss` is inside our image.
    unsafe { zero_bss() };

    let info: &'static BootInfo = kosmos_bootloader::bios::boot();
    kosmos_bootloader::finish(info)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    // The logging sink may not be installed yet, and a panic here is fatal.
    loop {
        // SAFETY: halting a CPU in ring 0 is always fine.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
