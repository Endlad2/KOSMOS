//! UEFI entry point.
//!
//! Compiled for `x86_64-unknown-uefi` and installed on the EFI system
//! partition as `\EFI\BOOT\BOOTX64.EFI`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;
use uefi::prelude::*;

/// UEFI application entry point.
///
/// `uefi::entry` wraps this function in the real `efi_main`, sets up the global
/// system table and image handle and then calls us.
#[entry]
fn main() -> Status {
    let info: &'static kosmos_bootinfo::BootInfo = kosmos_bootloader::uefi::boot();
    kosmos_bootloader::finish(info)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        // SAFETY: halting a CPU in ring 0 is always fine.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
