//! x86_64 boot loader platform crate.
//!
//! Both firmware implementations live in their own crates and expose exactly
//! the same interface, so the firmware independent code above this layer does
//! not have to care which one is linked in:
//!
//! ```ignore
//! pub fn boot() -> &'static BootInfo
//! ```
//!
//! The `bios` and `uefi` features select the implementation at build time;
//! `kosmos_build.py` enables the right one.

#![no_std]

#[cfg(feature = "bios")]
pub use kosmos_bootloader_amd64_bios as bios;

#[cfg(feature = "uefi")]
pub use kosmos_bootloader_amd64_uefi as uefi;
