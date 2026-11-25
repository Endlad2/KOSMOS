//! KOSMOS boot loader.
//!
//! # Structure
//!
//! ```text
//! boot/bootloader            <- this crate: dispatch by architecture + common logic
//!   amd64/                   <- x86_64 platform crate
//!     bios/                  <- legacy BIOS implementation (fasm + Rust)
//!     uefi/                  <- UEFI implementation (uefi-rs)
//! ```
//!
//! The first thing this file does is pick the platform crate for the target we
//! are being compiled for.  Everything below that is firmware independent.
//!
//! # Boot contract
//!
//! A platform implementation returns a `&'static BootInfo` describing the
//! machine.  [`finish`] then validates it and transfers control to the kernel
//! entry point.  The kernel is a plain identity mapped image linked at
//! [`KERNEL_LOAD_ADDR`](kosmos_bootinfo::KERNEL_LOAD_ADDR).

#![no_std]

// ---------------------------------------------------------------------------
// Platform selection
// ---------------------------------------------------------------------------
#[cfg(not(target_arch = "x86_64"))]
compile_error!("KOSMOS boot loader currently only supports x86_64");

#[cfg(target_arch = "x86_64")]
pub use kosmos_bootloader_amd64 as arch;

#[cfg(feature = "bios")]
pub use kosmos_bootloader_amd64::bios;

#[cfg(feature = "uefi")]
pub use kosmos_bootloader_amd64::uefi;

#[cfg(all(feature = "bios", feature = "uefi"))]
compile_error!("enable exactly one of the `bios` and `uefi` features");

// With neither feature enabled this crate still compiles (so that a host
// `cargo build --workspace` works); both binaries are `required-features`
// gated, so there is nothing to link.

// ---------------------------------------------------------------------------
// Firmware independent logic
// ---------------------------------------------------------------------------
use kosmos_bootinfo::{BootInfo, PixelFormat};
use kosmos_log::kprintln;

/// A kernel entry point: receives the boot information and never returns.
///
/// The ABI is spelled out as `sysv64` rather than `C` on purpose.  The UEFI
/// target (`x86_64-unknown-uefi`) uses the Windows x64 calling convention for
/// `extern "C"`, while the kernel is a bare metal `x86_64-unknown-none` image
/// built for SysV.  Naming the ABI explicitly on both sides is what keeps the
/// hand-off working no matter which firmware loaded us.
pub type KernelEntry = extern "sysv64" fn(*const BootInfo) -> !;

/// Print a short summary of what the platform code found.
fn report(info: &BootInfo) {
    kprintln!();
    kprintln!("  boot     : {:?}", info.kind());
    kprintln!("  kernel   : {:#x} ({} KiB)", info.kernel_base, info.kernel_size / 1024);
    match info.framebuffer.is_valid() {
        true => kprintln!(
            "  video    : {}x{}x{} @ {:#x} ({:?})",
            info.framebuffer.width,
            info.framebuffer.height,
            info.framebuffer.bpp,
            info.framebuffer.address,
            info.framebuffer.format
        ),
        false => kprintln!("  video    : none (serial only)"),
    }
    kprintln!("  memory   : {} MiB usable in {} regions", info.usable_bytes() / (1024 * 1024), info.memory_map_len);
    if info.rsdp != 0 {
        kprintln!("  acpi     : RSDP @ {:#x}", info.rsdp);
    } else {
        kprintln!("  acpi     : RSDP not found");
    }
    kprintln!();
}

/// Validate the boot information, report it and jump to the kernel.
///
/// This function never returns: on failure it parks the CPU with interrupts
/// disabled after printing the reason.
pub fn finish(info: &'static BootInfo) -> ! {
    kprintln!();
    kprintln!("KOSMOS boot loader");

    if let Err(err) = info.validate() {
        kprintln!("boot info is invalid: {err}");
        halt();
    }

    report(info);

    let entry_addr = if info.kernel_entry != 0 { info.kernel_entry } else { info.kernel_base };
    kprintln!("jumping to kernel at {entry_addr:#x}");

    // SAFETY: the platform implementation has placed a valid kernel image at
    // `entry_addr` and `info` lives in static memory for the rest of time.
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
        let entry: KernelEntry = core::mem::transmute(entry_addr as *const ());
        entry(info as *const BootInfo);
    }
}

/// Park the current CPU forever.
pub fn halt() -> ! {
    loop {
        // SAFETY: `hlt` is always safe to execute in a privileged context.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}

/// Pixel format detection helper shared by the platform crates.
pub fn pixel_format_from_masks(red: u32, green: u32, blue: u32) -> PixelFormat {
    // A 32bpp little endian pixel with the red channel in the lowest byte is
    // laid out B,G,R,X in memory.
    if red < green && green < blue {
        PixelFormat::Bgr
    } else if blue < green && green < red {
        PixelFormat::Rgb
    } else {
        PixelFormat::Unknown
    }
}
