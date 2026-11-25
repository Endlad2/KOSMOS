//! KOSMOS legacy BIOS boot loader - Rust half.
//!
//! # How we get here
//!
//! 1. The firmware loads `stage1.asm` (512 bytes) at `0000:7C00`.
//! 2. Stage 1 loads `stage2.asm` (exactly 32 KiB) *plus* this Rust stage 2
//!    image right after it, and jumps to `0000:8000`.
//! 3. `stage2.asm` collects the E820 map and the VBE mode, finds the RSDP,
//!    builds identity page tables for the first 4 GiB and enters long mode,
//!    leaving a [`BiosHandoff`] block at [`BiosHandoff::ADDR`].
//! 4. Control arrives at `_start` of `src/bin/bios.rs`, which calls [`boot`].
//!
//! # What we do here
//!
//! Read the hand-off block, load the kernel image from disk with our own ATA
//! driver, translate everything into a [`BootInfo`] and return it.  The
//! firmware independent code above this crate validates it and jumps to the
//! kernel.

#![no_std]

use kosmos_bootinfo::{
    BiosHandoff, BootInfo, BootKind, FramebufferInfo, MemoryKind, MemoryRegion, PixelFormat,
    KERNEL_LOAD_ADDR,
};
use kosmos_log::{kdebug, kerror, kinfo, kprintln, Console};
use kosmos_port_io::halt;
use kosmos_ata::AtaDrive;
use kosmos_serial::Serial;

/// Lowest physical address we hand out for general use: everything below 1 MiB
/// is either firmware, the IVT/BDA, our own stage 2, the VBE mode info block or
/// the page tables.
const LOW_MEMORY_END: u64 = 0x0010_0000;

/// Highest physical address the fasm stage 2 identity maps.
const IDENTITY_MAP_END: u64 = 0x1_0000_0000;

/// The serial console, in static storage so that the reference we hand to the
/// logging facility lives forever.
static mut SERIAL: Option<Serial> = None;

/// The one and only boot information block.  It lives in `.bss` of this image,
/// which is loaded at a fixed physical address, so the reference we hand to the
/// kernel stays valid after the jump.
static mut BOOT_INFO: BootInfo = BootInfo::empty();

/// Load the kernel image, build the boot information and hand it over.
pub fn boot() -> &'static BootInfo {
    // SAFETY: called exactly once, from the entry point, on a single CPU.
    unsafe {
        SERIAL = Some(Serial::init());
        kosmos_log::install((*core::ptr::addr_of!(SERIAL)).as_ref().unwrap() as &'static dyn Console);
    }

    kprintln!();
    kprintln!("KOSMOS stage2 (Rust, long mode)");

    // SAFETY: the fasm stage 2 placed a hand-off block at this fixed address
    // before jumping here.
    let handoff: &BiosHandoff = unsafe { &*(BiosHandoff::ADDR as *const BiosHandoff) };
    if !handoff.is_valid() {
        kerror!("no BIOS hand-off block at {:#x}", BiosHandoff::ADDR);
        kosmos_port_io::interrupts_disable();
        loop {
            halt();
        }
    }
    kinfo!(
        "handoff: lba={} sectors={} size={} bytes drive={:#x}",
        handoff.kernel_lba,
        handoff.kernel_sectors,
        handoff.kernel_size,
        handoff.boot_drive
    );

    load_kernel(handoff);
    let info = build_boot_info(handoff);

    kinfo!("stage2 done, kernel loaded");
    info
}

/// Read the kernel image from disk into its link address.
fn load_kernel(handoff: &BiosHandoff) {
    let mut disk = match AtaDrive::first_disk() {
        Some(disk) => disk,
        None => {
            kerror!("no ATA disk found");
            loop {
                halt();
            }
        }
    };
    kdebug!("disk: {} sectors, lba48={}", disk.sectors, disk.supports_lba48);

    let offset = u64::from(handoff.kernel_lba) * 512;
    let size = handoff.kernel_size as usize;
    let dest = KERNEL_LOAD_ADDR as *mut u8;

    // SAFETY: the kernel link address is free memory that nothing else uses,
    // and `size` comes from the build tool.
    match unsafe { disk.read_bytes(offset, size, dest) } {
        Ok(()) => kinfo!("loaded {} bytes from disk offset {:#x} to {:#x}", size, offset, dest as u64),
        Err(err) => {
            kerror!("failed to load kernel: {:?}", err);
            loop {
                halt();
            }
        }
    }
}

/// Translate the firmware data into a [`BootInfo`].
fn build_boot_info(handoff: &BiosHandoff) -> &'static BootInfo {
    // SAFETY: single threaded boot, no other reference to BOOT_INFO exists yet.
    let info: &'static mut BootInfo =
        unsafe { &mut *core::ptr::addr_of_mut!(BOOT_INFO) };

    *info = BootInfo::empty();
    info.boot_kind = BootKind::Bios as u32;
    info.kernel_base = KERNEL_LOAD_ADDR;
    info.kernel_entry = KERNEL_LOAD_ADDR;
    info.kernel_size = u64::from(handoff.kernel_size);
    info.rsdp = handoff.rsdp;
    info.set_cmdline("boot=bios");

    // --- memory map -------------------------------------------------------
    // SAFETY: the fasm stage 2 filled in a valid E820 array.
    let e820 = unsafe { handoff.e820() };
    if e820.is_empty() {
        kerror!("empty E820 map");
    }
    for entry in e820 {
        let mut region = entry.to_region();
        if region.kind == MemoryKind::Usable as u32 {
            // Low memory belongs to the firmware and to us.
            if region.base < LOW_MEMORY_END {
                let cut = LOW_MEMORY_END - region.base;
                if cut >= region.len {
                    continue;
                }
                region.base = LOW_MEMORY_END;
                region.len -= cut;
            }
            // Everything above the identity map is unreachable.
            if region.base >= IDENTITY_MAP_END {
                continue;
            }
            if region.end() > IDENTITY_MAP_END {
                region.len = IDENTITY_MAP_END - region.base;
            }
        }
        info.push_region(region);
    }

    // Explicitly protect everything we are using ourselves.
    info.push_region(MemoryRegion {
        base: 0,
        len: LOW_MEMORY_END,
        kind: MemoryKind::Reserved as u32,
        _pad: 0,
    });
    info.push_region(MemoryRegion {
        base: KERNEL_LOAD_ADDR,
        len: (info.kernel_size + 0xFFF) & !0xFFF,
        kind: MemoryKind::Reserved as u32,
        _pad: 0,
    });

    // --- framebuffer ------------------------------------------------------
    info.framebuffer = framebuffer(handoff);
    if info.framebuffer.is_valid() {
        let size = u64::from(info.framebuffer.pitch) * u64::from(info.framebuffer.height);
        info.push_region(MemoryRegion {
            base: info.framebuffer.address,
            len: size,
            kind: MemoryKind::Reserved as u32,
            _pad: 0,
        });
    }

    // --- ACPI -------------------------------------------------------------
    if info.rsdp != 0 {
        info.push_region(MemoryRegion {
            base: info.rsdp & !0xFFF,
            len: 0x1000,
            kind: MemoryKind::Acpi as u32,
            _pad: 0,
        });
    }

    info
}

/// Decode the VBE mode information block the fasm stage 2 left behind.
fn framebuffer(handoff: &BiosHandoff) -> FramebufferInfo {
    if handoff.vbe_mode == 0xFFFF || handoff.vbe_mode_info == 0 {
        return FramebufferInfo::empty();
    }
    let base = handoff.vbe_mode_info as *const u8;

    // SAFETY: the fasm stage 2 filled a 256 byte VBE mode info block at this
    // address, and it is identity mapped.
    unsafe {
        let width = read_u16(base, 0x12) as u32;
        let height = read_u16(base, 0x14) as u32;
        let pitch = read_u16(base, 0x10) as u32;
        let bpp = *base.add(0x19) as u32;
        let phys = read_u32(base, 0x28);
        let red_pos = *base.add(0x20);
        let green_pos = *base.add(0x22);
        let blue_pos = *base.add(0x24);

        let format = match (red_pos, green_pos, blue_pos) {
            (16, 8, 0) => PixelFormat::Bgr,
            (0, 8, 16) => PixelFormat::Rgb,
            _ => PixelFormat::Unknown,
        };

        FramebufferInfo { address: u64::from(phys), width, height, pitch, bpp, format, _pad: 0 }
    }
}

/// # Safety
/// `base` must point to at least `offset + 2` readable bytes.
unsafe fn read_u16(base: *const u8, offset: usize) -> u16 {
    u16::from_le_bytes([*base.add(offset), *base.add(offset + 1)])
}

/// # Safety
/// `base` must point to at least `offset + 4` readable bytes.
unsafe fn read_u32(base: *const u8, offset: usize) -> u32 {
    u32::from_le_bytes([
        *base.add(offset),
        *base.add(offset + 1),
        *base.add(offset + 2),
        *base.add(offset + 3),
    ])
}
