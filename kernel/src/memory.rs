//! Physical memory management.
//!
//! Turns the boot loader's memory map into a frame allocator.  This module is
//! architecture independent: it only deals with physical page numbers.

use kosmos_bootinfo::{BootInfo, MemoryKind};
use kosmos_log::{kinfo, kwarn};

/// Size of one physical frame.
pub const PAGE_SIZE: u64 = 4096;

/// Highest physical address the kernel can address with the initial identity
/// map the boot loaders install.
const MAX_PHYSICAL: u64 = 0x1_0000_0000;

/// Total usable physical memory in bytes.
static mut USABLE_BYTES: u64 = 0;
/// Total number of physical frames we track.
static mut TOTAL_FRAMES: u64 = 0;

/// Initialise the physical allocator from the boot information.
pub fn init(boot_info: &BootInfo) {
    let mut usable = 0u64;
    let mut highest = 0u64;
    for region in boot_info.regions() {
        if region.kind != MemoryKind::Usable as u32 {
            continue;
        }
        let end = region.end().min(MAX_PHYSICAL);
        if end <= region.base {
            continue;
        }
        usable += end - region.base;
        highest = highest.max(end);
    }
    if usable == 0 {
        kwarn!("no usable memory reported");
    }
    // SAFETY: single threaded init.
    unsafe {
        USABLE_BYTES = usable;
        TOTAL_FRAMES = highest / PAGE_SIZE;
    }
    kinfo!(
        "physical memory: {} MiB usable, {} frames below {:#x}",
        usable / (1024 * 1024),
        unsafe { TOTAL_FRAMES },
        highest
    );
}

/// Total usable physical memory in bytes.
pub fn usable_bytes() -> u64 {
    // SAFETY: written once during init.
    unsafe { USABLE_BYTES }
}

/// Number of physical frames the allocator can hand out.
pub fn total_frames() -> u64 {
    // SAFETY: written once during init.
    unsafe { TOTAL_FRAMES }
}
