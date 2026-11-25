//! KOSMOS kernel.
//!
//! # Structure
//!
//! ```text
//! kernel/            <- this crate: architecture dispatch + portable core
//!   amd64/           <- x86_64 platform crate (cpu, fb)
//! ```
//!
//! The very first thing below the dispatch is firmware/architecture
//! independent: memory management, scheduling, the object manager and the
//! Win32 subsystem all live above this line and are shared by every
//! architecture we ever support.

#![no_std]

pub mod console;
pub mod memory;

#[cfg(target_arch = "x86_64")]
pub use kosmos_kernel_amd64 as arch;

#[cfg(not(target_arch = "x86_64"))]
compile_error!("KOSMOS currently only has an x86_64 kernel port");

use kosmos_bootinfo::{BootInfo, MemoryKind};
use kosmos_log::{kinfo, kprintln};

/// Kernel entry point, called from `_start` with a fully set up stack.
pub fn kmain(boot_info: &'static BootInfo) -> ! {
    console::init();

    if let Err(err) = boot_info.validate() {
        kprintln!("invalid boot information: {err}");
        kprintln!("refusing to continue");
        arch::cpu::halt_forever();
    }

    kprintln!();
    kprintln!("KOSMOS kernel");
    kprintln!("=============");
    kinfo!("boot protocol {:?} v{}", boot_info.kind(), boot_info.version);
    kinfo!(
        "kernel image {:#x}..{:#x}",
        boot_info.kernel_base,
        boot_info.kernel_base + boot_info.kernel_size
    );
    kinfo!("command line: {:?}", boot_info.cmdline());

    // Architecture specific bring-up: descriptors, interrupts, timer.
    let framebuffer = arch::init(boot_info);
    match framebuffer {
        Some(console) => {
            console::attach_framebuffer(console);
            kinfo!("framebuffer console {}x{} cells", console.columns(), console.rows());
        }
        None => kinfo!("no framebuffer, serial console only"),
    }

    report_memory(boot_info);

    memory::init(boot_info);

    arch::start_interrupts();
    kinfo!("interrupts enabled");

    idle_loop()
}

/// Print the memory map the boot loader handed us.
fn report_memory(boot_info: &BootInfo) {
    let mut usable = 0u64;
    let mut regions = 0usize;
    for region in boot_info.regions() {
        if region.kind == MemoryKind::Usable as u32 {
            usable += region.len;
            regions += 1;
        }
    }
    kinfo!("usable memory: {} MiB in {regions} regions", usable / (1024 * 1024));
    // Print the largest few regions rather than all of them: firmware maps
    // often contain dozens of tiny fragments, and the full list would push
    // everything else off the screen.
    let mut largest: [(u64, u64); 6] = [(0, 0); 6];
    for region in boot_info.regions() {
        if region.kind != MemoryKind::Usable as u32 {
            continue;
        }
        // Insert into the sorted list of the largest regions.
        for slot in largest.iter_mut() {
            if region.len > slot.1 {
                *slot = (region.base, region.len);
                break;
            }
        }
    }
    for (base, len) in largest.iter().filter(|(_, len)| *len != 0) {
        kinfo!("  {:#012x}..{:#012x} Usable", base, base + len);
    }
}

/// Do nothing, but do it on a timer so that we can see the machine is alive.
fn idle_loop() -> ! {
    let mut last_report = 0u64;
    loop {
        arch::cpu::halt();
        let ticks = arch::ticks();
        if ticks >= last_report + 500 {
            last_report = ticks;
            kinfo!("{} ticks, idle", ticks);
        }
    }
}
