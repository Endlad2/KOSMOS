//! Memory management.
//!
//! Three layers, each independent of the others:
//!
//! * [`frames`] hands out 4 KiB physical frames and knows nothing about
//!   virtual memory,
//! * [`paging`] owns the page tables and maps virtual to physical addresses,
//! * [`heap`] builds an allocator for kernel objects on top of the first two.
//!
//! Only [`init`] ties them together.

pub mod frames;
pub mod heap;
pub mod paging;

use kosmos_bootinfo::BootInfo;
use kosmos_log::kinfo;

/// Size of a 4 KiB page.
pub const PAGE_SIZE: u64 = 4096;

/// Bring up the physical allocator, take over the page tables and start the
/// kernel heap.
pub fn init(boot_info: &BootInfo) {
    let stats = frames::init(boot_info);

    // The framebuffer is memory mapped I/O: it must never be handed out as RAM.
    if boot_info.framebuffer.is_valid() {
        let fb = boot_info.framebuffer;
        let len = u64::from(fb.pitch) * u64::from(fb.height);
        paging::reserve_physical(fb.address, len);
    }

    paging::init();

    // Start with 1 MiB of heap: enough for the object manager and the file
    // system cache to get going, small enough that a machine with little RAM
    // still boots.
    heap::init(1024 * 1024);

    kinfo!(
        "memory ready: {} frames free of {}, heap {} KiB used",
        frames::free_frames(),
        stats.total,
        heap::allocated_bytes() / 1024
    );
}
