//! Paging.
//!
//! The kernel runs on a flat identity map: virtual address `X` is physical
//! address `X`.  That is the same map the boot loader builds, so nothing has to
//! be relocated when the kernel takes over.  What changes is that the kernel
//! now *owns* the page tables and can grow the map on demand.
//!
//! Layout of a KOSMOS address space:
//!
//! ```text
//! 0x0000_0000_0000_0000 .. 0x0000_0000_0010_0000   firmware, unused
//! 0x0000_0000_0020_0000 .. kernel image
//! 0x0000_0000_...        .. physical memory, identity mapped (2 MiB pages)
//! 0x0000_0000_8000_0000 .. user space (per process)
//! ```
//!
//! Physical memory is mapped with 2 MiB pages, which keeps the tables tiny:
//! 4 GiB needs one page directory of 512 entries.

use core::sync::atomic::{AtomicU64, Ordering};

use kosmos_log::{kinfo, kwarn};

use super::frames;

/// Size of a 4 KiB page.
pub const PAGE_SIZE: u64 = 4096;
/// Size of a 2 MiB huge page.
pub const HUGE_PAGE_SIZE: u64 = 2 * 1024 * 1024;

/// Present.
pub const FLAG_PRESENT: u64 = 1 << 0;
/// Writable.
pub const FLAG_WRITABLE: u64 = 1 << 1;
/// Accessible from ring 3.
pub const FLAG_USER: u64 = 1 << 2;
/// Write through caching.
pub const FLAG_WRITE_THROUGH: u64 = 1 << 3;
/// Disable caching.
pub const FLAG_NO_CACHE: u64 = 1 << 4;
/// Set by the CPU when the page has been read.
pub const FLAG_ACCESSED: u64 = 1 << 5;
/// Set by the CPU when the page has been written.
pub const FLAG_DIRTY: u64 = 1 << 6;
/// 2 MiB page (in a page directory entry).
pub const FLAG_HUGE: u64 = 1 << 7;
/// Global translation, not flushed from the TLB on a CR3 reload.
pub const FLAG_GLOBAL: u64 = 1 << 8;
/// Copy on write.
pub const FLAG_COPY_ON_WRITE: u64 = 1 << 9;

/// The 4 KiB page table entries are physical addresses, so only the low bits
/// are available for flags.
pub const ADDRESS_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Physical address of the kernel's top level page table.
static PML4: AtomicU64 = AtomicU64::new(0);

/// Read the current CR3 register.
pub fn current_cr3() -> u64 {
    let value: u64;
    // SAFETY: reading CR3 in ring 0 is always allowed.
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags)) };
    value
}

/// Load a page table root.
///
/// # Safety
/// `cr3` must be the physical address of a valid PML4 with the kernel mapped.
pub unsafe fn load_cr3(cr3: u64) {
    core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
}

/// Flush one page from the TLB.
///
/// # Safety
/// Only meaningful for addresses that are mapped.
pub unsafe fn flush_page(address: u64) {
    core::arch::asm!("invlpg [{}]", in(reg) address, options(nostack, preserves_flags));
}

/// Take over the page tables the boot loader built.
///
/// The boot loader already identity maps the first 4 GiB with 2 MiB pages, so
/// there is nothing to build here; we only record the root so the rest of the
/// kernel can manipulate the map.
pub fn init() -> u64 {
    let cr3 = current_cr3() & ADDRESS_MASK;
    PML4.store(cr3, Ordering::Relaxed);
    kinfo!("page tables at {cr3:#x} (identity map, 2 MiB pages)");
    cr3
}

/// Physical address of the kernel's page table root.
pub fn kernel_root() -> u64 {
    PML4.load(Ordering::Relaxed)
}

/// Allocate and zero a page table page, returning its physical address.
///
/// Page tables must be 4 KiB aligned, which frames are by construction, and
/// must be cleared, which [`frames::allocate_zeroed`] does.
fn new_table() -> Option<u64> {
    frames::allocate_zeroed()
}

/// Return the page table entry that maps `address`, creating missing tables on
/// the way when `create` is set.
///
/// The last level is not touched: the caller decides whether it wants a 4 KiB
/// page table entry or a huge page entry in the level above.
fn entry_for(root: u64, address: u64, create: bool) -> Option<&'static mut u64> {
    let indices = [
        ((address >> 39) & 0x1FF) as usize, // PML4
        ((address >> 30) & 0x1FF) as usize, // PDPT
        ((address >> 21) & 0x1FF) as usize, // PD
        ((address >> 12) & 0x1FF) as usize, // PT
    ];

    let mut table = root;
    for level in 0..3 {
        // SAFETY: `table` is a physical address that is identity mapped, and
        // we are the only ones modifying it.
        let entries = unsafe { core::slice::from_raw_parts_mut(table as *mut u64, 512) };
        let entry = &mut entries[indices[level]];
        if *entry & FLAG_PRESENT == 0 {
            if !create {
                return None;
            }
            let next = new_table()?;
            // Intermediate tables must be writable and user accessible so that
            // user mappings below them can be too; the leaf decides the actual
            // permissions.
            *entry = next | FLAG_PRESENT | FLAG_WRITABLE | FLAG_USER;
        } else if *entry & FLAG_HUGE != 0 && level < 2 {
            // A huge page already covers this range; callers that need finer
            // granularity have to split it, which we do not do yet.
            kwarn!("address {address:#x} is already covered by a huge page");
            return None;
        }
        table = *entry & ADDRESS_MASK;
    }

    // SAFETY: see above.
    let entries = unsafe { core::slice::from_raw_parts_mut(table as *mut u64, 512) };
    Some(&mut entries[indices[3]])
}

/// Map one 4 KiB page in the current address space.
///
/// # Safety
/// The caller must make sure `virtual_address` is not already in use for
/// something else.
pub unsafe fn map_page(virtual_address: u64, physical_address: u64, flags: u64) -> bool {
    let root = kernel_root();
    match entry_for(root, virtual_address, true) {
        Some(entry) => {
            *entry = (physical_address & ADDRESS_MASK) | (flags & !FLAG_HUGE) | FLAG_PRESENT;
            flush_page(virtual_address);
            true
        }
        None => false,
    }
}

/// Unmap one 4 KiB page in the current address space, returning the frame it
/// pointed at.
///
/// # Safety
/// The caller takes ownership of the returned frame.
pub unsafe fn unmap_page(virtual_address: u64) -> Option<u64> {
    let root = kernel_root();
    let entry = entry_for(root, virtual_address, false)?;
    if *entry & FLAG_PRESENT == 0 {
        return None;
    }
    let physical = *entry & ADDRESS_MASK;
    *entry = 0;
    flush_page(virtual_address);
    Some(physical)
}

/// Translate a virtual address to its physical address using the kernel map.
pub fn translate(virtual_address: u64) -> Option<u64> {
    let root = kernel_root();
    if root == 0 {
        return None;
    }
    let indices = [
        ((virtual_address >> 39) & 0x1FF) as usize,
        ((virtual_address >> 30) & 0x1FF) as usize,
        ((virtual_address >> 21) & 0x1FF) as usize,
        ((virtual_address >> 12) & 0x1FF) as usize,
    ];

    let mut table = root;
    for (level, index) in indices.iter().enumerate() {
        // SAFETY: `table` is an identity mapped page table.
        let entries = unsafe { core::slice::from_raw_parts(table as *const u64, 512) };
        let entry = entries[*index];
        if entry & FLAG_PRESENT == 0 {
            return None;
        }
        if level < 3 && entry & FLAG_HUGE != 0 {
            // A 2 MiB page in the page directory level.
            let base = entry & ADDRESS_MASK & !(HUGE_PAGE_SIZE - 1);
            return Some(base + (virtual_address & (HUGE_PAGE_SIZE - 1)));
        }
        table = entry & ADDRESS_MASK;
    }
    Some(table + (virtual_address & (PAGE_SIZE - 1)))
}

/// Reserve a range of physical memory so the frame allocator never hands it
/// out, for example the framebuffer.
pub fn reserve_physical(address: u64, len: u64) {
    frames::reserve(address, len);
}
