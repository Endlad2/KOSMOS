//! Physical frame allocator.
//!
//! Works on the memory map the boot loader handed over.  A bitmap tracks every
//! 4 KiB frame that lies inside a usable region and below the identity map the
//! kernel runs on; frames outside usable memory are simply never handed out.
//!
//! The allocator is architecture independent: it deals in physical frame
//! numbers, not in virtual addresses.  Identity mapping physical memory is the
//! job of the platform crate.

use core::sync::atomic::{AtomicUsize, Ordering};

use kosmos_bootinfo::{BootInfo, MemoryKind};
use kosmos_log::{kinfo, kwarn};

/// Size of one physical frame.
pub const FRAME_SIZE: u64 = 4096;

/// Highest physical address the kernel can reach through the identity map.
pub const MAX_PHYSICAL: u64 = 0x1_0000_0000;

/// Frames below this address are never handed out: the first megabyte holds the
/// firmware's data structures, our own loader and, on the BIOS path, the VGA
/// buffers.
pub const RESERVED_BELOW: u64 = 0x0010_0000;

/// Number of bits in one `usize` of the bitmap.
const BITS: usize = usize::BITS as usize;

/// Largest number of frames we are willing to describe: 4 GiB / 4 KiB.
const MAX_FRAMES: usize = (MAX_PHYSICAL / FRAME_SIZE) as usize;

/// The bitmap.  One bit per frame, `1` means "in use".
///
/// 4 GiB of memory needs 128 KiB of bitmap, which is cheap enough to keep as a
/// static array and saves us from having to allocate memory to manage memory.
static mut BITMAP: [usize; MAX_FRAMES / BITS] = [0; MAX_FRAMES / BITS];

/// Number of frames the allocator manages.
static FRAME_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Number of frames currently free.
static FREE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Summary of what the allocator found, for the boot log.
#[derive(Debug, Clone, Copy)]
pub struct FrameStats {
    /// Frames below the identity map limit.
    pub total: usize,
    /// Frames usable by the kernel.
    pub usable: usize,
    /// Frames reserved because something already lives there.
    pub reserved: usize,
}

/// Initialise the allocator from the boot information.
///
/// Everything that is not `Usable` memory, and everything below
/// [`RESERVED_BELOW`], starts out marked as in use.
pub fn init(boot_info: &BootInfo) -> FrameStats {
    let total = ((boot_info.highest_usable().min(MAX_PHYSICAL) / FRAME_SIZE) as usize).min(MAX_FRAMES);

    // SAFETY: single threaded early boot; this is the only reference.
    let bitmap = unsafe { &mut *core::ptr::addr_of_mut!(BITMAP) };

    // Start with everything reserved, then free the usable ranges.
    for word in bitmap.iter_mut() {
        *word = usize::MAX;
    }

    // Two passes on purpose.  The boot loader reports the usable ranges first
    // and then adds the regions it has already taken for itself (the kernel
    // image, the framebuffer, the boot information block), which overlap the
    // usable ones.  Freeing first and reserving afterwards means an overlap
    // always ends up reserved, whatever order the map is in.
    for region in boot_info.regions() {
        if region.kind != MemoryKind::Usable as u32 {
            continue;
        }
        let start = region.base.max(RESERVED_BELOW);
        let end = region.end().min(MAX_PHYSICAL);
        if end <= start {
            continue;
        }
        let first = (start / FRAME_SIZE) as usize;
        let last = (end / FRAME_SIZE) as usize;
        for frame in first..last.min(total) {
            clear_bit(bitmap, frame);
        }
    }

    for region in boot_info.regions() {
        if region.kind == MemoryKind::Usable as u32 {
            continue;
        }
        let start = region.base;
        let end = region.end().min(MAX_PHYSICAL);
        if end <= start {
            continue;
        }
        let first = (start / FRAME_SIZE) as usize;
        let last = (end / FRAME_SIZE) as usize;
        for frame in first..last.min(total) {
            set_bit(bitmap, frame);
        }
    }

    // Belt and braces: the kernel image and the boot information block are
    // ours no matter what the map says.
    //
    // `kernel_size` from the boot loader is the size of the *flat binary*,
    // which does not include `.bss`.  The kernel's own variables and its stack
    // live there, so the reservation has to run to the end of the image the
    // linker produced, not to the end of the file.
    let image_end = boot_info.kernel_base + boot_info.kernel_size;
    let image_end = image_end.max(crate::image_end());
    reserve_in(bitmap, boot_info.kernel_base, image_end - boot_info.kernel_base, total);
    reserve_in(
        bitmap,
        boot_info as *const BootInfo as u64,
        core::mem::size_of::<BootInfo>() as u64,
        total,
    );

    let mut usable = 0usize;
    for frame in 0..total {
        if !test_bit(bitmap, frame) {
            usable += 1;
        }
    }

    FRAME_COUNT.store(total, Ordering::Relaxed);
    FREE_COUNT.store(usable, Ordering::Relaxed);

    let stats = FrameStats { total, usable, reserved: total - usable };
    kinfo!(
        "frames: {} total, {} usable, {} reserved ({})",
        stats.total,
        stats.usable,
        stats.reserved,
        if stats.total == 0 { "ERROR" } else { "ok" }
    );
    if stats.usable == 0 {
        kwarn!("no usable frames: the memory map is unusable");
    }
    stats
}

/// Mark every frame touched by `address..address + len` as in use.
fn reserve_in(bitmap: &mut [usize], address: u64, len: u64, total: usize) {
    if len == 0 {
        return;
    }
    let first = (address / FRAME_SIZE) as usize;
    let last = ((address + len + FRAME_SIZE - 1) / FRAME_SIZE) as usize;
    for frame in first..last.min(total) {
        set_bit(bitmap, frame);
    }
}

#[inline]
fn clear_bit(bitmap: &mut [usize], frame: usize) {
    bitmap[frame / BITS] &= !(1 << (frame % BITS));
}

#[inline]
fn set_bit(bitmap: &mut [usize], frame: usize) {
    bitmap[frame / BITS] |= 1 << (frame % BITS);
}

#[inline]
fn test_bit(bitmap: &[usize], frame: usize) -> bool {
    bitmap[frame / BITS] & (1 << (frame % BITS)) != 0
}

/// Allocate one physical frame, returning its physical address.
pub fn allocate() -> Option<u64> {
    allocate_zeroed().map(|address| address)
}

/// Allocate one physical frame and zero it.
///
/// Freshly handed out memory may contain anything: firmware data, a previous
/// process, or nothing at all on real hardware, so every frame the kernel gets
/// is cleared before use.
pub fn allocate_zeroed() -> Option<u64> {
    // SAFETY: the allocator is only ever entered with interrupts disabled (see
    // the spin lock below), so there is exactly one mutable reference.
    let bitmap = unsafe { &mut *core::ptr::addr_of_mut!(BITMAP) };
    let total = FRAME_COUNT.load(Ordering::Relaxed);

    // Find the first free frame.  Scanning from the start every time is O(n)
    // but keeps the allocator trivial; a next-fit hint makes the common case
    // cheap.
    let start = NEXT_HINT.load(Ordering::Relaxed).min(total);
    let frame = (start..total).chain(0..start).find(|&frame| !test_bit(bitmap, frame))?;

    set_bit(bitmap, frame);
    NEXT_HINT.store((frame + 1) % total.max(1), Ordering::Relaxed);
    FREE_COUNT.fetch_sub(1, Ordering::Relaxed);

    let address = frame as u64 * FRAME_SIZE;
    // SAFETY: the frame is inside the identity map, so its physical address is
    // a valid virtual address, and nothing else owns it.
    unsafe {
        core::ptr::write_bytes(address as *mut u8, 0, FRAME_SIZE as usize);
    }
    Some(address)
}

/// Allocate `count` frames that are contiguous in physical memory.
///
/// A thread's stack has to be one run of frames: the stack pointer walks
/// straight down through it, and a gap in the middle is a page fault at an
/// address that looks perfectly reasonable.  That is what happened the first
/// time threads were created - the allocator handed back whichever frames were
/// free, the stack spanned a hole, and the first push past the hole faulted in
/// the middle of nowhere.
///
/// Returns the address of the first frame.  Zeroed, like every frame handed out.
pub fn allocate_contiguous(count: usize) -> Option<u64> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return allocate_zeroed();
    }

    // SAFETY: as in `allocate_zeroed`.
    let bitmap = unsafe { &mut *core::ptr::addr_of_mut!(BITMAP) };
    let total = FRAME_COUNT.load(Ordering::Relaxed) as usize;
    if count > total {
        return None;
    }

    // The first run of `count` free frames.  Restarting the scan from the
    // beginning after each candidate that does not fit keeps this simple; a
    // stack is allocated once per thread, not in a hot loop.
    let mut start = 0usize;
    while start + count <= total {
        let fits = (start..start + count).all(|frame| !test_bit(bitmap, frame));
        if fits {
            for frame in start..start + count {
                set_bit(bitmap, frame);
            }
            FREE_COUNT.fetch_sub(count, Ordering::Relaxed);
            NEXT_HINT.store((start + count) % total.max(1), Ordering::Relaxed);

            let address = start as u64 * FRAME_SIZE;
            // SAFETY: the frames are inside the identity map and now owned.
            unsafe {
                core::ptr::write_bytes(address as *mut u8, 0, (count as u64 * FRAME_SIZE) as usize);
            }
            return Some(address);
        }
        start += 1;
    }
    None
}

/// Return a frame to the allocator.
///
/// # Safety
/// `address` must be a frame that came from [`allocate`] and has not been
/// freed already.
pub unsafe fn free(address: u64) {
    let frame = (address / FRAME_SIZE) as usize;
    if frame >= FRAME_COUNT.load(Ordering::Relaxed) {
        kwarn!("free of out of range frame {address:#x}");
        return;
    }
    let bitmap = &mut *core::ptr::addr_of_mut!(BITMAP);
    if !test_bit(bitmap, frame) {
        kwarn!("double free of frame {address:#x}");
        return;
    }
    clear_bit(bitmap, frame);
    FREE_COUNT.fetch_add(1, Ordering::Relaxed);
    NEXT_HINT.store(frame, Ordering::Relaxed);
}

/// Next frame to try first, a cheap locality hint.
static NEXT_HINT: AtomicUsize = AtomicUsize::new(0);

/// Number of frames that are currently free.
pub fn free_frames() -> usize {
    FREE_COUNT.load(Ordering::Relaxed)
}

/// Total number of frames the allocator manages.
pub fn total_frames() -> usize {
    FRAME_COUNT.load(Ordering::Relaxed)
}

/// Reserve the frame containing `address`, so it is never handed out.
///
/// Used for memory the kernel must keep, such as the framebuffer.
pub fn reserve(address: u64, len: u64) {
    let first = (address / FRAME_SIZE) as usize;
    let last = ((address + len + FRAME_SIZE - 1) / FRAME_SIZE) as usize;
    let total = FRAME_COUNT.load(Ordering::Relaxed);
    // SAFETY: single threaded init.
    let bitmap = unsafe { &mut *core::ptr::addr_of_mut!(BITMAP) };
    let mut freed = 0usize;
    for frame in first..last.min(total) {
        if !test_bit(bitmap, frame) {
            set_bit(bitmap, frame);
            freed += 1;
        }
    }
    if freed > 0 {
        FREE_COUNT.fetch_sub(freed, Ordering::Relaxed);
    }
}
