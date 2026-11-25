//! Kernel heap.
//!
//! A first-fit allocator with coalescing, built on top of the physical frame
//! allocator.  The heap is contiguous in *virtual* space and backed by frames
//! that are mapped one at a time as it grows, so a mostly empty heap costs
//! little physical memory.
//!
//! The design is deliberately boring.  It is not the fastest possible
//! allocator; it is the one that is easiest to read and to verify, which
//! matters far more for a kernel of this size.  It implements
//! [`core::alloc::GlobalAlloc`], so the rest of the kernel can use `alloc`'s
//! collections.
//!
//! # Layout
//!
//! The heap is a chain of blocks, each starting with a [`BlockHeader`]:
//!
//! ```text
//! block:  [ header | payload ... ] [ header | payload ... ] ...
//!          ^                          ^
//!          |                          +-- next block, found by adding `size`
//!          +-- 16 byte aligned, so payloads are 16 byte aligned too
//! ```
//!
//! Every block is a multiple of [`MIN_ALIGN`] bytes long, which keeps the
//! chain aligned and makes splitting trivial.

use core::alloc::{GlobalAlloc, Layout};
use core::sync::atomic::{AtomicUsize, Ordering};

use kosmos_log::{kinfo, kwarn};

use super::frames;
use super::paging::{self, PAGE_SIZE};

/// Virtual base of the kernel heap.
///
/// It sits right above the first 4 GiB of identity mapped memory, which leaves
/// the whole physical address space to the identity map.
pub const HEAP_BASE: u64 = 0x1_0000_0000;

/// How much virtual space the heap may grow into.
pub const HEAP_MAX_SIZE: u64 = 256 * 1024 * 1024;

/// How much to map when the heap has to grow.
const GROW_CHUNK: usize = 1024 * 1024;

/// Alignment of every block and payload.
const MIN_ALIGN: usize = 16;

/// Header in front of every block.
///
/// The 16 byte alignment is part of the contract: it is what makes every
/// payload 16 byte aligned without extra bookkeeping.
#[repr(C, align(16))]
struct BlockHeader {
    /// Total size of the block, header included, in bytes.
    size: usize,
    /// Whether the block is available.
    free: bool,
    /// Padding so that the payload starts 16 byte aligned.
    _pad: [u8; 7],
}

const HEADER_SIZE: usize = core::mem::size_of::<BlockHeader>();

const _: () = assert!(HEADER_SIZE % MIN_ALIGN == 0);
const _: () = assert!(core::mem::align_of::<BlockHeader>() == MIN_ALIGN);

/// State of the heap.
struct Heap {
    /// Virtual address where the heap starts.
    base: u64,
    /// Number of bytes currently mapped.
    mapped: usize,
    /// Number of bytes currently handed out.
    allocated: usize,
    /// Whether the allocator has been initialised.
    ready: bool,
}

static mut HEAP: Heap = Heap { base: HEAP_BASE, mapped: 0, allocated: 0, ready: false };

/// Serialises access to the allocator.
///
/// A spin lock is enough: critical sections are a handful of pointer updates
/// and the kernel is not preempted inside them.
static LOCK: AtomicUsize = AtomicUsize::new(0);

struct Guard;

impl Guard {
    fn acquire() -> Guard {
        while LOCK.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed).is_err() {
            core::hint::spin_loop();
        }
        Guard
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(0, Ordering::Release);
    }
}

#[inline]
fn round_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

/// Map `len` more bytes at the end of the heap and add them as one free block.
///
/// Returns `false` when the heap cannot grow any further.
fn grow(heap: &mut Heap, len: usize) -> bool {
    let len = round_up(len, PAGE_SIZE as usize);
    let Some(new_size) = heap.mapped.checked_add(len) else {
        return false;
    };
    if new_size as u64 > HEAP_MAX_SIZE {
        return false;
    }

    for offset in (heap.mapped..new_size).step_by(PAGE_SIZE as usize) {
        let Some(frame) = frames::allocate_zeroed() else {
            return false;
        };
        let virtual_address = heap.base + offset as u64;
        // SAFETY: the heap range belongs to the heap and nothing else.
        if !unsafe {
            paging::map_page(virtual_address, frame, paging::FLAG_PRESENT | paging::FLAG_WRITABLE)
        } {
            // SAFETY: the frame came from the allocator and is not in use.
            unsafe { frames::free(frame) };
            return false;
        }
    }

    let start = (heap.base + heap.mapped as u64) as *mut BlockHeader;
    // SAFETY: the range is mapped and owned by the heap.
    unsafe { start.write(BlockHeader { size: len, free: true, _pad: [0; 7] }) };

    heap.mapped = new_size;
    true
}

/// Initialise the heap with an initial size.
pub fn init(initial_size: usize) {
    let _guard = Guard::acquire();
    // SAFETY: single threaded init.
    let heap = unsafe { &mut *core::ptr::addr_of_mut!(HEAP) };
    heap.mapped = 0;
    heap.allocated = 0;
    heap.base = HEAP_BASE;

    if grow(heap, initial_size.max(PAGE_SIZE as usize)) {
        heap.ready = true;
        kinfo!("kernel heap: {} KiB at {:#x}", heap.mapped / 1024, heap.base);
    } else {
        heap.ready = false;
        kwarn!("cannot initialise the kernel heap");
    }
}

/// First fit: walk the chain and return the first free block big enough.
///
/// # Safety
/// The heap must be initialised and the lock held.
unsafe fn find_block(heap: &Heap, size: usize) -> Option<*mut BlockHeader> {
    let mut offset = 0usize;
    while offset < heap.mapped {
        let block = (heap.base + offset as u64) as *mut BlockHeader;
        let header = &*block;
        if header.free && header.size >= size {
            return Some(block);
        }
        offset += header.size.max(MIN_ALIGN);
    }
    None
}

/// Turn a free block into an allocation of `size` payload bytes whose payload
/// is aligned to `align`.
///
/// A block's `size` covers its header *and* its payload, so the block that is
/// handed out is `HEADER_SIZE + size` bytes long.  Any bytes skipped for
/// alignment become a free block of their own, so nothing is wasted.
///
/// # Safety
/// `block` must be a free block of at least `HEADER_SIZE + size + align` bytes.
unsafe fn carve(block: *mut BlockHeader, size: usize, align: usize, heap: &mut Heap) -> *mut u8 {
    let mut block = block;
    let payload = block as usize + HEADER_SIZE;
    let aligned = round_up(payload, align);
    let padding = aligned - payload;

    if padding > 0 {
        // The leading bytes, header included, become their own free block.
        let leading_size = HEADER_SIZE + padding;
        let real = (block as *mut u8).add(leading_size) as *mut BlockHeader;
        let remaining = (*block).size - leading_size;
        (*block).size = leading_size;
        (*block).free = true;
        real.write(BlockHeader { size: remaining, free: true, _pad: [0; 7] });
        block = real;
    }

    let total = HEADER_SIZE + size;
    debug_assert!((*block).size >= total);

    // Split off the tail when it can hold a useful block.
    let remaining = (*block).size - total;
    if remaining >= HEADER_SIZE + MIN_ALIGN {
        let tail = (block as *mut u8).add(total) as *mut BlockHeader;
        tail.write(BlockHeader { size: remaining, free: true, _pad: [0; 7] });
        (*block).size = total;
    }

    (*block).free = false;
    heap.allocated += size;
    (block as *mut u8).add(HEADER_SIZE)
}

/// Merge a free block with every free block that follows it.
///
/// # Safety
/// `block` must point at a valid block inside the heap.
unsafe fn coalesce(block: *mut BlockHeader, heap: &Heap) {
    loop {
        let size = (*block).size;
        let next = (block as *mut u8).add(size) as *mut BlockHeader;
        if (next as u64 - heap.base) as usize >= heap.mapped {
            return;
        }
        if !(*next).free {
            return;
        }
        (*block).size += (*next).size;
    }
}

/// The allocator the `alloc` crate talks to.
pub struct KernelAllocator;

unsafe impl GlobalAlloc for KernelAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let _guard = Guard::acquire();
        let heap = &mut *core::ptr::addr_of_mut!(HEAP);
        if !heap.ready {
            return core::ptr::null_mut();
        }

        let align = layout.align().max(MIN_ALIGN);
        let size = round_up(layout.size().max(1), MIN_ALIGN);
        // Worst case: `align - 1` bytes of padding, plus the header of the
        // block that padding turns into.
        let wanted = size + align + HEADER_SIZE;

        for _ in 0..2 {
            if let Some(block) = find_block(heap, wanted) {
                return carve(block, size, align, heap);
            }
            // Out of room: map more and try again.
            if !grow(heap, wanted.max(GROW_CHUNK)) {
                return core::ptr::null_mut();
            }
        }
        core::ptr::null_mut()
    }

    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() {
            return;
        }
        let _guard = Guard::acquire();
        let heap = &mut *core::ptr::addr_of_mut!(HEAP);
        let block = ptr.sub(HEADER_SIZE) as *mut BlockHeader;
        if (block as u64) < heap.base || (block as u64) >= heap.base + heap.mapped as u64 {
            kwarn!("dealloc of {ptr:p} outside the kernel heap");
            return;
        }
        heap.allocated = heap.allocated.saturating_sub((*block).size.saturating_sub(HEADER_SIZE));
        (*block).free = true;
        coalesce(block, heap);
    }
}

/// Bytes currently mapped into the heap.
pub fn mapped_bytes() -> usize {
    // SAFETY: written only by `init` and `grow`, both under the lock.
    unsafe { (*core::ptr::addr_of!(HEAP)).mapped }
}

/// Bytes the kernel has asked the allocator for.
pub fn allocated_bytes() -> usize {
    // SAFETY: see `mapped_bytes`.
    unsafe { (*core::ptr::addr_of!(HEAP)).allocated }
}
