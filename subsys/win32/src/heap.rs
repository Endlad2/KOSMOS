//! The Win32 process heap.
//!
//! `HeapAlloc` has to return an address the *program* can use.  The kernel heap
//! lives at a supervisor-only address, so handing out a pointer from it produces
//! a page fault the moment the program writes to its own allocation - which is
//! exactly what happened the first time this ran.
//!
//! So the subsystem keeps its own heap, carved out of memory the kernel maps
//! into the process.  The algorithm is a first fit free list with splitting and
//! coalescing: unglamorous, easy to read, and correct.  A console program
//! allocates a few thousand small blocks over its whole life, so anything
//! fancier would be wasted effort.
//!
//! # Layout
//!
//! ```text
//! block:  [ header: u64 size ][ payload ... ]
//!          ^ address returned to the program is address + 8
//! ```
//!
//! The size lives in front of the payload so `HeapFree` does not need it from
//! the caller - which is what the Win32 contract says.

use alloc::vec::Vec;

use crate::module::with_host;

/// Every allocation is rounded up to this many bytes, so every block starts on
/// a boundary a Rust type can use.
const GRANULE: u64 = 16;

/// Size of the header in front of every payload.
const HEADER: u64 = 8;

/// How much memory to ask the kernel for when the free list runs dry.
const CHUNK: u64 = 64 * 1024;

/// One contiguous run of memory in the heap.
#[derive(Clone, Copy)]
struct Block {
    /// Start of the block, header included.
    address: u64,
    /// Total size, header included.
    size: u64,
    /// Whether the block is available.
    free: bool,
}

/// The heap.
pub struct UserHeap {
    /// Every block, sorted by address and never overlapping.
    blocks: Vec<Block>,
}

impl UserHeap {
    /// An empty heap.
    pub const fn new() -> Self {
        Self { blocks: Vec::new() }
    }

    /// Allocate `size` bytes aligned to `align`.
    ///
    /// Returns the address the program should use, or `None` when the kernel
    /// will not give us more memory.
    pub fn allocate(&mut self, size: usize, align: usize) -> Option<u64> {
        // The size is user-controlled; leave headroom for the header and
        // both block and page alignment.
        if size == 0 || size > isize::MAX as usize - 8192 {
            return None;
        }
        let align = align.max(GRANULE as usize) as u64;
        let needed = round_up(size as u64 + HEADER, GRANULE);
        let align = round_up(align, GRANULE);

        // Try the free list first.
        if let Some(address) = self.carve(needed, align) {
            return Some(address);
        }

        // Nothing fits: ask for more memory and try once more.  The request is
        // the larger of the block we need and one chunk, rounded to a page.
        let request = round_up(needed.max(CHUNK), 4096);
        let base = with_host(|host| host.map_user_memory(request as usize))?;
        self.add_block(base, request);

        // A fresh block is aligned to a page, so an alignment larger than a page
        // would still fail; refuse it rather than returning a bad address.
        if align > 4096 {
            return None;
        }
        self.carve(needed, align)
    }

    /// Return a block to the free list.
    pub fn deallocate(&mut self, address: u64) {
        let Some(index) = self.blocks.iter().position(|block| block.address == address) else {
            // Not ours, or a double free.  The Win32 contract says the behaviour
            // is undefined; doing nothing is the safe reading.
            return;
        };
        self.blocks[index].free = true;
        self.coalesce(index);
    }

    /// Take `needed` bytes from a free block, splitting it when it is bigger.
    fn carve(&mut self, needed: u64, align: u64) -> Option<u64> {
        for index in 0..self.blocks.len() {
            if !self.blocks[index].free {
                continue;
            }
            let block = self.blocks[index];
            // Skip forward to an aligned address inside the block.
            let start = round_up(block.address, align);
            let prefix = start - block.address;
            if block.size < prefix + needed {
                continue;
            }

            // The prefix, if any, becomes its own free block.
            if prefix > 0 {
                self.blocks[index].size = prefix;
                self.blocks[index].free = true;
                self.blocks.insert(
                    index + 1,
                    Block { address: start, size: block.size - prefix, free: true },
                );
                return self.carve(needed, align);
            }

            let remaining = block.size - needed;
            self.blocks[index].size = needed;
            self.blocks[index].free = false;
            if remaining > 0 {
                self.blocks.insert(
                    index + 1,
                    Block { address: block.address + needed, size: remaining, free: true },
                );
            }
            // Store the size in the header so `deallocate` can find the block
            // even if the caller lost track of how big it was.
            // SAFETY: the block lies in memory the kernel mapped for this
            // process, and it is at least `HEADER` bytes long.
            unsafe { core::ptr::write_volatile(start as *mut u64, needed) };
            return Some(start + HEADER);
        }
        None
    }

    /// Add a run of memory to the heap, merging it with a neighbour when it is
    /// adjacent.
    fn add_block(&mut self, address: u64, size: u64) {
        let index = self.blocks.partition_point(|block| block.address < address);
        self.blocks.insert(index, Block { address, size, free: true });
        self.coalesce(index);
    }

    /// Merge the block at `index` with its neighbours while they are free and
    /// adjacent.
    fn coalesce(&mut self, index: usize) {
        let mut index = index;
        if index + 1 < self.blocks.len() {
            let (left, right) = (self.blocks[index], self.blocks[index + 1]);
            if left.free && right.free && left.address + left.size == right.address {
                self.blocks[index].size += right.size;
                self.blocks.remove(index + 1);
            }
        }
        if index > 0 {
            let (left, right) = (self.blocks[index - 1], self.blocks[index]);
            if left.free && right.free && left.address + left.size == right.address {
                self.blocks[index - 1].size += right.size;
                self.blocks.remove(index);
                index -= 1;
            }
        }
        let _ = index;
    }

    /// Total number of bytes the kernel has mapped for the heap.
    pub fn capacity(&self) -> u64 {
        self.blocks.iter().map(|block| block.size).sum()
    }

    /// Bytes currently handed out to the program.
    pub fn in_use(&self) -> u64 {
        self.blocks.iter().filter(|block| !block.free).map(|block| block.size).sum()
    }
}

/// Round `value` up to the next multiple of `to`, which must be a power of two.
fn round_up(value: u64, to: u64) -> u64 {
    (value + to - 1) & !(to - 1)
}
