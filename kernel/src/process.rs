//! Running user code.
//!
//! KOSMOS starts with a single user thread: the kernel creates a process, maps
//! its image and stack into user space, and calls into ring 3.  When the program
//! exits, control comes back here and the kernel tears the address space down.
//!
//! The process table and real scheduling come later; what matters now is that
//! the boundary is real: user code runs at ring 3, touches only pages that were
//! explicitly mapped for it, and can only reach the kernel through `int 0x80`.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use kosmos_log::{kinfo, kwarn};

use crate::arch::cpu::usermode;
use crate::memory::frames;
use crate::memory::paging::{self, PAGE_SIZE};

/// Identifier of a process.
pub type ProcessId = u64;

/// Base address a program image is loaded at.
///
/// User space starts at 512 GiB, in its own top level page table entry, so
/// mapping a user page can never collide with the kernel's identity map and the
/// kernel half of the address space stays supervisor-only.
pub const IMAGE_BASE: u64 = 0x0000_0080_0000_0000;

/// Size of the user stack.
pub const STACK_SIZE: u64 = 64 * 1024;

/// Top of the user stack.
pub const STACK_TOP: u64 = 0x0000_0080_7FF0_0000;

/// A process: a name, an address space and the pages mapped into it.
pub struct Process {
    pub id: ProcessId,
    pub name: String,
    /// Pages mapped into user space, so they can be released on exit.
    pages: Vec<u64>,
}

/// Next process id.
static NEXT_PROCESS: AtomicU64 = AtomicU64::new(1);

impl Process {
    /// Create an empty process.
    pub fn new(name: &str) -> Process {
        Process { id: NEXT_PROCESS.fetch_add(1, Ordering::Relaxed), name: String::from(name), pages: Vec::new() }
    }

    /// Map `length` bytes of fresh zeroed memory at `address`.
    fn map(&mut self, address: u64, length: u64) -> Option<()> {
        for offset in (0..length).step_by(PAGE_SIZE as usize) {
            let frame = frames::allocate_zeroed()?;
            let virtual_address = address + offset;
            // SAFETY: the caller promised this range is free in the process.
            let mapped = unsafe {
                paging::map_page(
                    virtual_address,
                    frame,
                    paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
                )
            };
            if !mapped {
                // SAFETY: the frame is ours and unused.
                unsafe { frames::free(frame) };
                return None;
            }
            self.pages.push(frame);
        }
        Some(())
    }

    /// Copy `data` into the process at `address`, mapping pages as needed.
    fn write(&mut self, address: u64, data: &[u8]) -> Option<()> {
        let end = address + data.len() as u64;
        let first = address & !(PAGE_SIZE - 1);
        let last = (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        for page in (first..last).step_by(PAGE_SIZE as usize) {
            if paging::translate(page).is_none() {
                self.map(page, PAGE_SIZE)?;
            }
        }
        // SAFETY: every page of the range is mapped in the current address
        // space, which is this process's.
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), address as *mut u8, data.len());
        }
        Some(())
    }

    /// Release every page the process owns.
    fn release(&mut self) {
        for frame in self.pages.drain(..) {
            // SAFETY: the frames were allocated for this process and the
            // address space is being torn down.
            unsafe { frames::free(frame) };
        }
    }
}

/// A kernel stack for one thread, allocated as whole frames.
struct KernelStack {
    base: u64,
    top: u64,
    pages: u64,
}

impl KernelStack {
    /// Size of the stack: 16 KiB is plenty for the kernel entry path.
    const SIZE: u64 = 16 * 1024;

    fn allocate() -> Option<KernelStack> {
        let pages = Self::SIZE / PAGE_SIZE;
        let base = frames::allocate_zeroed()?;
        for index in 1..pages {
            let frame = frames::allocate_zeroed()?;
            // Map the next frame at the next virtual address, so the stack is a
            // contiguous virtual range even if the frames are not contiguous in
            // physical memory.
            // SAFETY: the range is reserved for this stack.
            unsafe {
                paging::map_page(
                    base + index * PAGE_SIZE,
                    frame,
                    paging::FLAG_PRESENT | paging::FLAG_WRITABLE,
                );
            }
        }
        Some(KernelStack { base, top: base + Self::SIZE, pages })
    }

    fn release(self) {
        // SAFETY: the pages were allocated for this stack and it is not in use.
        unsafe {
            for index in 0..self.pages {
                if let Some(frame) = paging::unmap_page(self.base + index * PAGE_SIZE) {
                    frames::free(frame);
                }
            }
        }
    }
}

/// Load `image` at [`IMAGE_BASE`], map a stack and run it in ring 3.
///
/// Returns the exit code.
pub fn run_image(name: &str, image: &[u8], entry_offset: u64) -> i32 {
    let mut process = Process::new(name);
    kinfo!("process {} ({}) starting", process.id, process.name);

    if process.write(IMAGE_BASE, image).is_none() {
        kwarn!("cannot map the program image");
        process.release();
        return -1;
    }
    if process.map(STACK_TOP - STACK_SIZE, STACK_SIZE).is_none() {
        kwarn!("cannot map the user stack");
        process.release();
        return -1;
    }

    let entry = IMAGE_BASE + entry_offset;
    kinfo!("entering ring 3 at {entry:#x}, stack top {STACK_TOP:#x}");

    // The kernel stack the CPU switches to when a system call arrives from ring
    // 3.  It *must* be a stack of its own: reusing the one we are running on
    // would have the interrupt frame overwrite the very frames we need to return
    // to.
    let Some(kernel_stack) = KernelStack::allocate() else {
        kwarn!("cannot allocate a kernel stack for the process");
        process.release();
        return -1;
    };
    // SAFETY: the stack is mapped in the identity map and nobody else uses it.
    unsafe { usermode::set_kernel_stack(kernel_stack.top) };

    // SAFETY: the image and the stack are mapped and user accessible, and the
    // kernel stack in the TSS is valid.
    let code = unsafe { usermode::enter(entry, STACK_TOP) } as i32;

    kinfo!("process {} exited with code {code}", process.id);
    process.release();
    kernel_stack.release();
    code
}

/// Terminate the current process with `code`.
///
/// Called from the `exit` system call.
pub fn exit(code: i32) -> ! {
    // SAFETY: only reachable from a system call, which can only come from the
    // single user thread.
    unsafe { usermode::exit_to_kernel(code) }
}
