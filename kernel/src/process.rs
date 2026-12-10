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

/// Page holding the code a program returns into if it never calls `ExitProcess`.
///
/// The Windows x64 convention says a function is entered with a return address
/// on the stack, and the compiler relies on it: it aligns its own frame against
/// `rsp + 8` and emits `movdqa` for the aligned spills.  Entering with `rsp`
/// exactly at the top of the stack leaves it eight bytes off, and the first
/// aligned store faults.  So a real return address is pushed, pointing here.
pub const EXIT_TRAMPOLINE: u64 = STACK_TOP;

/// A process: a name, an address space and the pages mapped into it.
pub struct Process {
    pub id: ProcessId,
    pub name: String,
    /// Pages mapped into user space, so they can be released on exit.
    pages: Vec<(u64, u64)>,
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
            self.pages.push((virtual_address, frame));
        }
        Some(())
    }

    /// Release every page the process owns.
    fn release(&mut self) {
        for (page, frame) in self.pages.drain(..) {
            // SAFETY: this process owns the mapping and is not running.
            unsafe { paging::unmap_page(page); frames::free(frame); }
        }
    }
}

/// A kernel stack for one thread, allocated as whole frames.
pub struct KernelStack {
    base: u64,
    /// Top of the stack, which is what the TSS needs.
    pub top: u64,
    pages: u64,
}

impl KernelStack {
    /// Size of the kernel stack.
    ///
    /// This is the stack a system call runs on, so it has to cover the deepest
    /// path a Win32 call can take - which includes the whole FAT32 driver when a
    /// program lists a directory.  16 KiB was enough for the console and the
    /// timer; 64 KiB leaves room for the file system without becoming wasteful
    /// (sixteen frames out of sixty-five thousand).
    const SIZE: u64 = 64 * 1024;

    pub fn allocate() -> Option<KernelStack> {
        let pages = Self::SIZE / PAGE_SIZE;
        // The kernel runs in the physical identity map. Mapping disjoint
        // physical frames on top of it can overwrite allocator/page-table
        // mappings. Own a contiguous physical range instead.
        let base = frames::allocate_contiguous(pages as usize)?;
        Some(KernelStack { base, top: base + Self::SIZE, pages })
    }

    pub fn release(self) {
        for index in 0..self.pages {
            unsafe { frames::free(self.base + index * PAGE_SIZE); }
        }
    }
}

/// Map a stack and run an already loaded image in ring 3.
///
/// The image itself is mapped by the PE loader; this function only adds the
/// user stack, sets up the kernel stack the CPU switches to on a system call,
/// and drops to ring 3.
///
/// Returns the exit code.
pub fn run_image(name: &str, entry: u64, _image_base: u64, _image_size: u64) -> i32 {
    let mut process = Process::new(name);
    kinfo!("process {} ({}) starting", process.id, process.name);

    if process.map(STACK_TOP - STACK_SIZE, STACK_SIZE).is_none() {
        kwarn!("cannot map the user stack");
        process.release();
        return -1;
    }

    // The trampoline a program returns into when it falls off the end without
    // calling `ExitProcess`.  It terminates the process with code 1.
    if process.map(EXIT_TRAMPOLINE, PAGE_SIZE).is_none() {
        kwarn!("cannot map the exit trampoline");
        process.release();
        return -1;
    }
    // The trampoline a program returns into.  It takes the procedure's return
    // value as the exit code and asks for exit:
    //
    //   mov edi, eax      the value the procedure returned
    //   mov eax, 1        syscall 1 is exit
    //   int 0x80
    //
    // `edi` *must* be set.  The system call takes its argument from `rdi`, and
    // without this the exit code was whatever happened to be in that register -
    // for the main program a harmless leftover, but for a thread the address it
    // was entered at, which made every thread look like it exited with a pointer.
    // SAFETY: the trampoline page is mapped, writable and executable.
    unsafe {
        let code = EXIT_TRAMPOLINE as *mut u8;
        core::ptr::copy_nonoverlapping(
            [0x89u8, 0xC7, 0xB8, 1, 0, 0, 0, 0xCD, 0x80].as_ptr(),
            code,
            9,
        );
        // The return address the program sees on entry.
        core::ptr::write_volatile((STACK_TOP - 40) as *mut u64, EXIT_TRAMPOLINE);
    }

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
    //
    // `STACK_TOP - 40` holds the return address, which puts `rsp` where the
    // Windows convention says a function's caller leaves it.
    let code = unsafe {
        let teb = init_teb(EXIT_TRAMPOLINE, STACK_TOP, STACK_TOP - STACK_SIZE);
        let old = usermode::swap_teb(teb);
        let result = usermode::enter(entry, STACK_TOP - 40);
        usermode::swap_teb(old);
        result
    } as i32;

    kinfo!("process {} exited with code {code}", process.id);
    process.release();
    kernel_stack.release();
    code
}

/// Populate the x64 NT_TIB at a reserved offset in this context's trampoline
/// page. This is the portion of the TEB used by CRT startup to identify the
/// running stack; it does not pretend to provide a complete Windows TEB/PEB.
pub(crate) unsafe fn init_teb(trampoline: u64, stack_top: u64, stack_base: u64) -> u64 {
    let teb = trampoline + 0x100;
    let fields = teb as *mut u64;
    fields.write(u64::MAX); // ExceptionList sentinel on x64
    fields.add(1).write(stack_top);
    fields.add(2).write(stack_base);
    fields.add(6).write(teb); // NT_TIB.Self
    teb
}

/// Terminate the current process with `code`.
///
/// Called from the `exit` system call.
pub fn exit(code: i32) -> ! {
    crate::callbacks::propagate_exit(code);
    // SAFETY: only reachable from a system call, which can only come from the
    // single user thread.
    unsafe { usermode::exit_to_kernel(code) }
}
