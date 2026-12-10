//! Running a program from another program.
//!
//! When `cmd.exe` runs `FOO.EXE`, the parent is sitting inside a system call at
//! ring 3.  The child has to run, and then the parent has to carry on exactly
//! where it left off.  KOSMOS does this by *nesting*: the kernel loads the
//! child's image, enters ring 3 again on a fresh kernel stack, and returns to
//! the parent when the child exits.
//!
//! ```text
//! cmd.exe (ring 3)
//!   int 0x80  ---------------------------->  CreateProcessW
//!                                              load FOO.EXE
//!                                              enter ring 3 (child stack)
//!                       FOO.EXE (ring 3)  <--
//!                         int 0x80  ------->  exit
//!                                              free the child's memory
//!                       cmd.exe resumes   <--  return from CreateProcessW
//! ```
//!
//! This is not a scheduler and does not pretend to be one.  It is the minimum
//! that makes a shell useful, and it keeps the property that matters: each
//! program runs at ring 3 and reaches the kernel only through a system call.
//!
//! # Addresses
//!
//! Every process in this scheme shares one address space, so each nesting level
//! gets its own slice of it:
//!
//! * the image goes wherever the PE loader finds room,
//! * the user stack is [`STACK_STRIDE`] below the parent's,
//! * the exit trampoline sits just above the stack it belongs to.
//!
//! When the child exits, its pages are unmapped and the addresses become
//! available again.

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_log::{kdebug, kerror, kwarn};

use crate::memory::frames;
use crate::memory::paging::{self, PAGE_SIZE};
use crate::process::{self, KernelStack};
use crate::arch::cpu::usermode;

/// How far apart two nested user stacks are.
///
/// The stack itself is [`process::STACK_SIZE`], and the rest is slack for the
/// exit trampoline page and for a program that grows its own stack.
pub const STACK_STRIDE: u64 = 2 * 1024 * 1024;

/// How deep programs may nest before the kernel refuses.
///
/// A program that runs itself is a mistake; it should produce an error rather
/// than exhaust memory.
const MAX_DEPTH: usize = 4;

/// Current nesting depth.
static mut DEPTH: usize = 0;

/// Load `image` and run it, returning its exit code.
///
/// `command_line` is what the child sees through `GetCommandLineW`.
pub fn run(image: Vec<u8>, name: &str, command_line: &str) -> Result<i32, SpawnError> {
    // SAFETY: single threaded; a program runs to completion before the next one
    // starts, so this counter is only ever touched in one place at a time.
    let depth = unsafe { *core::ptr::addr_of!(DEPTH) };
    if depth >= MAX_DEPTH {
        kwarn!("program nesting is too deep, refusing to run {name}");
        return Err(SpawnError::TooDeep);
    }

    let loaded = crate::pe_loader::load(image, name, command_line)?;
    kdebug!("spawn: {name} at {:#x}, depth {}", loaded.base, depth + 1);

    // Each level gets its own stack and its own trampoline page.
    let stack_top = process::STACK_TOP - (depth as u64 + 1) * STACK_STRIDE;
    let code = run_at(loaded.entry, stack_top, command_line);

    // The child is gone; its image and stack are dead weight.
    crate::pe_loader::unload(loaded.base);
    code
}

/// Enter ring 3 for an image that is already mapped, and come back when it exits.
fn run_at(entry: u64, stack_top: u64, command_line: &str) -> Result<i32, SpawnError> {
    // SAFETY: single threaded.
    let depth = unsafe { *core::ptr::addr_of!(DEPTH) };

    let mut mapped: Vec<u64> = Vec::new();

    // The stack, growing down from `stack_top`.
    let stack_base = stack_top - process::STACK_SIZE;
    for offset in (0..process::STACK_SIZE).step_by(PAGE_SIZE as usize) {
        let frame = match frames::allocate_zeroed() {
            Some(frame) => frame,
            None => {
                release(&mapped);
                return Err(SpawnError::OutOfMemory);
            }
        };
        // SAFETY: this range is reserved for this nesting level.
        let ok = unsafe {
            paging::map_page(
                stack_base + offset,
                frame,
                paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
            )
        };
        if !ok {
            // SAFETY: the frame is ours and unused.
            unsafe { frames::free(frame) };
            release(&mapped);
            return Err(SpawnError::OutOfMemory);
        }
        mapped.push(stack_base + offset);
    }

    // The trampoline a program returns into if it falls off the end.
    let trampoline = stack_top;
    let frame = match frames::allocate_zeroed() {
        Some(frame) => frame,
        None => {
            release(&mapped);
            return Err(SpawnError::OutOfMemory);
        }
    };
    // SAFETY: the page above the stack belongs to this level.
    let ok = unsafe {
        paging::map_page(
            trampoline,
            frame,
            paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
        )
    };
    if !ok {
        // SAFETY: the frame is ours and unused.
        unsafe { frames::free(frame) };
        release(&mapped);
        return Err(SpawnError::OutOfMemory);
    }
    mapped.push(trampoline);

    // SAFETY: the trampoline page is mapped, writable and executable.
    unsafe {
        let code = trampoline as *mut u8;
        core::ptr::copy_nonoverlapping([0x89u8, 0xC7, 0xB8, 1, 0, 0, 0, 0xCD, 0x80].as_ptr(), code, 9);
        core::ptr::write_volatile((stack_top - 40) as *mut u64, trampoline);
    }

    let Some(kernel_stack) = KernelStack::allocate() else {
        release(&mapped);
        return Err(SpawnError::OutOfMemory);
    };

    // Publish the command line so the child sees its own, and put it back
    // afterwards so the parent keeps seeing the one it started with.
    let previous = crate::win32::set_command_line(command_line);
    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of_mut!(DEPTH) = depth + 1 };

    kdebug!("spawn: entering ring 3 at {entry:#x}, stack {stack_top:#x}");
    // SAFETY: the image, the stack and the trampoline are mapped and user
    // accessible, and the kernel stack is ours.
    let code = unsafe {
        let teb = process::init_teb(trampoline, stack_top, stack_base);
        let old = usermode::swap_teb(teb);
        let result = usermode::enter_nested(entry, stack_top - 40, kernel_stack.top);
        usermode::swap_teb(old);
        result
    } as i32;

    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of_mut!(DEPTH) = depth };
    crate::win32::set_command_line(&previous);
    kernel_stack.release();
    release(&mapped);

    kdebug!("spawn: child exited with code {code}");
    Ok(code)
}

/// Unmap the pages a child used.
fn release(pages: &[u64]) {
    for &page in pages {
        // SAFETY: the pages were mapped for this nesting level and it is gone.
        if let Some(frame) = unsafe { paging::unmap_page(page) } {
            // SAFETY: the frame came from the allocator and is no longer mapped.
            unsafe { frames::free(frame) };
        }
    }
}

/// Why a program could not be started.
#[derive(Debug)]
pub enum SpawnError {
    /// The image could not be loaded.
    Image(kosmos_pe::PeError),
    /// There was no memory for the stack or the kernel stack.
    OutOfMemory,
    /// Programs are nested too deeply.
    TooDeep,
}

impl From<kosmos_pe::PeError> for SpawnError {
    fn from(error: kosmos_pe::PeError) -> Self {
        SpawnError::Image(error)
    }
}

/// Read a program from the file system and run it.
pub fn run_file(path: &str, command_line: &str) -> Option<i32> {
    let Some(image) = crate::fs::read_file(path) else {
        kerror!("spawn: {path} not found");
        return None;
    };
    match run(image, path, command_line) {
        Ok(code) => Some(code),
        Err(error) => {
            kerror!("spawn: {path}: {error:?}");
            None
        }
    }
}

/// Report the depth, for diagnostics.
pub fn depth() -> usize {
    // SAFETY: single threaded.
    unsafe { *core::ptr::addr_of!(DEPTH) }
}

/// Keep `String` used when the module is compiled without the spawn path.
#[allow(dead_code)]
fn _unused(_: String) {}
