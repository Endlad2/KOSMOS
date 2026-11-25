//! The `cmd.exe` entry point.
//!
//! A PE image does not start at `main`: the loader jumps to the entry point
//! recorded in the optional header with the Windows x64 calling convention and
//! four arguments.  This file provides that entry point, plus the two things
//! every freestanding Windows program needs and the CRT normally supplies: a
//! panic handler and an allocator.
//!
//! The allocator uses `HeapAlloc` from `kernel32`, because that is the API a
//! Windows program is supposed to use for memory.  It means the shell needs
//! nothing from KOSMOS that a program on a real Windows would not also have.

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;

use kosmos_cmd::console;
use kosmos_cmd::shell::Shell;

/// The entry point the PE header points at.
///
/// # Safety
/// Called by the loader exactly once.
#[no_mangle]
pub extern "win64" fn mainCRTStartup(
    _instance: *mut core::ffi::c_void,
    _previous: *mut core::ffi::c_void,
    _command_line: *const u8,
    _show: i32,
) -> i32 {
    let directory = console::current_directory();
    let mut shell = Shell::new(directory);
    let code = shell.run();
    console::exit(code)
}

/// The allocator, backed by the Win32 process heap.
struct ProcessHeap;

unsafe impl GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // The heap API aligns to 16 bytes, which covers every type a Rust
        // program asks for in practice; a larger alignment is handled by
        // over-allocating and trimming.
        if layout.align() <= 16 {
            return console::heap_alloc(layout.size());
        }
        let total = layout.size() + layout.align();
        let raw = console::heap_alloc(total);
        if raw.is_null() {
            return raw;
        }
        let base = raw as usize;
        let aligned = (base + layout.align() - 1) & !(layout.align() - 1);
        // Remember the original pointer just in front of the aligned one.
        let slot = aligned as *mut usize;
        slot.write(base);
        aligned as *mut u8
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if pointer.is_null() {
            return;
        }
        if layout.align() <= 16 {
            console::heap_free(pointer);
            return;
        }
        let slot = (pointer as *mut usize).sub(1);
        let base = slot.read() as *mut u8;
        console::heap_free(base);
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeap = ProcessHeap;

/// The personality routine the Windows unwinder expects to find.
///
/// Rust emits a reference to it for the exception tables it generates, even
/// with `panic = "abort"`.  KOSMOS does not unwind, so an empty function is both
/// sufficient and correct.
#[no_mangle]
pub extern "win64" fn rust_eh_personality() {}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    console::println("");
    console::println("cmd.exe: internal error");
    console::exit(1)
}
