//! A small program that `cmd.exe` can start.
//!
//! It exists to prove a specific claim: KOSMOS can load and run a PE32+ image
//! that was not the one the kernel booted.  It uses the same Win32 API as
//! `cmd.exe` - console output, the command line, the exit code - and it is
//! built the same way, as a freestanding Windows binary with no C runtime.

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;

use kosmos_cmd::console;

/// The allocator, backed by the Win32 process heap.
struct ProcessHeap;

unsafe impl GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        console::heap_alloc(layout.size())
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        console::heap_free(pointer);
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeap = ProcessHeap;

/// The personality routine the Windows unwinder expects; see the note in
/// `cmd.exe`.
#[no_mangle]
pub extern "win64" fn rust_eh_personality() {}

#[no_mangle]
pub extern "win64" fn mainCRTStartup(
    _instance: *mut core::ffi::c_void,
    _previous: *mut core::ffi::c_void,
    _command_line: *const u8,
    _show: i32,
) -> i32 {
    let line = console::command_line();
    console::println("HELLO.EXE: a second Windows program");
    console::println(&alloc::format!("  command line: {line}"));
    console::println(&alloc::format!("  started in  : {}", console::current_directory()));

    // Count the arguments, so the shell's argument passing is visible.
    let arguments: alloc::vec::Vec<&str> = line.split_whitespace().skip(1).collect();
    console::println(&alloc::format!("  arguments   : {}", arguments.len()));
    for (index, argument) in arguments.iter().enumerate() {
        console::println(&alloc::format!("    [{index}] {argument}"));
    }

    console::println("HELLO.EXE: done");
    console::exit(7)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    console::println("hello.exe: internal error");
    console::exit(1)
}
