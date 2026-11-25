//! The thunk table: how a user program calls the Win32 API.
//!
//! # Why thunks
//!
//! A Windows program calls `kernel32!WriteConsoleW` as an ordinary function
//! call: the import address table holds a code address and the program calls
//! it.  In a real Windows that address is inside a user-mode DLL.  KOSMOS
//! implements the Win32 API *in the kernel*, and a program running at ring 3
//! must not be able to call into kernel code directly.
//!
//! So the loader fills the import address table with the address of a small
//! stub instead:
//!
//! ```text
//! mov eax, <function id>
//! int 0x80
//! ret
//! ```
//!
//! The stub is mapped into the process, is user executable, and does exactly
//! one thing: enter the kernel.  The kernel's system call handler recognises the
//! function id, calls the real implementation with the *Windows* calling
//! convention - registers and stack arguments as the caller left them - and puts
//! the result back in `rax` before returning to the stub.
//!
//! This is the same shape as the real thing: a stable user-mode entry point, a
//! privileged implementation behind it, and a well defined boundary between
//! them.  It also means a bug in a Win32 function cannot be reached from ring 3
//! except through the arguments it was given.

use alloc::vec::Vec;

use kosmos_log::{kdebug, kwarn};

use crate::memory::frames;
use crate::memory::paging::{self, PAGE_SIZE};

/// Virtual address the thunk page is mapped at.
///
/// It sits well above the image region - images are placed at two megabyte
/// intervals from [`IMAGE_BASE`](crate::process::IMAGE_BASE) and there are at
/// most sixteen of them - so it never collides with a loaded program, and it
/// stays inside the user space page table slot, where the entries carry the
/// user bit.
pub const THUNK_BASE: u64 = crate::process::IMAGE_BASE + 0x1000_0000;

/// Size of the thunk page.
pub const THUNK_PAGE_SIZE: u64 = PAGE_SIZE;

/// Size of one stub.
const STUB_SIZE: usize = 8;

/// First system call number used for a Win32 function.
pub const WIN32_CALL_BASE: u64 = 0x1000;

/// One exported function, as the loader sees it.
#[derive(Clone, Copy)]
pub struct Thunk {
    /// Identifier the stub passes in `rax`.
    pub id: u32,
    /// Name, for diagnostics.
    pub name: &'static str,
    /// Module the function belongs to.
    pub module: &'static str,
    /// Address of the implementation in the kernel.
    pub address: u64,
}

/// The thunk table of the running system.
pub struct ThunkTable {
    /// Every function, indexed by id.
    functions: Vec<Thunk>,
    /// Virtual address of the stub page.
    base: u64,
}

static mut TABLE: Option<ThunkTable> = None;

/// Build the thunk table and map it into the current address space.
///
/// Returns the address of the first stub, or `None` when there is no room or no
/// memory.
pub fn build() -> Option<u64> {
    let mut functions = Vec::new();
    let mut id = 0u32;
    for (module, exports) in kosmos_win32::modules::table() {
        for export in exports.iter() {
            functions.push(Thunk {
                id,
                name: export.name,
                module,
                address: export.function as usize as u64,
            });
            id += 1;
        }
    }

    let needed = functions.len() * STUB_SIZE;
    if needed as u64 > THUNK_PAGE_SIZE {
        kwarn!("win32: {} thunks do not fit in one page", functions.len());
        return None;
    }

    // Map a page of user executable code.
    let frame = frames::allocate_zeroed()?;
    // SAFETY: THUNK_BASE is inside user space and nothing else claims it.
    let mapped = unsafe {
        paging::map_page(
            THUNK_BASE,
            frame,
            paging::FLAG_PRESENT | paging::FLAG_USER | paging::FLAG_WRITABLE,
        )
    };
    if !mapped {
        // SAFETY: the frame is ours and unused.
        unsafe { frames::free(frame) };
        return None;
    }

    // Emit one stub per function.
    for function in &functions {
        let stub = (THUNK_BASE + u64::from(function.id) * STUB_SIZE as u64) as *mut u8;
        // mov eax, imm32
        // int 0x80
        // ret
        // SAFETY: every stub lies inside the page we just mapped.
        unsafe {
            core::ptr::write_volatile(stub, 0xB8);
            core::ptr::write_volatile(stub.add(1), (WIN32_CALL_BASE + u64::from(function.id)) as u8);
            core::ptr::write_volatile(stub.add(2), ((WIN32_CALL_BASE + u64::from(function.id)) >> 8) as u8);
            core::ptr::write_volatile(stub.add(3), ((WIN32_CALL_BASE + u64::from(function.id)) >> 16) as u8);
            core::ptr::write_volatile(stub.add(4), ((WIN32_CALL_BASE + u64::from(function.id)) >> 24) as u8);
            core::ptr::write_volatile(stub.add(5), 0xCD);
            core::ptr::write_volatile(stub.add(6), 0x80);
            core::ptr::write_volatile(stub.add(7), 0xC3);
        }
    }

    kdebug!("win32: {} thunks at {THUNK_BASE:#x}", functions.len());
    // SAFETY: single threaded boot.
    unsafe {
        TABLE = Some(ThunkTable { functions, base: THUNK_BASE });
    }
    Some(THUNK_BASE)
}

/// The address a user program should call for `module!symbol`.
pub fn resolve(module: &str, symbol: &str) -> Option<u64> {
    // SAFETY: the table is installed once and only read afterwards.
    let table = unsafe { (*core::ptr::addr_of!(TABLE)).as_ref() }?;
    let function = table
        .functions
        .iter()
        .find(|function| same_module(function.module, module) && function.name.eq_ignore_ascii_case(symbol))?;
    Some(table.base + u64::from(function.id) * STUB_SIZE as u64)
}

/// Look up a function by the identifier a stub passed in `rax`.
pub fn by_id(id: u64) -> Option<Thunk> {
    let index = id.checked_sub(WIN32_CALL_BASE)? as usize;
    // SAFETY: see `resolve`.
    let table = unsafe { (*core::ptr::addr_of!(TABLE)).as_ref() }?;
    table.functions.get(index).copied()
}

/// Whether `call` is a Win32 thunk call rather than a KOSMOS system call.
pub fn is_win32_call(call: u64) -> bool {
    call >= WIN32_CALL_BASE
}

/// Run the Win32 function a thunk asked for, and return its result.
///
/// The function is called with the Windows convention, on the frame the user
/// program built: the four register arguments are taken from the interrupt
/// frame, the rest from the user stack.
pub fn dispatch(frame: &mut crate::arch::cpu::idt::InterruptFrame) -> u64 {
    let Some(function) = by_id(frame.rax) else {
        kwarn!("win32: no function with id {:#x}", frame.rax);
        return 0;
    };
    // SAFETY: the function is one of the exported Win32 implementations, and the
    // system call entry validated the user stack before dispatching.
    unsafe { crate::arch::cpu::win64::call(function.address, frame) }
}

/// Compare module names the way Windows does: case insensitively, ignoring a
/// `.dll` suffix.
fn same_module(left: &str, right: &str) -> bool {
    strip_suffix(left).eq_ignore_ascii_case(strip_suffix(right))
}

fn strip_suffix(name: &str) -> &str {
    let name = name.trim();
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".dll") {
        &name[..name.len() - 4]
    } else {
        name
    }
}
