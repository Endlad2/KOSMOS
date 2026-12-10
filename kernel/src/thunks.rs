//! The Win32 call table: which function each system call number means.
//!
//! # The boundary
//!
//! A Windows program calls `kernel32!WriteConsoleW` as an ordinary function
//! call: the import address table holds a code address and the program calls it.
//! In a real Windows that address is inside a user-mode DLL.  KOSMOS implements
//! the Win32 API *in the kernel*, and a program at ring 3 must not be able to
//! call kernel code.
//!
//! The address the program gets is therefore a thunk that lives in a real DLL on
//! disk - `C:\KOSMOS\SYSTEM32\KERNEL32.DLL` and friends:
//!
//! ```text
//! mov eax, <function id>
//! int 0x80
//! ret
//! ```
//!
//! The kernel's system call handler recognises the id, calls the implementation
//! with the *Windows* calling convention - registers and stack arguments as the
//! caller left them - and puts the result in `rax` before returning.
//!
//! # What this module is
//!
//! Only the numbering.  It assigns each exported function an id, and it maps an
//! id back to the implementation.  The DLLs carry the same numbers, but the
//! loader patches them from this table when it maps a DLL, so the numbers are
//! owned here and nowhere else: adding a function does not require regenerating
//! anything in a particular order, and a stale DLL cannot dispatch to the wrong
//! implementation.
//!
//! The stubs themselves are built by [`crate::dlls`] from the files on disk.

use alloc::vec::Vec;

use kosmos_log::kwarn;

/// First system call number used for a Win32 function.
///
/// KOSMOS's own system calls are small numbers, so anything above this is a
/// Win32 call and needs the full register frame rather than the three argument
/// convention.
pub const WIN32_CALL_BASE: u64 = 0x1000;

/// One exported function.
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
    pub fp_abi: u8,
}

/// Every function, indexed by id.
static mut FUNCTIONS: Vec<Thunk> = Vec::new();

/// Assign an id to every exported function.
///
/// Called once, before any program runs.  The order is the order of the export
/// tables, which is stable because they are compiled in.
pub fn build() {
    // SAFETY: single threaded boot, and this is the only writer.
    let functions = unsafe { &mut *core::ptr::addr_of_mut!(FUNCTIONS) };
    functions.clear();

    let mut id = 0u32;
    for (module, exports) in kosmos_win32::modules::table() {
        for export in exports.iter() {
            functions.push(Thunk {
                id,
                name: export.name,
                module,
                address: export.function as usize as u64,
                fp_abi: export.fp_abi,
            });
            id += 1;
        }
    }
}

/// The id of `module!symbol`, or `None` when the subsystem does not export it.
pub fn id_for(module: &str, symbol: &str) -> Option<u32> {
    // SAFETY: the table is written once during boot and only read afterwards.
    let functions = unsafe { &*core::ptr::addr_of!(FUNCTIONS) };
    functions
        .iter()
        .find(|function| same_module(function.module, module) && function.name.eq_ignore_ascii_case(symbol))
        .map(|function| function.id)
}

/// The function an id names.
pub fn by_id(id: u64) -> Option<Thunk> {
    let index = id.checked_sub(WIN32_CALL_BASE)? as usize;
    // SAFETY: see `id_for`.  The reference is taken explicitly rather than
    // through an implicit autoref, which would be a reference to a raw pointer
    // dereference and is what the lint below is about.
    let functions: &Vec<Thunk> = unsafe { &*core::ptr::addr_of!(FUNCTIONS) };
    functions.get(index).copied()
}

/// Whether `call` is a Win32 thunk call rather than a KOSMOS system call.
pub fn is_win32_call(call: u64) -> bool {
    call >= WIN32_CALL_BASE
}

/// How many functions the subsystem exports.
pub fn count() -> usize {
    // SAFETY: see `id_for`.
    let functions: &Vec<Thunk> = unsafe { &*core::ptr::addr_of!(FUNCTIONS) };
    functions.len()
}

/// Run the Win32 function a thunk asked for, and return its result.
///
/// The function is called with the Windows convention, on the frame the user
/// program built: the four register arguments are taken from the interrupt
/// frame, the rest from the user stack.
pub fn dispatch(
    frame: &crate::arch::cpu::idt::InterruptFrame,
    fx: &mut crate::arch::cpu::idt::FxState,
) -> u64 {
    let Some(function) = by_id(frame.rax) else {
        kwarn!("win32: no function with id {:#x}", frame.rax);
        return 0;
    };
    use crate::arch::cpu::win64;
    if frame.cs & 3 != 3 || crate::syscall::user_pointer(frame.rsp, win64::STACK_FRAME_BYTES).is_none() {
        return 0;
    }
    // SAFETY: the export is a Win64 implementation and the copied stack range is mapped.
    let ret = unsafe { win64::call(function.address, frame, fx, function.fp_abi) };
    if function.fp_abi & 0x20 != 0 { fx.reset_fp_env(); }
    ret
}

/// Compare module names the way Windows does: case insensitively, ignoring a
/// `.dll` suffix.
pub fn same_module(left: &str, right: &str) -> bool {
    strip_suffix(left).eq_ignore_ascii_case(strip_suffix(right))
}

fn strip_suffix(name: &str) -> &str {
    let name = name.trim();
    if name.len() > 4 && name.get(name.len() - 4..).is_some_and(|s| s.eq_ignore_ascii_case(".dll")) {
        &name[..name.len() - 4]
    } else {
        name
    }
}
