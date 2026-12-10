//! DLL registry and import resolution.
//!
//! A Windows program does not call the kernel directly: it calls `kernel32.dll`,
//! which the loader binds at load time through the import address table.  KOSMOS
//! therefore has to *be* `kernel32.dll`, `ntdll.dll` and the handful of other
//! modules a program expects.
//!
//! Each module is a table of `(name, address)` pairs.  The loader hands
//! [`resolve`] a DLL name and a symbol name and gets back the address to write
//! into the import table.  No file is read, no code is generated: the DLLs are
//! Rust functions compiled into the kernel and exported under their Windows
//! names.

use core::cell::UnsafeCell;

use kosmos_log::kdebug;

/// One exported symbol.
#[derive(Clone, Copy)]
pub struct Export {
    /// The name the import table asks for, case insensitive.
    pub name: &'static str,
    /// The implementation.
    ///
    /// A raw function pointer rather than a `usize`: converting a function item
    /// to an integer is not allowed in a `static` initialiser, and this table
    /// has to be a `static` so that it needs no allocation at load time.
    pub function: *const (),
    /// First four FP argument positions in bits 0..3, FP result in bit 4.
    pub fp_abi: u8,
}

// SAFETY: the table is immutable and only ever read; the pointers are code
// addresses of functions that live for the whole program.
unsafe impl Sync for Export {}

/// Build an [`Export`] from a function item.
///
/// The `win64` calling convention is not a detail: Windows x64 passes arguments
/// in `rcx`, `rdx`, `r8`, `r9`, while the SysV convention KOSMOS uses
/// internally passes them in `rdi`, `rsi`, `rdx`, `rcx`.  Every function that
/// user code calls must therefore be declared `extern "win64"`.
#[macro_export]
macro_rules! export {
    ($name:literal, $function:path) => {
        $crate::module::Export { name: $name, function: $function as *const (), fp_abi: 0 }
    };
}

/// Export a function accepting or returning scalar floating-point values.
#[macro_export]
macro_rules! fp_export {
    ($name:literal, $function:path, $abi:expr) => {
        $crate::module::Export { name: $name, function: $function as *const (), fp_abi: $abi }
    };
}

/// The global host.
///
/// Stored as a trait object rather than an integer so the vtable travels with
/// the pointer; a fat pointer cannot be squeezed into a `usize`.
struct HostSlot(UnsafeCell<Option<&'static mut dyn crate::host::Host>>);

// SAFETY: the slot is written once during boot and read afterwards, and the
// subsystem only runs on one thread.
unsafe impl Sync for HostSlot {}

static HOST: HostSlot = HostSlot(UnsafeCell::new(None));

/// Install the host the subsystem talks to.
pub fn install_host(host: &'static mut dyn crate::host::Host) {
    // SAFETY: single threaded boot, this is the only writer.
    unsafe { *HOST.0.get() = Some(host) };
}

/// Run `f` with the host, panicking when none is installed.
///
/// Every API entry point goes through here, so a missing host is caught
/// immediately rather than turning into a null pointer dereference somewhere in
/// the middle of a file operation.
pub fn with_host<R>(f: impl FnOnce(&mut dyn crate::host::Host) -> R) -> R {
    // SAFETY: `install_host` stored a `'static mut` reference and the subsystem
    // is single threaded, so handing it out again cannot alias.
    let slot = unsafe { &mut *HOST.0.get() };
    match slot {
        Some(host) => f(&mut **host),
        None => {
            // No host: the subsystem was called before the kernel finished
            // booting.  There is nothing sensible to do except stop.
            kosmos_log::write_args(format_args!("win32: no host installed\n"));
            loop {
                core::hint::spin_loop();
            }
        }
    }
}

/// Compare two DLL names the way Windows does: case insensitively, and ignoring
/// a missing `.dll` suffix.
fn same_module(left: &str, right: &str) -> bool {
    strip_suffix(left).eq_ignore_ascii_case(strip_suffix(right))
}

/// Drop a trailing `.dll`, so `kernel32` and `KERNEL32.dll` are the same module.
fn strip_suffix(name: &str) -> &str {
    let name = name.trim();
    if name.len() > 4 && name.get(name.len() - 4..).is_some_and(|s| s.eq_ignore_ascii_case(".dll")) {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Resolve `symbol` in `module`, returning the address to bind the import to.
///
/// Modules KOSMOS does not implement return `None`, which makes the loader fail
/// with a clear message instead of binding the import to zero and crashing the
/// program at its first call.
pub fn resolve(module: &str, symbol: &str) -> Option<u64> {
    let table = crate::modules::table();
    for (name, exports) in table {
        if !same_module(module, name) {
            continue;
        }
        for export in exports.iter() {
            if export.name.eq_ignore_ascii_case(symbol) {
                return Some(export.function as usize as u64);
            }
        }
        kdebug!("win32: {module}!{symbol} is not implemented");
        return None;
    }
    kdebug!("win32: module {module} is not implemented");
    None
}

/// Whether `module` is one KOSMOS provides.
pub fn has_module(module: &str) -> bool {
    crate::modules::table().iter().any(|(name, _)| same_module(module, name))
}


/// User callback dispatch is separate from Host's mutable borrow: the function
/// may reenter the Win32 subsystem and call Host again before it returns.
type UserCallback = fn(u64, [u64; 4], Option<&[u8]>) -> Option<u64>;
static USER_CALLBACK: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

pub fn install_user_callback(function: UserCallback) {
    USER_CALLBACK.store(function as usize, core::sync::atomic::Ordering::Release);
}

pub fn user_callback(address: usize, args: [u64; 4]) -> Option<u64> {
    user_callback_with_data(address, args, None)
}

/// Copy the supplied message structure to a temporary user buffer and give
/// the callback its pointer as LPARAM. No supervisor pointers are exposed.
pub fn user_callback_with_data(address: usize, args: [u64; 4], payload: Option<&[u8]>) -> Option<u64> {
    let dispatcher = USER_CALLBACK.load(core::sync::atomic::Ordering::Acquire);
    if dispatcher == 0 { return None; }
    let function: UserCallback = unsafe { core::mem::transmute(dispatcher) };
    function(address as u64, args, payload)
}


type Spawn = fn(&str, &str) -> Option<i32>;
static SPAWN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

pub fn install_spawn(function: Spawn) {
    SPAWN.store(function as usize, core::sync::atomic::Ordering::Release);
}

pub fn spawn(path: &str, command_line: &str) -> Option<i32> {
    let address = SPAWN.load(core::sync::atomic::Ordering::Acquire);
    if address == 0 { return None; }
    let function: Spawn = unsafe { core::mem::transmute(address) };
    function(path, command_line)
}
