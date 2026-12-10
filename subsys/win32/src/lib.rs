//! The KOSMOS Win32 subsystem.
//!
//! KOSMOS is not a Windows clone and does not want to be one.  It is an
//! operating system with a *Windows personality*: a set of modules that present
//! the Win32 API to programs that expect it, implemented from scratch on top of
//! KOSMOS's own primitives.
//!
//! # Structure
//!
//! ```text
//! subsys/win32
//!   types      the Windows ABI, spelled out exactly
//!   host       what the subsystem needs from the kernel, and nothing more
//!   module     the DLL registry and import resolution
//!   modules    the export tables of every module KOSMOS provides
//!   kernel32   the Win32 base API
//!   ntdll      the native API
//! ```
//!
//! # The boundary
//!
//! The subsystem never touches a disk, a screen or a page table.  It asks the
//! kernel through [`host::Host`], which the kernel implements.  That keeps the
//! Windows semantics in one place, independent of how KOSMOS stores files, and
//! makes the whole subsystem testable on a host machine.
//!
//! # Calling convention
//!
//! Every exported function is `extern "win64"`.  Windows x64 passes arguments in
//! `rcx`, `rdx`, `r8`, `r9`; the SysV convention KOSMOS uses internally passes
//! them in `rdi`, `rsi`, `rdx`, `rcx`.  Declaring the convention is not
//! decoration: it is the difference between a working DLL and a crash on the
//! first call.

#![no_std]

extern crate alloc;

pub mod base_api;
pub mod clipboard;
pub mod crt_data;
pub mod crt_format;
pub mod crt_process;
pub mod gdi32;
pub mod heap;
pub mod host;
pub mod keyboard;
pub mod kernel32;
#[allow(non_snake_case)]
pub mod loader_api;
pub mod menu;
pub mod module;
pub mod modules;
pub mod msvcrt;
pub mod ntdll;
pub mod resources;
pub mod registry;
pub mod shell_ui;
pub mod types;
pub mod user32;
pub mod unwind;

pub use host::{FileInfo, Host};
pub use module::{install_host, resolve};
