//! The KOSMOS command interpreter.
//!
//! This is a *Windows program*: a PE32+ image that imports from `kernel32.dll`
//! and is entered through the Windows x64 calling convention.  It is written
//! from scratch - no CRT, no C, no borrowed source - and it is deliberately
//! `no_std`, because a command interpreter needs to allocate, print and read
//! files, and the Win32 API gives it exactly those three things.
//!
//! The shell it implements is the classic `cmd.exe` one: the same commands,
//! the same syntax, the same prompts.  Where Windows has a behaviour that
//! programs depend on, this follows it; where Windows has an accident of
//! history, this does not.
//!
//! # Layout
//!
//! ```text
//! src/lib.rs     the shell: parsing, built-in commands, the REPL
//! src/main.rs    the PE entry point and the import table
//! src/console.rs console input and output through kernel32
//! src/files.rs   directory listing and file reading through kernel32
//! ```

#![no_std]

extern crate alloc;

pub mod batch;
pub mod console;
pub mod env;
pub mod files;
pub mod shell;

pub use shell::Shell;
