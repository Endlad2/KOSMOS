//! The NT run-time library.
//!
//! The functions `ntdll` exports as `Rtl*`: memory, strings, bitmaps, heaps,
//! critical sections, paths, times and the rest.  They are the substrate every
//! other part of the system stands on, and a program can call all of them.
//!
//! # Why a separate crate from the kernel
//!
//! Almost none of this needs to be privileged.  Keeping it out of the kernel
//! means it can be tested on the host, which is the only way several hundred
//! small functions ever get tested at all.
//!
//! # The rule the modules follow
//!
//! Every function takes the arguments Windows takes, returns what Windows
//! returns, and handles the same edge cases.  Where the reference does something
//! surprising - a clamped length, a `u32::MAX` sentinel, a warning that is not a
//! success - the surprise is documented at the function rather than smoothed
//! over, because a program was compiled against the surprise.

#![no_std]

#[cfg(test)]
extern crate alloc;

pub mod bitmap;
pub mod crc;
pub mod guid;
pub mod memory;

pub use bitmap::Bitmap;
pub use guid::Guid;
