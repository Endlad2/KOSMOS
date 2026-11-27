//! The object manager.
//!
//! Everything a program can name and hold in Windows is an *object*: a file, a
//! process, a thread, a key, a section, an event.  They share one header, one
//! lifetime rule and one way of being referenced - and that shared machinery is
//! what this crate is.
//!
//! # The two things an object has to get right
//!
//! **Lifetime.**  An object lives while something references it.  The rule is
//! the same everywhere: a reference is taken when a handle is opened or a
//! pointer is stored, and given back when the handle closes or the pointer is
//! dropped.  The last reference runs the type's delete procedure.  Getting this
//! wrong is a use after free, so the count is here rather than in each type.
//!
//! **Naming.**  Handles are per process and are small integers; objects are
//! shared and live in one namespace.  The table that maps one to the other is
//! the only place the two worlds meet, which is why it is written once here.
//!
//! # Why a crate of its own
//!
//! None of this needs privilege.  Keeping it out of the kernel means the handle
//! table and the reference counting - the two places a mistake is a security
//! bug - can be tested on the host, with thousands of operations, in a second.

#![no_std]

extern crate alloc;

pub mod handle;
pub mod header;
pub mod wait;

pub use handle::{HandleTable, HandleValue};
pub use header::{Object, ObjectHeader, ObjectType};
pub use wait::{WaitBlock, WaitResult, WaitState};
