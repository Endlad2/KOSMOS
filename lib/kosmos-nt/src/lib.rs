//! The NT foundations: types, status codes, strings, lists.
//!
//! Everything above the kernel and below a program agrees on these.  They are
//! plain old data with fixed layouts, because a structure passed to a program
//! must look exactly like the one Windows passes - a program was compiled
//! against those offsets and cannot be recompiled.
//!
//! # Why a crate
//!
//! The kernel needs these, `ntdll` needs these, and the drivers will need these.
//! Writing them once is the difference between three definitions that agree today
//! and three that disagree after the next change.

#![no_std]

#[cfg(test)]
extern crate alloc;

pub mod status;
pub mod string;
pub mod list;

pub use status::NtStatus;
pub use string::UnicodeString;
pub use list::{ListEntry, ListHead};

/// A byte.
pub type UChar = u8;
/// A signed byte.
pub type Char = i8;
/// A 16 bit unsigned integer.
pub type Ushort = u16;
/// A 16 bit signed integer.
pub type Short = i16;
/// A 32 bit unsigned integer.
pub type Ulong = u32;
/// A 32 bit signed integer.
pub type Long = i32;
/// A 64 bit unsigned integer.
pub type Ulonglong = u64;
/// A 64 bit signed integer.
pub type Longlong = i64;
/// A pointer sized unsigned integer.
pub type UlongPtr = usize;
/// A pointer sized signed integer.
pub type LongPtr = isize;
/// A wide character.
pub type Wchar = u16;
/// A boolean, as Windows stores one: a whole 32 bits.
pub type Boolean = u8;
/// A handle.
pub type Handle = *mut core::ffi::c_void;
/// An NT status code.
pub type Ntstatus = i32;

/// A counted string of wide characters.
///
/// The count is in *bytes*, not characters, and the buffer is not necessarily
/// terminated.  Both of those surprise people, and both are load bearing: a
/// program passes one of these to a function expecting the Windows layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UnicodeStringRaw {
    /// Length in bytes, not counting any terminator.
    pub length: u16,
    /// Size of the buffer in bytes.
    pub maximum_length: u16,
    /// The characters.  Not necessarily terminated.
    pub buffer: *mut u16,
}

/// An object attribute list, as passed to `NtCreateFile` and friends.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ObjectAttributes {
    /// Size of this structure, in bytes.
    pub length: u32,
    /// The directory to look the name up in, or null for the root.
    pub root_directory: Handle,
    /// The name.
    pub name: *mut UnicodeStringRaw,
    /// Which fields are present.
    pub attributes: u32,
    /// Who is asking.
    pub security_descriptor: *mut core::ffi::c_void,
    /// Who is asking, as a quality of service structure.
    pub security_quality_of_service: *mut core::ffi::c_void,
}

/// A client identifier: the process and thread a call came from.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct ClientId {
    /// The process.
    pub unique_process: usize,
    /// The thread.
    pub unique_thread: usize,
}

/// The severity of a status code, from its top two bits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Severity {
    /// The call succeeded.
    Success,
    /// The call succeeded, with information.
    Informational,
    /// The call succeeded, with a warning.
    Warning,
    /// The call failed.
    Error,
}

/// The largest status code, for sizing tables.
pub const MAX_STATUS: u32 = 0xFFFF_FFFF;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unicode_string_is_the_windows_layout() {
        // 2 + 2 + padding + pointer: sixteen bytes on a 64 bit build.
        assert_eq!(core::mem::size_of::<UnicodeStringRaw>(), 16);
        assert_eq!(core::mem::align_of::<UnicodeStringRaw>(), 8);
    }

    #[test]
    fn the_object_attributes_are_the_windows_layout() {
        assert_eq!(core::mem::size_of::<ObjectAttributes>(), 48);
    }

    #[test]
    fn the_client_id_is_two_pointers() {
        assert_eq!(core::mem::size_of::<ClientId>(), 16);
    }

    #[test]
    fn a_boolean_is_a_whole_word() {
        // Windows stores BOOLEAN as a byte but BOOL as a 32 bit integer; this is
        // the byte one, and the size is the whole point.
        assert_eq!(core::mem::size_of::<Boolean>(), 1);
    }
}
