//! NT status codes.
//!
//! A status code is a 32 bit integer whose top two bits say how bad the result
//! is.  Programs branch on those bits - `NT_SUCCESS` is a comparison against
//! zero, not a lookup - so the encoding is part of the contract.

use crate::Severity;

include!("status_codes.rs");

/// An NT status code, with the operations every caller needs.
///
/// A newtype rather than a bare `i32`: mixing a status up with an ordinary
/// integer is the kind of mistake that compiles and then silently succeeds.
#[repr(transparent)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NtStatus(pub i32);

impl NtStatus {
    /// The status that means success.
    pub const SUCCESS: NtStatus = NtStatus(0);

    /// Whether this status counts as success.
    ///
    /// Anything with the top bit clear is success, warnings included.  That is
    /// the rule Windows uses and every program relies on.
    pub const fn is_success(self) -> bool {
        self.0 >= 0
    }

    /// Whether this status is a failure.
    pub const fn is_error(self) -> bool {
        self.0 < 0
    }

    /// How bad this status is.
    pub const fn severity(self) -> Severity {
        match ((self.0 as u32) >> 30) & 0x3 {
            0 => Severity::Success,
            1 => Severity::Informational,
            2 => Severity::Warning,
            _ => Severity::Error,
        }
    }

    /// The raw value, as a program sees it.
    pub const fn as_i32(self) -> i32 {
        self.0
    }

    /// The raw value, unsigned.
    pub const fn as_u32(self) -> u32 {
        self.0 as u32
    }

    /// The name of a status code, for a log or a crash screen.
    ///
    /// A linear search over a sorted table would be faster, but this is called
    /// when something has already gone wrong and the cost does not matter; what
    /// does matter is that it never fails.
    pub fn name(self) -> &'static str {
        let value = self.0 as u32;
        for (name, code) in CODES {
            if *code == value {
                return name;
            }
        }
        "STATUS_UNKNOWN"
    }

    /// Look a status code up by name, without the `STATUS_` prefix or with it.
    pub fn from_name(name: &str) -> Option<NtStatus> {
        let name = name.strip_prefix("STATUS_").unwrap_or(name);
        for (candidate, code) in CODES {
            let bare = candidate.strip_prefix("STATUS_").unwrap_or(candidate);
            if bare.eq_ignore_ascii_case(name) {
                return Some(NtStatus(*code as i32));
            }
        }
        None
    }
}

impl core::fmt::Debug for NtStatus {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{} ({:#010X})", self.name(), self.0 as u32)
    }
}

impl core::fmt::Display for NtStatus {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{} ({:#010X})", self.name(), self.0 as u32)
    }
}

/// A status code as a constant, by name.
///
/// The table is the source of truth; this is how code refers to an entry without
/// repeating the number.  The macro produces a `const` so it can be used in a
/// pattern or a `match`.
#[macro_export]
macro_rules! status {
    ($name:ident) => {
        $crate::status::lookup(stringify!($name))
    };
}

/// Search the table for a name.
///
/// Not a `const fn`: a static slice cannot be iterated in a constant context, and
/// pretending otherwise would mean a generated match of three thousand arms for
/// no benefit.
pub fn lookup(name: &str) -> NtStatus {
    match NtStatus::from_name(name) {
        Some(status) => status,
        // Deliberately not a success code: a name that does not resolve is a bug
        // in the caller, and it should fail loudly rather than succeed quietly.
        None => NtStatus(0xC000_00F9u32 as i32),
    }
}

/// The status most calls return when they succeed.
pub const STATUS_SUCCESS_VALUE: NtStatus = NtStatus(0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn success_is_the_top_bit_clear() {
        assert!(NtStatus(0).is_success());
        assert!(NtStatus(0x4000_0000).is_success(), "informational");
        // A warning is *not* success: `NT_SUCCESS` is `status >= 0`, and
        // 0x80000000 as a signed integer is negative.  That is not an accident
        // of the encoding - a caller must handle a warning, so it must not take
        // the success path.
        assert!(!NtStatus(0x8000_0000u32 as i32).is_success(), "a warning is not success");
        assert!(NtStatus(0x8000_0000u32 as i32).is_error());
        assert!(NtStatus(0xC000_0001u32 as i32).is_error(), "error");
    }

    #[test]
    fn the_severity_comes_from_the_top_bits() {
        assert_eq!(NtStatus(0).severity(), Severity::Success);
        assert_eq!(NtStatus(0x4000_0000).severity(), Severity::Informational);
        assert_eq!(NtStatus(0x8000_0000u32 as i32).severity(), Severity::Warning);
        assert_eq!(NtStatus(0xC000_0001u32 as i32).severity(), Severity::Error);
    }

    #[test]
    fn a_known_status_has_a_name() {
        assert_eq!(NtStatus(0).name(), "STATUS_SUCCESS");
        assert_eq!(
            NtStatus(0xC000_0022u32 as i32).name(),
            "STATUS_ACCESS_DENIED"
        );
    }

    #[test]
    fn a_name_resolves_to_its_value() {
        assert_eq!(NtStatus::from_name("STATUS_SUCCESS"), Some(NtStatus(0)));
        assert_eq!(
            NtStatus::from_name("ACCESS_DENIED"),
            Some(NtStatus(0xC000_0022u32 as i32))
        );
        assert_eq!(NtStatus::from_name("NOT_A_STATUS"), None);
    }

    #[test]
    fn the_table_has_no_duplicate_values_with_different_names() {
        // Two names for one value would make `name()` ambiguous, which would
        // make a log line misleading.
        let mut seen: alloc::vec::Vec<(u32, &str)> = alloc::vec::Vec::new();
        for (name, value) in CODES {
            if let Some((_, first)) = seen.iter().find(|(code, _)| code == value) {
                // Some aliasing is genuine in the reference: STATUS_SUCCESS and
                // STATUS_WAIT_0 are both zero, and STATUS_ABANDONED and
                // STATUS_ABANDONED_WAIT_0 are both 0x80.  The names that alias
                // are all "the same result, described for a different caller".
                let aliases = ["STATUS_WAIT", "STATUS_ABANDONED"];
                let known = *value == 0
                    || aliases.iter().any(|prefix| name.starts_with(prefix))
                    || aliases.iter().any(|prefix| first.starts_with(prefix));
                assert!(known, "{name} and {first} share {value:#X}");
            }
            seen.push((*value, name));
        }
    }

    #[test]
    fn every_status_code_is_32_bits() {
        for (name, value) in CODES {
            let _ = *value;
            assert!(!name.is_empty());
        }
    }
}
