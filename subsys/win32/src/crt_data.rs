//! Per-program CRT variables imported by address, not executable thunks.

#[derive(Clone, Copy)]
pub enum Export {
    WideCommandLine,
    WideInitialEnvironment,
}

impl Export {
    pub fn from_import(dll: &str, name: &str) -> Option<Self> {
        if !dll.eq_ignore_ascii_case("msvcrt") && !dll.eq_ignore_ascii_case("msvcrt.dll") {
            return None;
        }
        match name {
            "_wcmdln" => Some(Self::WideCommandLine),
            "__winitenv" => Some(Self::WideInitialEnvironment),
            _ => None,
        }
    }

    pub const fn offset(self) -> usize {
        match self {
            Self::WideCommandLine => 0,
            Self::WideInitialEnvironment => 8,
        }
    }
}

/// Write the exported pointer variables, a null-terminated empty environment
/// array, and the original UTF-16 command line into one zeroed user page.
/// Returns false rather than publishing a truncated or partial command line.
pub fn initialise(out: &mut [u8], base: u64, command_line: &str) -> bool {
    const ENV: usize = 16;
    const LINE: usize = 24;
    let Some(required) = (command_line.encode_utf16().count() + 1).checked_mul(2) else {
        return false;
    };
    if out.len().saturating_sub(LINE) < required || base.checked_add(LINE as u64).is_none() {
        return false;
    }
    out[..8].copy_from_slice(&(base + LINE as u64).to_le_bytes());
    out[8..16].copy_from_slice(&(base + ENV as u64).to_le_bytes());
    out[ENV..LINE].fill(0);
    for (slot, unit) in out[LINE..]
        .chunks_exact_mut(2)
        .zip(command_line.encode_utf16().chain(core::iter::once(0)))
    {
        slot.copy_from_slice(&unit.to_le_bytes());
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_imports_point_to_live_storage() {
        let mut page = [0xaa; 64];
        assert!(initialise(&mut page, 0x8000000000, "x 🌙"));
        assert_eq!(
            u64::from_le_bytes(page[0..8].try_into().unwrap()),
            0x8000000018
        );
        assert_eq!(
            u64::from_le_bytes(page[8..16].try_into().unwrap()),
            0x8000000010
        );
        assert_eq!(&page[16..24], &[0; 8]);
        assert_eq!(
            &page[24..34],
            &[0x78, 0, 0x20, 0, 0x3c, 0xd8, 0x19, 0xdf, 0, 0]
        );
        assert!(!initialise(&mut page[..24], 0x8000000000, "x"));
    }
}
