use alloc::vec::Vec;

/// Read the selected entry from a Win32 RT_STRING block, returning the offset
/// and UTF-16 units. Zero length strings are valid and still occupy two bytes.
pub fn string_in_block(mut bytes: &[u8], index: usize) -> Option<(usize, Vec<u16>)> {
    if index >= 16 {
        return None;
    }
    let mut offset = 0;
    for item in 0..=index {
        let length = usize::from(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?));
        let end = 2 + length * 2;
        let text = bytes.get(2..end)?;
        if item == index {
            return Some((
                offset + 2,
                text.chunks_exact(2)
                    .map(|u| u16::from_le_bytes([u[0], u[1]]))
                    .collect(),
            ));
        }
        bytes = bytes.get(end..)?;
        offset += end;
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn string_table_offsets_and_truncation() {
        let block = [0, 0, 2, 0, b'A', 0, 255, 0x20, 1, 0];
        assert_eq!(super::string_in_block(&block, 0), Some((2, alloc::vec![])));
        assert_eq!(
            super::string_in_block(&block, 1),
            Some((4, alloc::vec![0x41, 0x20ff]))
        );
        assert_eq!(super::string_in_block(&block, 2), None);
        assert_eq!(super::string_in_block(&block, 16), None);
    }
}
