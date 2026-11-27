//! Globally unique identifiers.
//!
//! A GUID is sixteen bytes in a peculiar order: the first three fields are
//! little endian and the last eight are not.  That is a historical accident, and
//! it is load bearing - a program compares the bytes, so the layout has to match
//! exactly.

/// A GUID, as Windows lays it out.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Guid {
    /// The first field.
    pub data1: u32,
    /// The second field.
    pub data2: u16,
    /// The third field.
    pub data3: u16,
    /// The last eight bytes, in order.
    pub data4: [u8; 8],
}

impl Guid {
    /// The nil GUID, which is all zeroes.
    pub const NIL: Guid = Guid { data1: 0, data2: 0, data3: 0, data4: [0; 8] };

    /// Build a GUID from its parts, as a header spells it.
    pub const fn new(data1: u32, data2: u16, data3: u16, data4: [u8; 8]) -> Guid {
        Guid { data1, data2, data3, data4 }
    }

    /// Whether this is the nil GUID.
    pub fn is_nil(&self) -> bool {
        *self == Guid::NIL
    }

    /// Whether two GUIDs are equal.
    pub fn equals(&self, other: &Guid) -> bool {
        self == other
    }

    /// Write the GUID as text, into a caller supplied buffer.
    ///
    /// The format is the one Windows uses: eight, four, four, four and twelve
    /// hexadecimal digits in braces.  Returns the number of characters written,
    /// or zero when the buffer is too small - a truncated GUID is worse than
    /// none, because it looks valid.
    pub fn to_string(&self, buffer: &mut [u8]) -> usize {
        const NEEDED: usize = 38; // {xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}
        if buffer.len() < NEEDED {
            return 0;
        }
        const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
        let mut cursor = 0usize;
        let mut push = |byte: u8, buffer: &mut [u8], cursor: &mut usize| {
            buffer[*cursor] = byte;
            *cursor += 1;
        };
        let mut hex = |value: u32, digits: u32, buffer: &mut [u8], cursor: &mut usize| {
            for position in (0..digits).rev() {
                let nibble = ((value >> (position * 4)) & 0xF) as usize;
                buffer[*cursor] = DIGITS[nibble];
                *cursor += 1;
            }
        };

        push(b'{', buffer, &mut cursor);
        hex(self.data1, 8, buffer, &mut cursor);
        push(b'-', buffer, &mut cursor);
        hex(u32::from(self.data2), 4, buffer, &mut cursor);
        push(b'-', buffer, &mut cursor);
        hex(u32::from(self.data3), 4, buffer, &mut cursor);
        push(b'-', buffer, &mut cursor);
        hex(u32::from(self.data4[0]), 2, buffer, &mut cursor);
        hex(u32::from(self.data4[1]), 2, buffer, &mut cursor);
        push(b'-', buffer, &mut cursor);
        for byte in &self.data4[2..] {
            hex(u32::from(*byte), 2, buffer, &mut cursor);
        }
        push(b'}', buffer, &mut cursor);
        cursor
    }
}

impl core::fmt::Debug for Guid {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut text = [0u8; 40];
        let length = self.to_string(&mut text);
        match core::str::from_utf8(&text[..length]) {
            Ok(text) => formatter.write_str(text),
            Err(_) => formatter.write_str("<guid>"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guid_is_sixteen_bytes() {
        assert_eq!(core::mem::size_of::<Guid>(), 16);
    }

    #[test]
    fn the_nil_guid_is_all_zeroes() {
        assert!(Guid::NIL.is_nil());
        let other = Guid::new(1, 0, 0, [0; 8]);
        assert!(!other.is_nil());
    }

    #[test]
    fn a_guid_prints_the_way_windows_prints_it() {
        let guid = Guid::new(
            0x12345678,
            0x9ABC,
            0xDEF0,
            [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
        );
        let mut buffer = [0u8; 40];
        let length = guid.to_string(&mut buffer);
        assert_eq!(
            core::str::from_utf8(&buffer[..length]).unwrap(),
            "{12345678-9ABC-DEF0-1122-334455667788}"
        );
        assert_eq!(length, 38);
    }

    #[test]
    fn a_buffer_that_is_too_small_is_refused() {
        let guid = Guid::NIL;
        let mut buffer = [0u8; 10];
        assert_eq!(guid.to_string(&mut buffer), 0);
    }

    #[test]
    fn equality_compares_every_byte() {
        let base = Guid::new(1, 2, 3, [4, 5, 6, 7, 8, 9, 10, 11]);
        assert!(base.equals(&base));
        let mut different = base;
        different.data4[7] = 99;
        assert!(!base.equals(&different));
    }
}
