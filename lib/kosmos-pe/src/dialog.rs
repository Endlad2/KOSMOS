//! Numeric Win32 dialog resources: standard DLGTEMPLATE and DIALOGEX.
use crate::{u16_at, u32_at, PeError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field<'a> {
    Empty,
    Id(u16),
    /// UTF-16LE bytes, excluding the terminating zero.
    Text(&'a [u8]),
}

#[derive(Debug)]
pub struct Dialog<'a> {
    pub extended: bool,
    pub style: u32,
    pub bounds: [i16; 4],
    pub menu: Field<'a>,
    pub class: Field<'a>,
    pub title: Field<'a>,
    controls: u16,
    reader: Reader<'a>,
}

#[derive(Debug, Clone, Copy)]
pub struct Control<'a> {
    pub style: u32,
    pub id: u32,
    pub bounds: [i16; 4],
    pub class: Field<'a>,
    pub title: Field<'a>,
}

#[derive(Debug, Clone, Copy)]
struct Reader<'a> { data: &'a [u8], offset: usize }

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], PeError> {
        let end = self.offset.checked_add(n).ok_or(PeError::BadOffset)?;
        let bytes = self.data.get(self.offset..end).ok_or(PeError::Truncated)?;
        self.offset = end;
        Ok(bytes)
    }
    fn word(&mut self) -> Result<u16, PeError> { u16_at(self.take(2)?, 0) }
    fn dword(&mut self) -> Result<u32, PeError> { u32_at(self.take(4)?, 0) }
    fn align(&mut self) -> Result<(), PeError> {
        self.take((4 - self.offset % 4) % 4)?;
        Ok(())
    }
    fn bounds(&mut self) -> Result<[i16; 4], PeError> {
        Ok([self.word()? as i16, self.word()? as i16, self.word()? as i16, self.word()? as i16])
    }
    fn field(&mut self) -> Result<Field<'a>, PeError> {
        let start = self.offset;
        match self.word()? {
            0 => Ok(Field::Empty),
            0xffff => Ok(Field::Id(self.word()?)),
            _ => {
                while self.word()? != 0 {}
                Ok(Field::Text(&self.data[start..self.offset - 2]))
            }
        }
    }
}

impl<'a> Dialog<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, PeError> {
        let mut r = Reader { data, offset: 0 };
        let extended = u16_at(data, 2)? == 0xffff;
        let style = if extended {
            if r.word()? != 1 || r.word()? != 0xffff { return Err(PeError::BadData) }
            r.take(8)?; // help ID and extended style
            r.dword()?
        } else {
            let style = r.dword()?;
            r.dword()?; // extended style
            style
        };
        let controls = r.word()?;
        let bounds = r.bounds()?;
        let menu = r.field()?;
        let class = r.field()?;
        let title = r.field()?;
        if style & 0x40 != 0 { // DS_SETFONT
            r.take(if extended { 6 } else { 2 })?;
            r.field()?; // typeface
        }
        Ok(Self { extended, style, bounds, menu, class, title, controls, reader: r })
    }

    pub fn visit_controls(&self, mut visit: impl FnMut(Control<'a>)) -> Result<u16, PeError> {
        let mut r = self.reader;
        for _ in 0..self.controls {
            r.align()?;
            let style = if self.extended {
                r.take(8)?;
                r.dword()?
            } else {
                let style = r.dword()?;
                r.dword()?;
                style
            };
            let bounds = r.bounds()?;
            let id = if self.extended { r.dword()? } else { u32::from(r.word()?) };
            let class = r.field()?;
            let title = r.field()?;
            let extra = usize::from(r.word()?);
            if extra != 0 {
                // In the standard format the byte count includes its own WORD.
                let payload = if self.extended { extra } else {
                    extra.checked_sub(2).ok_or(PeError::BadData)?
                };
                r.take(payload)?;
            }
            visit(Control { style, id, bounds, class, title });
        }
        Ok(self.controls)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;
    fn words(v: &mut Vec<u8>, values: &[u16]) {
        for value in values { v.extend(value.to_le_bytes()); }
    }
    #[test]
    fn extended_button_and_truncation() {
        let mut data = Vec::new();
        words(&mut data, &[1, 0xffff, 0, 0, 0, 0, 0, 0, 1, 0, 0, 40, 20, 0, 0, 0]);
        words(&mut data, &[0, 0, 0, 0, 0, 0, 1, 2, 20, 8, 201, 0, 0xffff, 0x80, 55, 0, 0]);
        let d = Dialog::parse(&data).unwrap();
        assert!(d.extended);
        assert_eq!(d.visit_controls(|c| {
            assert_eq!(c.id, 201);
            assert_eq!(c.class, Field::Id(0x80));
            assert_eq!(c.title, Field::Text(&[55, 0]));
        }).unwrap(), 1);
        data.pop();
        assert!(Dialog::parse(&data).unwrap().visit_controls(|_| {}).is_err());
    }
    #[test]
    fn standard_template_preserves_coordinates() {
        let mut data = Vec::new();
        words(&mut data, &[0, 0, 0, 0, 1, 2, 4, 100, 50, 0, 0, 0]);
        words(&mut data, &[0, 0, 0, 0, 0xffff, 6, 32, 12, 21, 0xffff, 0x82, 0, 0]);
        let d = Dialog::parse(&data).unwrap();
        assert!(!d.extended);
        assert_eq!(d.bounds, [2, 4, 100, 50]);
        assert_eq!(d.visit_controls(|item| {
            assert_eq!(item.bounds, [-1, 6, 32, 12]);
            assert_eq!(item.class, Field::Id(0x82));
        }).unwrap(), 1);
    }
}
