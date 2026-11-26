//! A reader for the bitmap formats the system shows at boot.
//!
//! Deliberately a crate of its own: a boot logo is a picture, and a picture
//! decoder has nothing to do with a kernel.  Anything that needs to draw an
//! image - the boot screen, the error screen, a program that opens a bitmap -
//! uses this and nothing else.
//!
//! # What it reads
//!
//! Windows bitmaps: `BMP`, uncompressed, 24 or 32 bits per pixel, either bottom
//! up (the default) or top down.  That is the format an image editor produces
//! when asked for a bitmap without further ceremony, and it is small enough to
//! decode in a few dozen lines rather than a dependency.
//!
//! # Why not just store raw pixels
//!
//! Because the logo has to be able to be replaced by an artist with an image
//! editor, and a bitmap is what they will save.  Storing it as a bitmap also
//! means the file in the repository can be opened and looked at.

#![no_std]

/// Why an image could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BmpError {
    /// The file is too short to contain the headers it claims.
    Truncated,
    /// The first two bytes are not `BM`.
    NotABitmap,
    /// The pixel data is compressed, which this reader does not implement.
    Compressed,
    /// The image claims a bit depth this reader does not implement.
    UnsupportedDepth,
    /// A width or height of zero, or a header that contradicts itself.
    BadGeometry,
    /// The pixel data runs past the end of the file.
    PixelDataMissing,
}

/// A decoded image.
#[derive(Debug)]
pub struct Bitmap<'a> {
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.  Always positive: a top down image is flipped on read.
    pub height: u32,
    /// The file's bytes, kept so pixels can be produced without a copy.
    data: &'a [u8],
    /// Where the top left pixel starts.
    origin: usize,
    /// Whether rows run downwards in the file instead of upwards.
    top_down: bool,
    /// Row length in bytes, including the padding to a four byte boundary.
    stride: usize,
    /// Bytes per pixel in the file.
    depth: usize,
}

impl<'a> Bitmap<'a> {
    /// Read and validate the headers of a bitmap.
    ///
    /// Nothing is copied: the returned value borrows the file.
    pub fn parse(data: &'a [u8]) -> Result<Bitmap<'a>, BmpError> {
        if data.len() < 54 {
            return Err(BmpError::Truncated);
        }
        if &data[0..2] != b"BM" {
            return Err(BmpError::NotABitmap);
        }

        let pixel_offset = read_u32(data, 10)? as usize;

        // The size of the DIB header decides which variant this is.  A 40 byte
        // header is `BITMAPINFOHEADER`, the one everything writes.
        let header_size = read_u32(data, 14)?;
        if header_size < 40 {
            return Err(BmpError::NotABitmap);
        }

        let width = read_i32(data, 18)?;
        let raw_height = read_i32(data, 22)?;
        let planes = read_u16(data, 26)?;
        let depth_bits = read_u16(data, 28)?;
        let compression = read_u32(data, 30)?;

        if planes != 1 {
            return Err(BmpError::BadGeometry);
        }
        if compression != 0 {
            // Run length encoding and the bitfield variants are not implemented,
            // and pretending otherwise would produce garbage rather than an
            // error.
            return Err(BmpError::Compressed);
        }
        if width <= 0 || raw_height == 0 {
            return Err(BmpError::BadGeometry);
        }

        let depth = match depth_bits {
            24 => 3,
            32 => 4,
            _ => return Err(BmpError::UnsupportedDepth),
        };

        // A negative height means the rows are stored top to bottom, which is
        // how a bitmap that will become an icon is often saved.
        let (height, top_down) = if raw_height < 0 {
            ((-raw_height) as u32, true)
        } else {
            (raw_height as u32, false)
        };

        // Rows are padded to a multiple of four bytes.
        let row_bytes = width as usize * depth;
        let stride = (row_bytes + 3) & !3;

        if pixel_offset >= data.len() {
            return Err(BmpError::PixelDataMissing);
        }
        let needed = stride * (height as usize - 1) + row_bytes;
        if pixel_offset + needed > data.len() {
            return Err(BmpError::PixelDataMissing);
        }

        Ok(Bitmap {
            width: width as u32,
            height,
            data,
            origin: pixel_offset,
            top_down,
            stride,
            depth,
        })
    }

    /// The colour at a pixel, as `0x00RRGGBB`.
    ///
    /// A bitmap stores blue first, which is the opposite of the order the rest
    /// of the system uses, so the swap happens here once.
    pub fn pixel(&self, x: u32, y: u32) -> u32 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        // Bottom up images store the last row first.
        let row = if self.top_down { y } else { self.height - 1 - y } as usize;
        let offset = self.origin + row * self.stride + x as usize * self.depth;
        let blue = self.data[offset] as u32;
        let green = self.data[offset + 1] as u32;
        let red = self.data[offset + 2] as u32;
        (red << 16) | (green << 8) | blue
    }

    /// Whether a pixel is the black the logo is drawn on, and so should not be
    /// painted over the background.
    ///
    /// The boot logo sits on a black field, and painting that field would put a
    /// black square in the middle of the screen.  Treating black as transparent
    /// is what makes the mark float instead.
    pub fn is_blank(&self, x: u32, y: u32) -> bool {
        self.pixel(x, y) == 0
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, BmpError> {
    let bytes = data.get(offset..offset + 2).ok_or(BmpError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, BmpError> {
    let bytes = data.get(offset..offset + 4).ok_or(BmpError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_i32(data: &[u8], offset: usize) -> Result<i32, BmpError> {
    Ok(read_u32(data, offset)? as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a tiny bitmap in memory.
    fn make(width: i32, height: i32, top_down: bool) -> ([u8; 4], [u8; 4]) {
        // Two pixels: red then green.
        let red = [0u8, 0, 255, 0];
        let green = [0u8, 255, 0, 0];
        let _ = (width, height, top_down);
        (red, green)
    }

    #[test]
    fn reads_a_one_pixel_image() {
        let mut file = [0u8; 58];
        file[0..2].copy_from_slice(b"BM");
        file[10..14].copy_from_slice(&54u32.to_le_bytes());
        file[14..18].copy_from_slice(&40u32.to_le_bytes());
        file[18..22].copy_from_slice(&1i32.to_le_bytes());
        file[22..26].copy_from_slice(&1i32.to_le_bytes());
        file[26..28].copy_from_slice(&1u16.to_le_bytes());
        file[28..30].copy_from_slice(&24u16.to_le_bytes());
        // 54 is where the pixels start; one pixel, blue first.
        file[54] = 0;
        file[55] = 0;
        file[56] = 255;

        let bitmap = Bitmap::parse(&file).expect("valid");
        assert_eq!(bitmap.width, 1);
        assert_eq!(bitmap.height, 1);
        assert_eq!(bitmap.pixel(0, 0), 0x00FF_0000);
    }

    #[test]
    fn rejects_a_file_that_is_not_a_bitmap() {
        let file = [0u8; 64];
        assert_eq!(Bitmap::parse(&file).unwrap_err(), BmpError::NotABitmap);
    }

    #[test]
    fn rejects_compression() {
        let mut file = [0u8; 64];
        file[0..2].copy_from_slice(b"BM");
        file[10..14].copy_from_slice(&54u32.to_le_bytes());
        file[14..18].copy_from_slice(&40u32.to_le_bytes());
        file[18..22].copy_from_slice(&1i32.to_le_bytes());
        file[22..26].copy_from_slice(&1i32.to_le_bytes());
        file[26..28].copy_from_slice(&1u16.to_le_bytes());
        file[28..30].copy_from_slice(&24u16.to_le_bytes());
        file[30..34].copy_from_slice(&1u32.to_le_bytes());
        assert_eq!(Bitmap::parse(&file).unwrap_err(), BmpError::Compressed);
    }

    #[test]
    fn unused_helper_stays_out_of_the_way() {
        let _ = make(1, 1, false);
    }
}
