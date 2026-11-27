//! Drawing text at any size.
//!
//! The system has one font: five by seven pixels, designed for a text console
//! where a character is eight pixels tall.  A crash screen needs the same
//! letterforms at four times that size, and a boot screen at whatever fits - so
//! text is drawn by scaling the font rather than by having several fonts.
//!
//! Scaling a bitmap font by a whole number keeps every stroke crisp: each source
//! pixel becomes a square block.  A fractional scale would produce blurred or
//! broken glyphs, which is why the scale is an integer.

use crate::Screen;

/// Width of one character cell at a given scale.
pub const fn cell_width(scale: u32) -> i32 {
    kosmos_font::CELL_WIDTH as i32 * scale as i32
}

/// Height of one character cell at a given scale.
pub const fn cell_height(scale: u32) -> i32 {
    kosmos_font::CELL_HEIGHT as i32 * scale as i32
}

/// How wide a string is, in pixels.
pub fn width(text: &str, scale: u32) -> i32 {
    text.chars().count() as i32 * cell_width(scale)
}

/// Draw a string with its top left corner at a point.
///
/// `background` of `None` leaves whatever is behind the glyphs alone.  Anything
/// outside ASCII is drawn as a space: the font has no other glyphs, and a
/// substitution is better than a surprise.
pub fn draw(
    screen: &dyn Screen,
    x: i32,
    y: i32,
    text: &str,
    scale: u32,
    colour: u32,
    background: Option<u32>,
) {
    let scale = scale.max(1);
    let mut cursor = x;
    for character in text.chars() {
        let byte = if character.is_ascii() { character as u8 } else { b' ' };

        // The whole cell, not just the glyph: the gap to the right and the
        // descender row belong to it, and an opaque background has to cover
        // them or a redraw leaves the previous character behind.
        for row in 0..kosmos_font::CELL_HEIGHT {
            for column in 0..kosmos_font::CELL_WIDTH {
                let lit = row < kosmos_font::GLYPH_HEIGHT
                    && column < kosmos_font::GLYPH_WIDTH
                    && kosmos_font::pixel(byte, column, row);
                let pixel = match (lit, background) {
                    (true, _) => colour,
                    (false, Some(fill)) => fill,
                    (false, None) => continue,
                };
                // One source pixel becomes a block of `scale` square.
                for dy in 0..scale {
                    for dx in 0..scale {
                        screen.pixel(
                            cursor + column as i32 * scale as i32 + dx as i32,
                            y + row as i32 * scale as i32 + dy as i32,
                            pixel,
                        );
                    }
                }
            }
        }
        cursor += cell_width(scale);
    }
}

/// Draw a string, wrapping at a pixel width.
///
/// Returns the height used, so a caller can lay out the next paragraph below
/// this one.  Wrapping is on spaces, because a word broken mid-way is worse than
/// a ragged edge.
pub fn draw_wrapped(
    screen: &dyn Screen,
    x: i32,
    y: i32,
    max_width: i32,
    text: &str,
    scale: u32,
    colour: u32,
    line_spacing: i32,
) -> i32 {
    let per_line = (max_width / cell_width(scale)).max(1) as usize;
    let mut lines = 0;
    let mut current = alloc_line();
    let mut cursor_y = y;

    for word in text.split_whitespace() {
        let word_length = word.chars().count();
        let needed = if current.is_empty() { word_length } else { current.chars().count() + 1 + word_length };
        if needed > per_line && !current.is_empty() {
            draw(screen, x, cursor_y, &current, scale, colour, None);
            cursor_y += cell_height(scale) + line_spacing;
            lines += 1;
            current.clear();
        }
        if !current.is_empty() {
            current.push(' ');
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        draw(screen, x, cursor_y, &current, scale, colour, None);
        cursor_y += cell_height(scale) + line_spacing;
        lines += 1;
    }
    lines * (cell_height(scale) + line_spacing)
}

/// A growable string for wrapping.
///
/// The wrapping helper needs one, and the crate is `no_std` with `alloc`
/// available, so this is the smallest thing that works.
fn alloc_line() -> alloc::string::String {
    alloc::string::String::new()
}
