//! Linear framebuffer text console.
//!
//! Renders the [`kosmos_font`] bitmap into the framebuffer the firmware set up
//! for us.  Works identically for the VBE mode chosen by the BIOS loader and
//! the GOP mode chosen by the UEFI loader; the only thing that differs is the
//! pixel byte order, which [`PixelFormat`] tells us.

use core::cell::UnsafeCell;

use kosmos_bootinfo::{FramebufferInfo, PixelFormat};
use kosmos_font::{CELL_HEIGHT, CELL_WIDTH, GLYPH_HEIGHT, GLYPH_WIDTH};
use kosmos_log::Console;

/// A 24 bit colour, `0x00RRGGBB`.
pub type Rgb = u32;

/// Classic VGA palette entries we use.
pub const BLACK: Rgb = 0x0000_0000;
pub const WHITE: Rgb = 0x00FF_FFFF;
pub const LIGHT_GREY: Rgb = 0x00AA_AA_AA;
pub const GREEN: Rgb = 0x0055_FF55;
pub const YELLOW: Rgb = 0x00FF_FF55;
pub const RED: Rgb = 0x00FF_5555;
pub const CYAN: Rgb = 0x0055_FFFF;

/// The mutable part of the console.
struct State {
    cursor_x: usize,
    cursor_y: usize,
    foreground: Rgb,
    background: Rgb,
    /// Where the software cursor is, in pixels.
    cursor_x_pixel: usize,
    cursor_y_pixel: usize,
    /// Whether it is currently drawn.
    cursor_visible: bool,
}

impl State {
    const fn new() -> Self {
        Self {
            cursor_x: 0,
            cursor_y: 0,
            foreground: LIGHT_GREY,
            background: BLACK,
            cursor_x_pixel: 0,
            cursor_y_pixel: 0,
            cursor_visible: false,
        }
    }
}

/// Size of the software cursor, in pixels.
const CURSOR_WIDTH: usize = 12;
/// Height of the software cursor, in pixels.
const CURSOR_HEIGHT: usize = 19;

/// What one pixel of the cursor should be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CursorPixel {
    /// Nothing: the screen shows through.
    None,
    /// The black edge that makes the cursor visible on a light background.
    Outline,
    /// The white body.
    Body,
}

/// The arrow shape.
///
/// Written out as rows rather than computed: a cursor is a picture, and a
/// picture is clearer as one.
fn cursor_shape(col: usize, row: usize) -> CursorPixel {
    // The left edge and the diagonal, with a notch for the tail.
    const OUTLINE: [u16; CURSOR_HEIGHT] = [
        0b1000_0000_0000,
        0b1100_0000_0000,
        0b1110_0000_0000,
        0b1111_0000_0000,
        0b1111_1000_0000,
        0b1111_1100_0000,
        0b1111_1110_0000,
        0b1111_1111_0000,
        0b1111_1111_1000,
        0b1111_1111_1100,
        0b1111_1111_1110,
        0b1111_1110_0000,
        0b1111_0110_0000,
        0b1110_0110_0000,
        0b1100_0110_0000,
        0b1000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
    ];
    const BODY: [u16; CURSOR_HEIGHT] = [
        0b0000_0000_0000,
        0b0100_0000_0000,
        0b0110_0000_0000,
        0b0111_0000_0000,
        0b0111_1000_0000,
        0b0111_1100_0000,
        0b0111_1110_0000,
        0b0111_1111_0000,
        0b0111_1111_1000,
        0b0111_1111_1100,
        0b0111_1111_0000,
        0b0111_1010_0000,
        0b0101_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
        0b0000_0110_0000,
    ];
    if row >= CURSOR_HEIGHT || col >= CURSOR_WIDTH {
        return CursorPixel::None;
    }
    // The mask is twelve bits wide, most significant bit leftmost.
    let bit = 11 - col;
    let outline = OUTLINE[row] >> bit & 1 == 1;
    let body = BODY[row] >> bit & 1 == 1;
    if body {
        CursorPixel::Body
    } else if outline {
        CursorPixel::Outline
    } else {
        CursorPixel::None
    }
}

/// A text console drawn into a linear framebuffer.
pub struct FramebufferConsole {
    base: *mut u8,
    width: usize,
    height: usize,
    /// Bytes per scan line.
    pitch: usize,
    bytes_per_pixel: usize,
    format: PixelFormat,
    /// Integer scale factor applied to the font.
    scale: usize,
    cell_width: usize,
    cell_height: usize,
    columns: usize,
    rows: usize,
    /// Cursor position and colours change at runtime; everything else is
    /// immutable after construction.
    state: UnsafeCell<State>,
    /// The pixels the cursor is covering, so hiding it restores the screen.
    cursor_saved: UnsafeCell<[u32; CURSOR_WIDTH * CURSOR_HEIGHT]>,
}

// SAFETY: the console owns the framebuffer.  All mutation happens through
// `&self` using `UnsafeCell`, and the console is only ever driven from one CPU
// at a time (boot is single threaded, later the console lock serialises it).
unsafe impl Sync for FramebufferConsole {}

impl FramebufferConsole {
    /// Create a console for `info`, or `None` when there is no usable
    /// framebuffer.
    ///
    /// # Safety
    /// The framebuffer described by `info` must not be used by anything else.
    pub unsafe fn new(info: &FramebufferInfo) -> Option<Self> {
        if !info.is_valid() {
            return None;
        }
        let bytes_per_pixel = (info.bpp / 8) as usize;
        if !(3..=4).contains(&bytes_per_pixel) {
            return None;
        }
        // Scale the font up on large displays so text stays readable.
        let scale = if info.width >= 800 && info.height >= 600 { 2 } else { 1 };
        let cell_width = CELL_WIDTH * scale;
        let cell_height = CELL_HEIGHT * scale;
        let columns = info.width as usize / cell_width;
        let rows = info.height as usize / cell_height;
        if columns == 0 || rows == 0 {
            return None;
        }
        Some(Self {
            base: info.address as *mut u8,
            width: info.width as usize,
            height: info.height as usize,
            pitch: info.pitch as usize,
            bytes_per_pixel,
            format: info.format,
            scale,
            cell_width,
            cell_height,
            columns,
            rows,
            state: UnsafeCell::new(State::new()),
            cursor_saved: UnsafeCell::new([0; CURSOR_WIDTH * CURSOR_HEIGHT]),
        })
    }

    /// Mutable access to the cursor and colours.
    ///
    /// # Safety
    /// Only one caller may hold this at a time; the console is used from a
    /// single CPU during boot and later behind the console lock.
    #[allow(clippy::mut_from_ref)]
    unsafe fn state(&self) -> &mut State {
        &mut *self.state.get()
    }

    /// Convert a 24 bit colour into the framebuffer's native pixel value.
    #[inline]
    fn pack(&self, rgb: Rgb) -> u32 {
        let r = (rgb >> 16) & 0xFF;
        let g = (rgb >> 8) & 0xFF;
        let b = rgb & 0xFF;
        match self.format {
            // Memory order B, G, R, X.
            PixelFormat::Bgr => b | (g << 8) | (r << 16),
            // Memory order R, G, B, X (and the fallback).
            _ => r | (g << 8) | (b << 16),
        }
    }

    #[inline]
    fn put_pixel(&self, x: usize, y: usize, colour: u32) {
        if x >= self.width || y >= self.height {
            return;
        }
        let offset = y * self.pitch + x * self.bytes_per_pixel;
        // SAFETY: the offset is inside the framebuffer by construction.
        unsafe {
            match self.bytes_per_pixel {
                4 => core::ptr::write_volatile(self.base.add(offset) as *mut u32, colour),
                3 => {
                    let p = self.base.add(offset);
                    core::ptr::write_volatile(p, (colour & 0xFF) as u8);
                    core::ptr::write_volatile(p.add(1), ((colour >> 8) & 0xFF) as u8);
                    core::ptr::write_volatile(p.add(2), ((colour >> 16) & 0xFF) as u8);
                }
                _ => {}
            }
        }
    }

    /// Read one pixel.
    fn pixel_at(&self, x: usize, y: usize) -> u32 {
        if x >= self.width || y >= self.height {
            return 0;
        }
        // SAFETY: the coordinates are inside the framebuffer.
        unsafe {
            let address = self.base.add(y * self.pitch + x * self.bytes_per_pixel);
            match self.bytes_per_pixel {
                4 => core::ptr::read_volatile(address as *const u32),
                3 => {
                    let b = core::ptr::read_volatile(address);
                    let g = core::ptr::read_volatile(address.add(1));
                    let r = core::ptr::read_volatile(address.add(2));
                    u32::from(r) << 16 | u32::from(g) << 8 | u32::from(b)
                }
                _ => {
                    let value = core::ptr::read_volatile(address);
                    u32::from(value) * 0x0101_0101
                }
            }
        }
    }

    /// Fill a rectangle with a colour.
    fn fill_rect(&self, x: usize, y: usize, w: usize, h: usize, colour: u32) {
        for row in y..(y + h).min(self.height) {
            for col in x..(x + w).min(self.width) {
                self.put_pixel(col, row, colour);
            }
        }
    }

    /// Draw one glyph at a pixel position.
    fn draw_glyph(&self, ch: u8, x: usize, y: usize) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        let fg = self.pack(state.foreground);
        let bg = self.pack(state.background);
        for row in 0..GLYPH_HEIGHT {
            for col in 0..GLYPH_WIDTH {
                let colour = if kosmos_font::pixel(ch, col, row) { fg } else { bg };
                for dy in 0..self.scale {
                    for dx in 0..self.scale {
                        self.put_pixel(x + col * self.scale + dx, y + row * self.scale + dy, colour);
                    }
                }
            }
        }
        // Fill the rest of the cell (the inter-character gap and the descender
        // area) with the background colour.
        self.fill_rect(x + GLYPH_WIDTH * self.scale, y, self.scale, self.cell_height, bg);
        self.fill_rect(x, y + GLYPH_HEIGHT * self.scale, GLYPH_WIDTH * self.scale, self.scale, bg);
    }

    /// Scroll the whole screen up by one text line.
    fn scroll(&self) {
        let line_bytes = self.cell_height * self.pitch;
        let total = self.height * self.pitch;
        // SAFETY: both ranges are inside the framebuffer; `copy` (not
        // `copy_nonoverlapping`) because they overlap by design.
        unsafe {
            core::ptr::copy(self.base.add(line_bytes), self.base, total - line_bytes);
        }
        // SAFETY: see `state`.
        let background = unsafe { self.state() }.background;
        self.fill_rect(
            0,
            self.height - self.cell_height,
            self.width,
            self.cell_height,
            self.pack(background),
        );
    }

    /// Advance to the next line, scrolling when needed.
    fn newline(&self) {
        // SAFETY: see `state`.
        let (x, y) = {
            let state = unsafe { self.state() };
            state.cursor_x = 0;
            state.cursor_y += 1;
            (state.cursor_x, state.cursor_y)
        };
        let _ = x;
        if y >= self.rows {
            self.scroll();
            unsafe { self.state() }.cursor_y = self.rows - 1;
        }
    }

    /// Erase the character before the cursor (backspace).
    fn backspace(&self) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        if state.cursor_x == 0 {
            if state.cursor_y == 0 {
                return;
            }
            state.cursor_y -= 1;
            state.cursor_x = self.columns - 1;
        } else {
            state.cursor_x -= 1;
        }
        let x = state.cursor_x * self.cell_width;
        let y = state.cursor_y * self.cell_height;
        let background = state.background;
        self.fill_rect(x, y, self.cell_width, self.cell_height, self.pack(background));
    }

    /// Draw one byte.
    fn put_byte(&self, byte: u8) {
        match byte {
            b'\n' => self.newline(),
            b'\r' => unsafe { self.state() }.cursor_x = 0,
            0x08 => self.backspace(),
            b'\t' => {
                // SAFETY: see `state`.
                let target = (unsafe { self.state() }.cursor_x / 8 + 1) * 8;
                while unsafe { self.state() }.cursor_x < target.min(self.columns) {
                    self.put_byte(b' ');
                }
            }
            _ => {
                // SAFETY: see `state`.
                if unsafe { self.state() }.cursor_x >= self.columns {
                    self.newline();
                }
                let state = unsafe { self.state() };
                let x = state.cursor_x * self.cell_width;
                let y = state.cursor_y * self.cell_height;
                self.draw_glyph(byte, x, y);
                let wrapped = {
                    state.cursor_x += 1;
                    state.cursor_x >= self.columns
                };
                if wrapped {
                    self.newline();
                }
            }
        }
    }

    /// Clear the screen and put the cursor at the top left.
    pub fn clear(&self) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        let background = state.background;
        self.fill_rect(0, 0, self.width, self.height, self.pack(background));
        state.cursor_x = 0;
        state.cursor_y = 0;
    }

    /// Change the text colour.
    pub fn set_foreground(&self, colour: Rgb) {
        // SAFETY: see `state`.
        unsafe { self.state() }.foreground = colour;
    }

    /// Current cursor position, in cells.
    pub fn cursor(&self) -> (usize, usize) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        (state.cursor_x, state.cursor_y)
    }

    /// Hide the software cursor, restoring what was under it.
    ///
    /// Every drawing primitive that could reach the cursor calls this first,
    /// then shows it again afterwards.  Without a backing store that is the only
    /// way to keep the pointer on top of whatever is being painted, and it costs
    /// a 12 by 19 copy.
    pub fn cursor_hide(&self) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        if !state.cursor_visible {
            return;
        }
        let (x, y) = (state.cursor_x_pixel, state.cursor_y_pixel);
        // SAFETY: the saved pixels belong to this console.
        let saved = unsafe { &*self.cursor_saved.get() };
        for row in 0..CURSOR_HEIGHT {
            for col in 0..CURSOR_WIDTH {
                let px = x + col;
                let py = y + row;
                if px < self.width && py < self.height {
                    self.put_pixel(px, py, saved[row * CURSOR_WIDTH + col]);
                }
            }
        }
        state.cursor_visible = false;
    }

    /// Draw the software cursor at a pixel position.
    pub fn cursor_show(&self, x: u32, y: u32) {
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        if state.cursor_visible {
            self.cursor_hide();
        }
        let state = unsafe { self.state() };
        state.cursor_x_pixel = x as usize;
        state.cursor_y_pixel = y as usize;

        // Save what is underneath, so hiding restores the screen exactly.
        // SAFETY: the buffer belongs to this console.
        let saved = unsafe { &mut *self.cursor_saved.get() };
        for row in 0..CURSOR_HEIGHT {
            for col in 0..CURSOR_WIDTH {
                let px = state.cursor_x_pixel + col;
                let py = state.cursor_y_pixel + row;
                saved[row * CURSOR_WIDTH + col] = if px < self.width && py < self.height {
                    self.pixel_at(px, py)
                } else {
                    0
                };
            }
        }

        // The arrow: a black outline with a white body, which is visible on any
        // background and is the shape everyone recognises.
        for row in 0..CURSOR_HEIGHT {
            for col in 0..CURSOR_WIDTH {
                let inside = cursor_shape(col, row);
                if inside == CursorPixel::None {
                    continue;
                }
                let colour = match inside {
                    CursorPixel::Outline => self.pack(BLACK),
                    CursorPixel::Body => self.pack(WHITE),
                    CursorPixel::None => continue,
                };
                self.put_pixel(state.cursor_x_pixel + col, state.cursor_y_pixel + row, colour);
            }
        }
        state.cursor_visible = true;
    }

    /// Draw one pixel, clipped to the screen.
    ///
    /// The boot screen draws a bitmap through this, so it has to be cheap and
    /// it has to tolerate coordinates outside the screen - an image near an edge
    /// must be clipped rather than refused.
    pub fn pixel(&self, x: i32, y: i32, rgb: Rgb) {
        if x < 0 || y < 0 || x as usize >= self.width || y as usize >= self.height {
            return;
        }
        let colour = self.pack(rgb);
        // SAFETY: the coordinates were checked against the framebuffer above.
        unsafe {
            let offset = y as usize * self.pitch + x as usize * self.bytes_per_pixel;
            let address = self.base.add(offset);
            match self.bytes_per_pixel {
                4 => core::ptr::write_volatile(address as *mut u32, colour),
                3 => {
                    core::ptr::write_volatile(address, (colour & 0xFF) as u8);
                    core::ptr::write_volatile(address.add(1), ((colour >> 8) & 0xFF) as u8);
                    core::ptr::write_volatile(address.add(2), ((colour >> 16) & 0xFF) as u8);
                }
                _ => {}
            }
        }
    }

    /// Size of the screen in pixels.
    pub fn size(&self) -> (usize, usize) {
        (self.width, self.height)
    }

    /// Size of one character cell in pixels.
    pub fn cell_size(&self) -> (usize, usize) {
        (self.cell_width, self.cell_height)
    }

    /// Fill a rectangle, clipped to the screen.
    ///
    /// Coordinates are signed because a window may be partly off screen, and a
    /// negative coordinate has to be clamped rather than wrapped.
    pub fn fill(&self, x: i32, y: i32, width: i32, height: i32, rgb: Rgb) {
        if width <= 0 || height <= 0 {
            return;
        }
        let left = x.max(0) as usize;
        let top = y.max(0) as usize;
        let right = ((x + width).max(0) as usize).min(self.width);
        let bottom = ((y + height).max(0) as usize).min(self.height);
        if right <= left || bottom <= top {
            return;
        }
        self.cursor_hide();
        let colour = self.pack(rgb);
        let count = right - left;

        // One row at a time, in the widest store the pixel format allows.  The
        // per-pixel version of this was correct and unusably slow: a full screen
        // repaint is a million calls, which is long enough that the mouse
        // controller overflows while the desktop is drawing itself.
        for row in top..bottom {
            // SAFETY: the row is inside the framebuffer by construction.
            unsafe {
                let start = self.base.add(row * self.pitch + left * self.bytes_per_pixel);
                match self.bytes_per_pixel {
                    4 => {
                        let pixels = start as *mut u32;
                        // Eight bytes at a time where the colour fits in both
                        // halves, which it does for every colour a pixel can
                        // hold.
                        let pair = u64::from(colour) | u64::from(colour) << 32;
                        let mut index = 0;
                        while index + 2 <= count {
                            core::ptr::write_volatile(pixels.add(index) as *mut u64, pair);
                            index += 2;
                        }
                        while index < count {
                            core::ptr::write_volatile(pixels.add(index), colour);
                            index += 1;
                        }
                    }
                    3 => {
                        for col in 0..count {
                            let pixel = start.add(col * 3);
                            core::ptr::write_volatile(pixel, (colour & 0xFF) as u8);
                            core::ptr::write_volatile(pixel.add(1), ((colour >> 8) & 0xFF) as u8);
                            core::ptr::write_volatile(pixel.add(2), ((colour >> 16) & 0xFF) as u8);
                        }
                    }
                    _ => {}
                }
            }
        }

        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        let (cx, cy) = (state.cursor_x_pixel as u32, state.cursor_y_pixel as u32);
        self.cursor_show(cx, cy);
    }

    /// Draw a string at a pixel position, in the console font.
    ///
    /// `background` of `None` leaves the pixels behind the glyphs alone, which
    /// is what a transparent background means.  Only ASCII is drawn; the font
    /// has no other glyphs, so anything else becomes a space rather than a
    /// surprise.
    pub fn draw_text(&self, x: i32, y: i32, text: &str, rgb: Rgb, background: Option<Rgb>) {
        self.cursor_hide();
        let foreground = self.pack(rgb);
        let background = background.map(|colour| self.pack(colour));

        let mut cursor = x;
        for character in text.chars() {
            // The font has ASCII glyphs only, so anything else is drawn as a
            // space rather than as whatever byte happens to be left over.
            let byte = if character.is_ascii() { character as u8 } else { b' ' };

            if cursor >= 0 && (cursor as usize) < self.width {
                let origin_x = cursor as usize;
                let origin_y = y.max(0) as usize;

                // The whole cell, not just the glyph: the gap to the right and
                // the descender row belong to it, and an opaque background has
                // to cover them or a redraw leaves the previous character's
                // tail behind.
                for row in 0..self.cell_height {
                    for col in 0..self.cell_width {
                        let lit = row < GLYPH_HEIGHT * self.scale
                            && col < GLYPH_WIDTH * self.scale
                            && kosmos_font::pixel(
                                byte,
                                col / self.scale,
                                row / self.scale,
                            );
                        let colour = match (lit, background) {
                            (true, _) => foreground,
                            (false, Some(fill)) => fill,
                            // Transparent: leave whatever is there.
                            (false, None) => continue,
                        };
                        self.put_pixel(origin_x + col, origin_y + row, colour);
                    }
                }
            }
            cursor += self.cell_width as i32;
        }
        self.cursor_show(
            // SAFETY: see `state`.
            unsafe { self.state() }.cursor_x_pixel as u32,
            unsafe { self.state() }.cursor_y_pixel as u32,
        );
    }

    /// Number of text columns.
    pub fn columns(&self) -> usize {
        self.columns
    }

    /// Number of text rows.
    pub fn rows(&self) -> usize {
        self.rows
    }
}

impl Console for FramebufferConsole {
    fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            self.put_byte(byte);
        }
    }

    fn clear(&self) {
        FramebufferConsole::clear(self);
    }

    fn move_cursor(&self, column: usize, row: usize) -> bool {
        if column >= self.columns || row >= self.rows {
            return false;
        }
        // SAFETY: see `state`.
        let state = unsafe { self.state() };
        state.cursor_x = column;
        state.cursor_y = row;
        true
    }

    fn size(&self) -> Option<(usize, usize)> {
        Some((self.columns, self.rows))
    }
}
