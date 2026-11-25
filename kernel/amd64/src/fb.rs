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
}

impl State {
    const fn new() -> Self {
        Self { cursor_x: 0, cursor_y: 0, foreground: LIGHT_GREY, background: BLACK }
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
