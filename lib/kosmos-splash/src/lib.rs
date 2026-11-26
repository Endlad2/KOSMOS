//! The boot screen: the mark in the middle, dots turning below it.
//!
//! This is the first thing a user sees, so it is drawn as soon as there is a
//! framebuffer - before anything that could fail.  A machine which then stops
//! shows the user *where* it stopped, rather than a blank screen.
//!
//! # Why it is a crate of its own
//!
//! Drawing is logic: which dot is lit, where the mark sits, what counts as
//! blank.  That logic can be tested without a video mode, and it is tested -
//! see the tests at the bottom of this file.  Keeping it out of the kernel is
//! what makes that possible, and it means the same code can draw the boot screen
//! on a machine whose framebuffer works differently.
//!
//! # The dots
//!
//! Five dots below the mark, one of which lights and moves around the row.  It
//! is a progress indicator without a percentage, because the kernel does not
//! know how long its own initialisation will take: a bar that fills at a made up
//! rate is a lie, and a dot that turns says "alive" honestly.

#![no_std]

extern crate alloc;

use kosmos_bmp::Bitmap;

/// Draw the boot screen at `step` of the animation.
///
/// `first` clears the screen and draws the mark; later calls only redraw the
/// dots, which is what keeps each step cheap enough to run during
/// initialisation without visibly stalling.
pub fn draw_with(screen: &dyn Screen, logo: &[u8], step: usize, first: bool) {
    if first {
        let (width, height) = (screen.width() as i32, screen.height() as i32);
        screen.fill(0, 0, width, height, BACKGROUND);
        if let Ok(bitmap) = Bitmap::parse(logo) {
            draw_logo(screen, &bitmap);
        }
    }
    draw_dots(screen, step);
}

/// How many dots the animation has.
const DOTS: usize = 5;

/// Diameter of one dot, in pixels.
const DOT_SIZE: u32 = 7;

/// Distance between dot centres, in pixels.
const DOT_SPACING: u32 = 22;

/// Colour of a dot that is not lit.
const DOT_DIM: u32 = 0x0050_5050;

/// Colour of the lit dot.
const DOT_LIT: u32 = 0x0090_4B_A0;

/// The background the screen is painted on.
const BACKGROUND: u32 = 0x000A_080E;

/// Where the boot screen draws.
///
/// An interface rather than a concrete framebuffer: the screen has to be
/// testable and has to work on any video mode, and neither of those needs to know
/// how a linear framebuffer is addressed.
pub trait Screen {
    /// Width in pixels.
    fn width(&self) -> u32;
    /// Height in pixels.
    fn height(&self) -> u32;
    /// Fill a rectangle.
    fn fill(&self, x: i32, y: i32, width: i32, height: i32, rgb: u32);
    /// Draw one pixel.
    fn pixel(&self, x: i32, y: i32, rgb: u32);
    /// Wait for roughly this many milliseconds.
    fn delay_ms(&self, millis: u32);
}

/// Draw the boot screen at `step` of the animation.
///
/// `first` clears the screen and draws the mark; later calls only redraw the
/// dots, which is what keeps each step cheap enough to run during
/// initialisation without visibly stalling.
/// Draw the mark, centred.
fn draw_logo(screen: &dyn Screen, logo: &Bitmap) {
    let x = ((screen.width() as i32 - logo.width as i32) / 2).max(0);
    // A little above centre: the dots need room below, and a mark that sits
    // exactly in the middle looks like it is sinking.
    let y = ((screen.height() as i32 - logo.height as i32) / 2 - 24).max(0);

    for row in 0..logo.height {
        for column in 0..logo.width {
            // The mark is drawn on black, and black is treated as transparent so
            // it floats on the background instead of sitting in a black square.
            if logo.is_blank(column, row) {
                continue;
            }
            screen.pixel(x + column as i32, y + row as i32, logo.pixel(column, row));
        }
    }
}

/// Draw the row of dots with one lit.
fn draw_dots(screen: &dyn Screen, step: usize) {
    let total = DOTS as u32 * DOT_SPACING - (DOT_SPACING - DOT_SIZE);
    let left = (screen.width() - total) / 2;
    let top = screen.height() / 2 + 150;

    let lit = step % DOTS;
    for index in 0..DOTS {
        let x = left + index as u32 * DOT_SPACING;
        let colour = if index == lit { DOT_LIT } else { DOT_DIM };
        // A round dot rather than a square one: the corners of a square are what
        // make an animation look cheap.
        for row in 0..DOT_SIZE {
            for column in 0..DOT_SIZE {
                let (dx, dy) = (column as i32 * 2 - DOT_SIZE as i32 + 1, row as i32 * 2 - DOT_SIZE as i32 + 1);
                if dx * dx + dy * dy > (DOT_SIZE as i32) * (DOT_SIZE as i32) {
                    continue;
                }
                screen.pixel((x + column) as i32, (top + row) as i32, colour);
            }
        }
    }
}

/// Turn the animation for `steps` frames.
///
/// Used while the kernel has nothing else to do and the machine should look
/// busy.  A caller that is doing real work calls [`draw`] once per unit of work
/// instead, so the dots turn at the speed of the work rather than at the speed
/// of a fixed timer.
pub fn animate(screen: &dyn Screen, logo: &[u8], steps: usize, millis_per_step: u32) {
    for step in 1..=steps {
        draw_with(screen, logo, step, false);
        screen.delay_ms(millis_per_step);
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    /// A screen that records what was drawn to it.
    ///
    /// The boot screen is logic - which dot is lit, where the mark sits, what is
    /// blanked out - and logic can be tested without a video mode.  That is the
    /// point of putting it behind [`Screen`].
    struct Recorder {
        pixels: RefCell<Vec<(i32, i32, u32)>>,
        fills: RefCell<Vec<(i32, i32, i32, i32, u32)>>,
        delays: RefCell<Vec<u32>>,
    }

    impl Recorder {
        fn new() -> Recorder {
            Recorder {
                pixels: RefCell::new(Vec::new()),
                fills: RefCell::new(Vec::new()),
                delays: RefCell::new(Vec::new()),
            }
        }

        /// Where the lit dot is, as the leftmost lit pixel of its row band.
        fn lit_dot(&self) -> Option<i32> {
            let top = HEIGHT / 2 + 150;
            self.pixels
                .borrow()
                .iter()
                .filter(|(_, y, colour)| *y >= top && *y < top + DOT_SIZE as i32 && *colour == DOT_LIT)
                .map(|(x, _, _)| *x)
                .min()
        }
    }

    const WIDTH: i32 = 1280;
    const HEIGHT: i32 = 800;

    impl Screen for Recorder {
        fn width(&self) -> u32 {
            WIDTH as u32
        }
        fn height(&self) -> u32 {
            HEIGHT as u32
        }
        fn fill(&self, x: i32, y: i32, width: i32, height: i32, rgb: u32) {
            self.fills.borrow_mut().push((x, y, width, height, rgb));
        }
        fn pixel(&self, x: i32, y: i32, rgb: u32) {
            self.pixels.borrow_mut().push((x, y, rgb));
        }
        fn delay_ms(&self, millis: u32) {
            self.delays.borrow_mut().push(millis);
        }
    }

    /// A tiny bitmap with one purple pixel, standing in for the mark.
    fn one_pixel_logo() -> Vec<u8> {
        let mut file = alloc::vec![0u8; 58];
        file[0..2].copy_from_slice(b"BM");
        file[10..14].copy_from_slice(&54u32.to_le_bytes());
        file[14..18].copy_from_slice(&40u32.to_le_bytes());
        file[18..22].copy_from_slice(&1i32.to_le_bytes());
        file[22..26].copy_from_slice(&1i32.to_le_bytes());
        file[26..28].copy_from_slice(&1u16.to_le_bytes());
        file[28..30].copy_from_slice(&24u16.to_le_bytes());
        // Blue, green, red: a purple pixel.
        file[54] = 160;
        file[55] = 75;
        file[56] = 144;
        file
    }

    #[test]
    fn the_first_frame_clears_the_screen() {
        let screen = Recorder::new();
        draw_with(&screen, &one_pixel_logo(), 0, true);
        let fills = screen.fills.borrow();
        assert_eq!(fills.len(), 1, "the screen is cleared exactly once");
        assert_eq!(fills[0], (0, 0, WIDTH, HEIGHT, BACKGROUND));
    }

    #[test]
    fn the_mark_is_centred() {
        let screen = Recorder::new();
        draw_with(&screen, &one_pixel_logo(), 0, true);
        let pixels = screen.pixels.borrow();
        let mark = pixels
            .iter()
            .find(|(_, _, colour)| *colour == 0x0090_4BA0)
            .expect("the mark was drawn");
        // Centred horizontally, and a little above the middle so the dots fit.
        // A one pixel wide mark lands on the pixel left of centre, because
        // ((width - 1) / 2) is what centres a single pixel exactly.
        assert!((mark.0 - WIDTH / 2).abs() <= 1, "horizontally centred");
        assert!((mark.1 - (HEIGHT / 2 - 24)).abs() <= 1, "above the middle");
    }

    #[test]
    fn the_lit_dot_moves_through_every_position() {
        let screen = Recorder::new();
        let mut positions = Vec::new();
        for step in 0..DOTS {
            screen.pixels.borrow_mut().clear();
            draw_with(&screen, &one_pixel_logo(), step, false);
            let lit = screen.lit_dot();
            assert!(lit.is_some(), "step {step} lit a dot");
            positions.push(lit.expect("checked above"));
        }
        positions.sort_unstable();
        positions.dedup();
        assert_eq!(positions.len(), DOTS, "each step lights a different dot");
    }

    #[test]
    fn a_later_frame_does_not_repaint_the_mark() {
        let screen = Recorder::new();
        draw_with(&screen, &one_pixel_logo(), 3, false);
        assert!(screen.fills.borrow().is_empty(), "only the first frame clears");
    }

    #[test]
    fn the_animation_waits_between_frames() {
        let screen = Recorder::new();
        animate(&screen, &one_pixel_logo(), 6, 55);
        assert_eq!(screen.delays.borrow().len(), 6, "one wait per frame");
        assert!(screen.delays.borrow().iter().all(|millis| *millis == 55));
    }

    #[test]
    fn a_broken_logo_still_leaves_the_dots() {
        let screen = Recorder::new();
        // Not a bitmap at all: the mark is missing, but the screen must not
        // panic and the animation must still be visible.
        draw_with(&screen, b"this is not a bitmap", 0, true);
        assert!(screen.fills.borrow().len() == 1);
        assert!(screen.lit_dot().is_some(), "the dots are still drawn");
    }
}
