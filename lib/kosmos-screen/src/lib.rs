//! The surface a full screen view draws on.
//!
//! The boot screen and the crash screen both paint a whole display: a
//! background, text, and a picture.  Neither should know whether that display is
//! a linear framebuffer, a virtual one in a test, or something else entirely -
//! so both talk to this trait, and both can be tested without a video mode.
//!
//! It is deliberately the smallest interface that can draw anything: size, fill,
//! one pixel, and a way to wait.  Anything richer belongs to the view that needs
//! it.

#![no_std]

extern crate alloc;

pub mod text;

/// A rectangular surface that can be drawn on.
///
/// Coordinates are signed because a view may place something partly off screen,
/// and clamping is the surface's job rather than every caller's.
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
    ///
    /// A still view can leave it doing nothing; an animated one needs it.
    fn delay_ms(&self, _millis: u32) {}
}

/// Draw a rectangle with a one pixel border.
///
/// Provided here rather than in each view because both of them want it, and a
/// border drawn four times in four places is four chances to get a corner wrong.
pub fn frame(screen: &dyn Screen, x: i32, y: i32, width: i32, height: i32, rgb: u32) {
    if width <= 0 || height <= 0 {
        return;
    }
    screen.fill(x, y, width, 1, rgb);
    screen.fill(x, y + height - 1, width, 1, rgb);
    screen.fill(x, y, 1, height, rgb);
    screen.fill(x + width - 1, y, 1, height, rgb);
}

/// Draw a filled circle.
///
/// A circle is the one shape both views need for their punctuation: the dots of
/// the boot screen, the eyes of the sad face on the crash screen.
pub fn disc(screen: &dyn Screen, centre_x: i32, centre_y: i32, radius: i32, rgb: u32) {
    if radius <= 0 {
        return;
    }
    let squared = radius * radius;
    for offset_y in -radius..=radius {
        for offset_x in -radius..=radius {
            if offset_x * offset_x + offset_y * offset_y <= squared {
                screen.pixel(centre_x + offset_x, centre_y + offset_y, rgb);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::RefCell;

    struct Recorder {
        pixels: RefCell<alloc::vec::Vec<(i32, i32, u32)>>,
        fills: RefCell<alloc::vec::Vec<(i32, i32, i32, i32, u32)>>,
    }

    extern crate alloc;

    impl Recorder {
        fn new() -> Recorder {
            Recorder { pixels: RefCell::new(alloc::vec::Vec::new()), fills: RefCell::new(alloc::vec::Vec::new()) }
        }
    }

    impl Screen for Recorder {
        fn width(&self) -> u32 {
            100
        }
        fn height(&self) -> u32 {
            100
        }
        fn fill(&self, x: i32, y: i32, width: i32, height: i32, rgb: u32) {
            self.fills.borrow_mut().push((x, y, width, height, rgb));
        }
        fn pixel(&self, x: i32, y: i32, rgb: u32) {
            self.pixels.borrow_mut().push((x, y, rgb));
        }
    }

    #[test]
    fn a_frame_is_four_rectangles() {
        let screen = Recorder::new();
        frame(&screen, 10, 20, 30, 40, 0xFF);
        assert_eq!(screen.fills.borrow().len(), 4);
    }

    #[test]
    fn an_empty_frame_draws_nothing() {
        let screen = Recorder::new();
        frame(&screen, 10, 20, 0, 40, 0xFF);
        assert!(screen.fills.borrow().is_empty());
    }

    #[test]
    fn a_disc_is_round() {
        let screen = Recorder::new();
        disc(&screen, 50, 50, 10, 0xFF);
        let pixels = screen.pixels.borrow();
        assert!(!pixels.is_empty());
        // The centre is inside, the corners of the bounding box are not.
        assert!(pixels.iter().any(|(x, y, _)| *x == 50 && *y == 50));
        assert!(!pixels.iter().any(|(x, y, _)| *x == 40 && *y == 40));
    }
}
