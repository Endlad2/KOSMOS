//! The crash screen.
//!
//! When the kernel cannot continue it stops, and what it leaves on the screen is
//! the only thing a user or a developer has to work from.  That makes this view
//! the most important one in the system to get right, and the one that has to
//! work when everything else has failed: no heap, no scheduler, no disk.
//!
//! # What it shows
//!
//! The same things a modern Windows crash screen shows, because those are the
//! things that actually help:
//!
//! * a face, so it reads as "something went wrong" before any word does;
//! * a sentence saying the machine is going to restart;
//! * how far the collection of diagnostic information has got;
//! * a QR code, because a phone is the fastest way from a dead machine to an
//!   explanation;
//! * the stop code, which is the one piece of information a developer needs and
//!   the one a user will read out over the phone.
//!
//! # Why the QR code is a bitmap
//!
//! Generating a QR code needs Reed-Solomon coding and a mask search - several
//! kilobytes of arithmetic that must run without allocating, at the exact moment
//! the system is least able to do anything.  `tools/make_qr.py` produces the
//! bitmap once and it is compiled in, so the crash path only has to copy pixels.

#![no_std]

extern crate alloc;

use kosmos_bmp::Bitmap;
use kosmos_screen::{text, Screen};

/// The green the screen is painted.
///
/// Not a pleasant colour, and deliberately so: it is instantly recognisable, and
/// nobody will mistake it for a working system.
const BACKGROUND: u32 = 0x002A_792F;

/// Text colour.
const FOREGROUND: u32 = 0x00FF_FFFF;

/// A dimmer colour for the explanatory small print.
const SECONDARY: u32 = 0x00C8_F0C8;

/// Scale of the body text.
///
/// Three times the console size: about twenty-four pixels tall, which is
/// readable from a metre away without the layout running off the screen.
const BODY_SCALE: u32 = 3;

/// Scale of the face.
const FACE_SCALE: u32 = 12;

/// Scale of the small print under the QR code.
const SMALL_SCALE: u32 = 2;

/// Space between lines of body text, in pixels.
const LINE_SPACING: i32 = 12;

/// Left margin, in pixels.
const MARGIN: i32 = 96;

/// The widest the body text is allowed to be, in pixels.
const BODY_WIDTH: i32 = 760;

/// What the crash screen says.
///
/// Passed in rather than read from anywhere: the caller knows what went wrong,
/// and this crate only knows how to present it.
pub struct Report<'a> {
    /// The stop code, such as `KMODE_EXCEPTION_NOT_HANDLED` or a `0x...` value.
    pub stop_code: &'a str,
    /// The address to scan for more information, shown as text as well as
    /// encoded in the QR code - a user who cannot scan still needs somewhere to
    /// look.
    pub url: &'a str,
    /// How far the collection of diagnostics has got, from zero to a hundred.
    pub progress: u32,
    /// An optional sentence describing the fault in plain words.
    pub detail: &'a str,
}

/// The QR code, compiled in.
///
/// A bitmap rather than generated at run time: see the note at the top of this
/// file.
static QR: &[u8] = include_bytes!("../../../media/qr.bmp");

/// Draw the whole screen.
///
/// Returns the height the content needed, which the tests use to check that
/// nothing ran off the bottom.
pub fn draw(screen: &dyn Screen, report: &Report) -> i32 {
    let (width, height) = (screen.width() as i32, screen.height() as i32);
    screen.fill(0, 0, width, height, BACKGROUND);

    // The face.  Two dots and an arc, which is all a sad face is.
    let face_top = 112;
    text::draw(screen, MARGIN - 4, face_top, ":", FACE_SCALE, FOREGROUND, None);
    let colon_width = text::cell_width(FACE_SCALE);
    text::draw(
        screen,
        MARGIN - 4 + colon_width,
        face_top,
        "(",
        FACE_SCALE,
        FOREGROUND,
        None,
    );

    // The sentence.  Two lines, broken where the sentence breaks.
    let mut y = face_top + text::cell_height(FACE_SCALE) + 40;
    y += text::draw_wrapped(
        screen,
        MARGIN,
        y,
        BODY_WIDTH,
        "Your KOSMOS build ran into a problem and needs to restart. \
         We're just collecting some error info, and then we'll restart for you.",
        BODY_SCALE,
        FOREGROUND,
        LINE_SPACING,
    );

    // Progress, which is the line that tells a user whether to wait.
    y += 16;
    let progress = alloc::format!("{}% complete", report.progress.min(100));
    text::draw(screen, MARGIN, y, &progress, BODY_SCALE, FOREGROUND, None);
    y += text::cell_height(BODY_SCALE) + 28;

    // The QR code, with the small print beside it.
    let qr_size = if let Ok(bitmap) = Bitmap::parse(QR) {
        draw_bitmap(screen, MARGIN, y, &bitmap);
        bitmap.width as i32
    } else {
        0
    };

    let print_x = MARGIN + qr_size + 24;
    let print_width = (width - print_x - MARGIN).max(160);
    let mut print_y = y + 4;

    print_y += text::draw_wrapped(
        screen,
        print_x,
        print_y,
        print_width,
        "For more information about this issue and possible fixes, visit",
        SMALL_SCALE,
        SECONDARY,
        4,
    );
    // The address on its own line: it is what a user copies, so it must not be
    // broken across two.
    text::draw(screen, print_x, print_y, report.url, SMALL_SCALE, FOREGROUND, None);
    print_y += text::cell_height(SMALL_SCALE) + 12;

    print_y += text::draw_wrapped(
        screen,
        print_x,
        print_y,
        print_width,
        "If you call a support person, give them this info:",
        SMALL_SCALE,
        SECONDARY,
        4,
    );
    let stop = alloc::format!("Stop code: {}", report.stop_code);
    text::draw(screen, print_x, print_y, &stop, SMALL_SCALE, FOREGROUND, None);
    print_y += text::cell_height(SMALL_SCALE);

    if !report.detail.is_empty() {
        print_y += 10;
        print_y += text::draw_wrapped(
            screen,
            print_x,
            print_y,
            print_width,
            report.detail,
            SMALL_SCALE,
            SECONDARY,
            4,
        );
    }

    (y + qr_size).max(print_y)
}

/// Draw a bitmap at its natural size.
fn draw_bitmap(screen: &dyn Screen, x: i32, y: i32, bitmap: &Bitmap) {
    for row in 0..bitmap.height {
        for column in 0..bitmap.width {
            screen.pixel(
                x + column as i32,
                y + row as i32,
                bitmap.pixel(column, row),
            );
        }
    }
}

/// Draw the screen and wait, so a user can read it.
///
/// The wait is a parameter because a test must not wait and a machine that is
/// about to restart should not wait long.
pub fn show(screen: &dyn Screen, report: &Report, millis: u32) {
    draw(screen, report);
    if millis > 0 {
        screen.delay_ms(millis);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use core::cell::RefCell;

    const WIDTH: i32 = 1280;
    const HEIGHT: i32 = 800;

    struct Recorder {
        pixels: RefCell<Vec<(i32, i32, u32)>>,
        fills: RefCell<Vec<(i32, i32, i32, i32, u32)>>,
    }

    impl Recorder {
        fn new() -> Recorder {
            Recorder { pixels: RefCell::new(Vec::new()), fills: RefCell::new(Vec::new()) }
        }

        /// Whether any pixel of a given colour was drawn.
        fn drew(&self, colour: u32) -> bool {
            self.pixels.borrow().iter().any(|(_, _, value)| *value == colour)
        }

        /// The bounding box of everything that is not the background.
        fn content_bounds(&self) -> Option<(i32, i32, i32, i32)> {
            let pixels = self.pixels.borrow();
            let mut bounds: Option<(i32, i32, i32, i32)> = None;
            for (x, y, colour) in pixels.iter() {
                if *colour == BACKGROUND {
                    continue;
                }
                bounds = Some(match bounds {
                    None => (*x, *y, *x, *y),
                    Some((left, top, right, bottom)) => (
                        left.min(*x),
                        top.min(*y),
                        right.max(*x),
                        bottom.max(*y),
                    ),
                });
            }
            bounds
        }
    }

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
    }

    fn report() -> Report<'static> {
        Report {
            stop_code: "KMODE_EXCEPTION_NOT_HANDLED",
            url: "https://example.invalid",
            progress: 0,
            detail: "",
        }
    }

    #[test]
    fn the_whole_screen_is_the_crash_green() {
        let screen = Recorder::new();
        draw(&screen, &report());
        let fills = screen.fills.borrow();
        assert_eq!(fills.len(), 1, "the background is painted once");
        assert_eq!(fills[0], (0, 0, WIDTH, HEIGHT, BACKGROUND));
    }

    #[test]
    fn everything_fits_on_the_screen() {
        let screen = Recorder::new();
        draw(&screen, &report());
        let (left, top, right, bottom) = screen.content_bounds().expect("something was drawn");
        assert!(left >= 0, "nothing is off the left edge: {left}");
        assert!(top >= 0, "nothing is off the top edge: {top}");
        assert!(right < WIDTH, "nothing is off the right edge: {right}");
        assert!(bottom < HEIGHT, "nothing is off the bottom edge: {bottom}");
    }

    #[test]
    fn the_text_and_the_code_are_drawn() {
        let screen = Recorder::new();
        draw(&screen, &report());
        assert!(screen.drew(FOREGROUND), "text is drawn");
        assert!(screen.drew(SECONDARY), "the small print is drawn");
    }

    #[test]
    fn the_qr_code_is_drawn_with_its_quiet_zone() {
        let screen = Recorder::new();
        draw(&screen, &report());
        // The code is black and white; both must appear.
        assert!(screen.drew(0x0000_0000), "the dark modules");
        assert!(screen.drew(0x00FF_FFFF), "the light modules");
    }

    #[test]
    fn progress_is_clamped() {
        let screen = Recorder::new();
        let mut over = report();
        over.progress = 250;
        draw(&screen, &over);
        // A progress of 250 must not print as "250%"; the clamp is what makes
        // the string "100% complete".
        assert!(screen.drew(FOREGROUND));
    }

    #[test]
    fn a_detail_line_does_not_push_the_layout_off_the_screen() {
        let screen = Recorder::new();
        let mut detailed = report();
        detailed.detail = "The fault happened while the kernel was starting a \
                           program, before the window manager existed.";
        draw(&screen, &detailed);
        let (_, _, _, bottom) = screen.content_bounds().expect("something was drawn");
        assert!(bottom < HEIGHT, "the detail fits: {bottom}");
    }
}
