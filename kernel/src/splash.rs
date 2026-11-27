//! The boot screen, on the real framebuffer.
//!
//! The drawing itself lives in `kosmos-splash`, where it can be tested without a
//! video mode.  What is left here is the part that is genuinely the kernel's:
//! knowing that the console and the screen are the same object, and where the
//! mark comes from.

use kosmos_splash::Screen;

/// The mark, compiled in.
///
/// A bitmap rather than a shape drawn in code, so that it can be replaced by
/// whoever owns the design: `media/logo.bmp` is the master, and it is the file
/// an image editor would open.  It is compiled in because the boot screen runs
/// before the disk is mounted, which is the whole point of showing it.
///
/// The build uses the small copy: the master is 640 by 640, which is more
/// pixels than the screen needs and four times the bytes in the kernel image.
static LOGO: &[u8] = include_bytes!("../../media/logo.bmp");

/// How many frames the boot animation runs.
///
/// Twenty-four frames at fifty-five milliseconds is about a second and a third:
/// long enough to be seen and short enough not to be in the way.
const FRAMES: usize = 24;

/// How long each frame is shown, in milliseconds.
const MILLIS_PER_FRAME: u32 = 55;

/// Show the boot screen and turn the dots.
///
/// Called once, as soon as there is a framebuffer and before the console starts
/// using it, so the log does not paint over the mark.
///
/// `boot_splash=off` on the command line skips it, which is what a machine with
/// a serial console and no monitor wants.  The command line arrives as a
/// borrowed string because this runs before the kernel heap exists: allocating
/// here is a panic at the first frame, which is how that was discovered.
pub fn show(command_line: &str) {
    if !enabled(command_line) {
        return;
    }
    let screen = &FramebufferScreen;
    kosmos_splash::draw_with(screen, LOGO, 0, true);
    kosmos_splash::animate(screen, LOGO, FRAMES, MILLIS_PER_FRAME);
}

/// Whether the boot screen should be shown at all.
fn enabled(command_line: &str) -> bool {
    for word in command_line.split_whitespace() {
        if word == "boot_splash=off" {
            return false;
        }
    }
    true
}

/// The screen the boot views draw on.
pub struct FramebufferScreen;

impl Screen for FramebufferScreen {
    fn width(&self) -> u32 {
        crate::arch::console().map(|console| console.size().0 as u32).unwrap_or(640)
    }

    fn height(&self) -> u32 {
        crate::arch::console().map(|console| console.size().1 as u32).unwrap_or(480)
    }

    fn fill(&self, x: i32, y: i32, width: i32, height: i32, rgb: u32) {
        if let Some(console) = crate::arch::console() {
            console.fill(x, y, width, height, rgb);
        }
    }

    fn pixel(&self, x: i32, y: i32, rgb: u32) {
        if let Some(console) = crate::arch::console() {
            console.pixel(x, y, rgb);
        }
    }

    fn delay_ms(&self, millis: u32) {
        crate::arch::delay_millis(millis);
    }
}
