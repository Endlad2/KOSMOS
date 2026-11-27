//! What happens when the kernel cannot continue.
//!
//! Two things, in this order: put a screen in front of the user that says what
//! went wrong, and hand the whole log to whoever is collecting it.
//!
//! # The order matters
//!
//! The log dump goes to the serial port *only*, never to the screen.  The crash
//! screen is the one thing a user can still read, and a dump drawn over it would
//! destroy exactly that.  In QEMU the serial port is a file, so the dump lands
//! somewhere it can be read afterwards - which is the whole point.
//!
//! # Why this must not allocate
//!
//! A crash can happen with the heap in any state, including "corrupt".  Anything
//! here that allocates risks a second crash inside the crash handler, which
//! produces a triple fault and a reboot with no evidence at all.  The strings are
//! static, the drawing writes straight to the framebuffer, and the log is read
//! out of its ring in place.

use kosmos_bsod::Report;
use kosmos_screen::Screen;

/// The address the crash screen's QR code leads to.
pub const HELP_URL: &str = "https://github.com/Endlad2/KOSMOS";

/// How long the screen is left up before the machine stops.
///
/// Long enough to photograph with a phone, short enough that an unattended
/// machine does not sit there glowing.
const HOLD_MILLIS: u32 = 60_000;

/// The screen the crash view draws on.
struct FramebufferScreen;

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

/// Stop the kernel and show why.
///
/// Never returns.
pub fn stop(stop_code: &str, detail: &str) -> ! {
    // The dump first: once the screen is painted there is no going back, and the
    // serial port is what survives.
    dump_log(stop_code, detail);

    if crate::arch::console().is_some() {
        let report = Report { stop_code, url: HELP_URL, progress: 0, detail };
        kosmos_bsod::show(&FramebufferScreen, &report, HOLD_MILLIS);
    }

    halt()
}

/// Hand the whole log to the serial port, framed so it can be found.
///
/// The markers are what make the dump usable: a script collecting a crash looks
/// for them, and everything between them is the machine's own account of what it
/// was doing.
fn dump_log(stop_code: &str, detail: &str) {
    crate::console::write_serial(b"\n\n===== KOSMOS CRASH DUMP BEGIN =====\n");
    crate::console::write_serial(b"stop code: ");
    crate::console::write_serial(stop_code.as_bytes());
    crate::console::write_serial(b"\n");
    if !detail.is_empty() {
        crate::console::write_serial(b"detail: ");
        crate::console::write_serial(detail.as_bytes());
        crate::console::write_serial(b"\n");
    }

    crate::console::write_serial(b"--- log ---\n");
    kosmos_log::history(&mut |chunk| crate::console::write_serial(chunk));
    crate::console::write_serial(b"\n--- end of log ---\n");
    crate::console::write_serial(b"===== KOSMOS CRASH DUMP END =====\n");
}

/// Stop the CPU for good.
fn halt() -> ! {
    loop {
        // SAFETY: halting in ring 0 is always allowed.  Interrupts are disabled
        // so nothing can restart the machine behind our back.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
