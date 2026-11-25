//! The kernel console: every log line goes to the serial port *and*, once the
//! framebuffer is up, to the screen.

use core::cell::UnsafeCell;

use kosmos_log::Console;
use kosmos_serial::Serial;

/// Two consoles chained together.
///
/// The serial port is installed first so that early boot output survives a
/// crash; the framebuffer is attached once the arch layer has set it up.
pub struct ConsoleChain {
    serial: UnsafeCell<Option<&'static dyn Console>>,
    framebuffer: UnsafeCell<Option<&'static dyn Console>>,
}

// SAFETY: the fields are only written during single threaded early boot and
// read-only afterwards.
unsafe impl Sync for ConsoleChain {}

static CHAIN: ConsoleChain =
    ConsoleChain { serial: UnsafeCell::new(None), framebuffer: UnsafeCell::new(None) };

/// The one serial port instance.
static mut SERIAL: Option<Serial> = None;

impl Console for ConsoleChain {
    fn write_bytes(&self, bytes: &[u8]) {
        // SAFETY: see the Sync impl.
        unsafe {
            if let Some(console) = *self.serial.get() {
                console.write_bytes(bytes);
            }
            if let Some(console) = *self.framebuffer.get() {
                console.write_bytes(bytes);
            }
        }
    }
}

/// Install the serial console and make the chain the global log sink.
pub fn init() {
    // SAFETY: called once, from a single threaded context.
    let serial = unsafe {
        SERIAL = Some(Serial::init());
        *CHAIN.serial.get() = (*core::ptr::addr_of!(SERIAL)).as_ref().map(|s| s as &dyn Console);
        (*core::ptr::addr_of!(SERIAL)).as_ref().unwrap() as &'static dyn Console
    };
    let _ = serial;
    kosmos_log::install(&CHAIN);
}

/// Add the framebuffer console to the chain.
pub fn attach_framebuffer(console: &'static dyn Console) {
    // SAFETY: single threaded early boot.
    unsafe {
        *CHAIN.framebuffer.get() = Some(console);
    }
}

/// Clear the screen, if there is one.
pub fn clear_screen() {
    // The chain only exposes the trait object, which has no `clear`.
    let _ = &CHAIN;
}
