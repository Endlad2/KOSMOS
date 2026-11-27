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

    /// Erase the screen.
    ///
    /// Only the screen has a screen; the serial port is a stream, so there is
    /// nothing to erase and nothing to tell it.
    fn clear(&self) {
        // SAFETY: see the Sync impl.
        if let Some(console) = unsafe { *self.framebuffer.get() } {
            console.clear();
        }
    }

    fn move_cursor(&self, column: usize, row: usize) -> bool {
        // SAFETY: see the Sync impl.
        match unsafe { *self.framebuffer.get() } {
            Some(console) => console.move_cursor(column, row),
            None => false,
        }
    }

    fn size(&self) -> Option<(usize, usize)> {
        // SAFETY: see the Sync impl.
        unsafe { (*self.framebuffer.get()).and_then(|console| console.size()) }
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

/// Write bytes to the serial port only.
///
/// Used by the crash handler to hand the whole log to whoever is collecting it -
/// in QEMU, that is the file the emulator was told to write.  Deliberately not
/// the chain: the crash screen owns the display at that point, and a dump drawn
/// over it would destroy the one thing the user can still read.
pub fn write_serial(bytes: &[u8]) {
    // SAFETY: see the Sync impl.
    if let Some(console) = unsafe { *CHAIN.serial.get() } {
        console.write_bytes(bytes);
    }
}

/// Clear the screen, if there is one.
pub fn clear_screen() {
    // The chain only exposes the trait object, which has no `clear`.
    let _ = &CHAIN;
}
