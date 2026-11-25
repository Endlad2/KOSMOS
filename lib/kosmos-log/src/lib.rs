//! Tiny, dependency free logging facility shared by the boot loaders and the
//! kernel.
//!
//! The sink is pluggable: the boot loaders install a serial port writer before
//! anything else works, the kernel later chains a framebuffer console in front
//! of it.  Logging never allocates and never panics.

#![no_std]

use core::fmt::{self, Write};

/// A place log messages can be sent to.
pub trait Console: Sync {
    fn write_bytes(&self, bytes: &[u8]);

    fn write_str(&self, s: &str) {
        self.write_bytes(s.as_bytes());
    }

    /// Erase the screen and put the cursor at the top left.
    ///
    /// Optional: a console that cannot be cleared - a serial port, for instance
    /// - simply does nothing, which is the right behaviour for a stream.
    fn clear(&self) {}

    /// Move the cursor to a cell, counted from the top left.
    ///
    /// Returns whether the console could honour it.  Also optional.
    fn move_cursor(&self, _column: usize, _row: usize) -> bool {
        false
    }

    /// Size of the screen in cells, or `None` when the console has no shape.
    fn size(&self) -> Option<(usize, usize)> {
        None
    }
}

/// Erase the installed console, if it can be erased.
pub fn clear() {
    // SAFETY: see the comment on `Sink`.
    if let Some(console) = unsafe { *SINK.0.get() } {
        console.clear();
    }
}

/// Move the cursor of the installed console.
pub fn move_cursor(column: usize, row: usize) -> bool {
    // SAFETY: see the comment on `Sink`.
    match unsafe { *SINK.0.get() } {
        Some(console) => console.move_cursor(column, row),
        None => false,
    }
}

/// Size of the installed console in cells.
pub fn size() -> Option<(usize, usize)> {
    // SAFETY: see the comment on `Sink`.
    unsafe { (*SINK.0.get()).and_then(|console| console.size()) }
}

struct Sink(core::cell::UnsafeCell<Option<&'static dyn Console>>);

// SAFETY: the sink is only ever replaced during early, single threaded boot.
// Once the kernel is running, install() is not called again.
unsafe impl Sync for Sink {}

static SINK: Sink = Sink(core::cell::UnsafeCell::new(None));

/// Install the global console.  Safe to call more than once, the last one wins.
pub fn install(console: &'static dyn Console) {
    // SAFETY: see the comment on `Sink`.
    unsafe {
        *SINK.0.get() = Some(console);
    }
}

/// Write raw bytes to the current console, if any.
pub fn write_bytes(bytes: &[u8]) {
    // SAFETY: see the comment on `Sink`.
    if let Some(console) = unsafe { *SINK.0.get() } {
        console.write_bytes(bytes);
    }
}

/// Shorthand for [`write_args`] used by code that cannot use the macros.
pub fn kwrite_args(args: fmt::Arguments) {
    write_args(args);
}

/// Write a formatted message to the current console.
pub fn write_args(args: fmt::Arguments) {
    struct Adapter;
    impl Write for Adapter {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            write_bytes(s.as_bytes());
            Ok(())
        }
    }
    let _ = Adapter.write_fmt(args);
}

/// Severity of a log record.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Error = 0,
    Warn = 1,
    Info = 2,
    Debug = 3,
    Trace = 4,
}

/// Runtime maximum level.
///
/// Boot loaders start at [`Level::Info`]; the kernel raises it to
/// [`Level::Debug`] or [`Level::Trace`] when the command line asks for it, so
/// that a verbose boot is a deliberate choice rather than the default.
static MAX_LEVEL: core::sync::atomic::AtomicU8 =
    core::sync::atomic::AtomicU8::new(Level::Info as u8);

/// Parse a level name such as `debug` or `trace`.
pub fn level_from_name(name: &str) -> Option<Level> {
    match name {
        "error" => Some(Level::Error),
        "warn" | "warning" => Some(Level::Warn),
        "info" => Some(Level::Info),
        "debug" => Some(Level::Debug),
        "trace" => Some(Level::Trace),
        _ => None,
    }
}

/// Change the maximum level that is actually printed.
pub fn set_max_level(level: Level) {
    MAX_LEVEL.store(level as u8, core::sync::atomic::Ordering::Relaxed);
}

/// The current maximum level.
pub fn max_level() -> Level {
    match MAX_LEVEL.load(core::sync::atomic::Ordering::Relaxed) {
        0 => Level::Error,
        1 => Level::Warn,
        2 => Level::Info,
        3 => Level::Debug,
        _ => Level::Trace,
    }
}

/// Emit one log record if `level` is enabled.
pub fn log(level: Level, module: &str, args: fmt::Arguments) {
    if level > max_level() {
        return;
    }
    let tag = match level {
        Level::Error => "ERROR",
        Level::Warn => " WARN",
        Level::Info => " INFO",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    };
    write_args(format_args!("[{tag}] {module}: "));
    write_args(args);
    write_bytes(b"\n");
}

/// Log at the given level.  `module` is usually `module_path!()`.
#[macro_export]
macro_rules! klog {
    ($level:expr, $module:expr, $($arg:tt)*) => {
        $crate::log($level, $module, format_args!($($arg)*))
    };
}

#[macro_export]
macro_rules! kerror {
    ($($arg:tt)*) => { $crate::klog!($crate::Level::Error, module_path!(), $($arg)*) };
}

#[macro_export]
macro_rules! kwarn {
    ($($arg:tt)*) => { $crate::klog!($crate::Level::Warn, module_path!(), $($arg)*) };
}

#[macro_export]
macro_rules! kinfo {
    ($($arg:tt)*) => { $crate::klog!($crate::Level::Info, module_path!(), $($arg)*) };
}

#[macro_export]
macro_rules! kdebug {
    ($($arg:tt)*) => { $crate::klog!($crate::Level::Debug, module_path!(), $($arg)*) };
}

#[macro_export]
macro_rules! ktrace {
    ($($arg:tt)*) => { $crate::klog!($crate::Level::Trace, module_path!(), $($arg)*) };
}

/// Print without a level prefix (used by the boot loaders for pretty output).
#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => { $crate::write_args(format_args!($($arg)*)) };
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::write_bytes(b"\n") };
    ($($arg:tt)*) => {{
        $crate::write_args(format_args!($($arg)*));
        $crate::write_bytes(b"\n");
    }};
}
