//! The interface the Win32 subsystem needs from the kernel.
//!
//! The subsystem is a crate like any other: it knows the Windows ABI and the
//! semantics of the API it implements, and nothing about how KOSMOS stores
//! files or draws characters.  Everything it needs from below arrives through
//! this trait, which the kernel implements once at boot.
//!
//! That boundary is what makes the subsystem testable and portable: the same
//! `kernel32` implementation runs on top of FAT32 today, on top of NTFS later,
//! and on top of a mock in a unit test.

use alloc::string::String;
use crate::module::with_host;
use alloc::vec::Vec;

/// One directory entry as the file system sees it.
#[derive(Debug, Clone)]
pub struct FileInfo {
    /// Last write time as a DOS packed date and time, or zero when unknown.
    pub timestamp: u32,
    /// Name, without a path.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Whether the entry is a directory.
    pub is_directory: bool,
    /// Whether the entry is read only.
    pub read_only: bool,
}

/// Wait for the next interrupt, with nothing to do.
///
/// The message loop calls this when there is no message: it is the difference
/// between a system that idles and one that spins.  The host decides how to
/// wait, because halting is an architecture specific instruction.
pub fn idle() {
    with_host(|host| host.idle());
}

/// One key press, as the window manager sees it.
#[derive(Clone, Copy, Default)]
pub struct KeyEvent {
    /// The character the key produces, already shifted.
    pub character: u8,
    /// Whether Control was held.
    pub control: bool,
    /// Whether Alt was held.
    pub alt: bool,
    /// Whether Shift was held.
    pub shift: bool,
}

/// The pointer, as the window manager sees it.
#[derive(Clone, Copy, Default)]
pub struct PointerState {
    /// Horizontal position in pixels.
    pub x: u32,
    /// Vertical position in pixels.
    pub y: u32,
    /// Left button held.
    pub left: bool,
    /// Right button held.
    pub right: bool,
    /// Middle button held.
    pub middle: bool,
    /// The position changed since the last read.
    pub moved: bool,
    /// A button changed since the last read.
    pub clicked: bool,
}

/// Services the Win32 subsystem needs from the kernel.
pub trait Host {
    /// Write text to the console.
    fn console_write(&mut self, text: &str);

    /// Block until the user types a line, returning it without the newline.
    ///
    /// Returns `None` at end of input.
    fn console_read_line(&mut self) -> Option<String>;

    /// Open a file for reading, returning a handle.
    fn open_file(&mut self, path: &str) -> Option<u64>;

    /// Read from a file handle.
    fn read_file(&mut self, handle: u64, buffer: &mut [u8]) -> Option<usize>;

    /// Close a file handle.
    /// Close a file handle.  Returns whether it named an open file, so a caller
    /// can tell a real close from a handle that was never valid.
    fn close_file(&mut self, handle: u64) -> bool;

    /// List a directory, returning its entries.
    fn list_directory(&mut self, path: &str) -> Option<Vec<FileInfo>>;

    /// The current working directory.
    fn current_directory(&self) -> String;

    /// Change the current working directory.
    fn set_current_directory(&mut self, path: &str) -> bool;

    /// Turn a path a program supplied into an absolute one.
    ///
    /// The host owns the current directory and is the only part of the system
    /// that knows whether `D:` names a volume, so the decision belongs here
    /// rather than in the API layer.  A relative path is resolved against the
    /// current directory; an absolute one - `\X`, `C:\X`, `C:` - is passed
    /// through with its separators normalised.
    fn resolve_path(&self, path: &str) -> String;

    /// The command line this process was started with.
    fn command_line(&self) -> String;

    /// Number of milliseconds since boot.
    fn uptime_millis(&self) -> u64;

    /// Terminate the calling process.
    fn exit_process(&mut self, code: i32) -> !;

    /// Give up the CPU for a while.
    fn sleep_millis(&mut self, millis: u64);

    /// Erase the console and home the cursor.
    fn console_clear(&mut self);

    /// Move the console cursor to a cell, counted from the top left.
    ///
    /// Returns whether the console has a shape and accepted the position.
    fn console_move_cursor(&mut self, column: usize, row: usize) -> bool;

    /// Size of the console in cells, or `None` when it is a stream.
    fn console_size(&mut self) -> Option<(usize, usize)>;

    /// The mounted volumes, as `(letter, name)` pairs such as `('C', "C:")`.
    ///
    /// A shell lists them for `dir` of the file system root, and a program
    /// enumerates them to find out where it can store things.
    fn volumes(&mut self) -> Vec<(char, String)>;

    /// Load and run a program, returning its exit code.
    ///
    /// The call blocks: the child runs to completion and the parent resumes
    /// afterwards.  That is all a shell needs, and it is what the Win32
    /// contract describes when the caller follows `CreateProcess` with
    /// `WaitForSingleObject`.
    fn spawn(&mut self, path: &str, command_line: &str) -> Option<i32>;

    /// Read a whole file, or `None` when it cannot be opened.
    ///
    /// Separate from the handle based file functions because a program image has
    /// to be in memory in one piece before it can be mapped.
    fn read_whole_file(&mut self, path: &str) -> Option<Vec<u8>>;

    /// Write a whole file, creating or replacing it.
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool;

    /// Append to a file, creating it when it does not exist.
    fn append_file(&mut self, path: &str, data: &[u8]) -> bool;

    /// Create a directory.
    fn create_directory(&mut self, path: &str) -> bool;

    /// Delete a file or an empty directory.
    fn remove(&mut self, path: &str) -> bool;

    /// Move or rename a file.
    fn rename(&mut self, from: &str, to: &str) -> bool;

    /// The current date and time, or `None` when there is no clock.
    fn system_time(&mut self) -> Option<kosmos_rtc::DateTime>;

    /// Size of the screen in pixels.
    fn screen_size(&mut self) -> (u32, u32);

    /// Fill a rectangle with a colour, clipped to the screen.
    ///
    /// `colour` is a `COLORREF` - `0x00BBGGRR` - which is the order Windows
    /// uses and the opposite of the order a framebuffer wants, so the host
    /// converts rather than every caller.
    fn fill_rect(&mut self, x: i32, y: i32, width: i32, height: i32, colour: u32);

    /// Draw text with its top left corner at `x`, `y`.
    ///
    /// `background` of `None` leaves whatever is behind the glyphs alone, which
    /// is what transparent text means.
    fn draw_text(&mut self, x: i32, y: i32, text: &str, colour: u32, background: Option<u32>);

    /// The pointer position and button state, clearing the change flags.
    fn pointer(&mut self) -> PointerState;

    /// A key press, if one is waiting.
    ///
    /// Non-blocking: the message loop polls, so that a window that is not
    /// reading input still gets its timer and its mouse messages.  The
    /// modifiers travel with the key because Control and Alt produce no
    /// character of their own, so a chord cannot be recognised from the
    /// character alone.
    fn poll_key(&mut self) -> Option<KeyEvent>;

    /// Size of one character cell, in pixels.
    fn font_size(&mut self) -> (i32, i32);

    /// Wait until an interrupt arrives.
    fn idle(&mut self);

    /// Create an event object and return a handle to it.
    ///
    /// `manual_reset` false gives an auto-reset event, which clears itself when
    /// one waiter wakes; `initial` creates it already signalled.
    fn create_event(&mut self, manual_reset: bool, initial: bool) -> Option<u32>;

    /// Set an object to signalled, returning how many waiters woke.
    fn set_event(&mut self, handle: u32) -> Option<usize>;

    /// Clear an object to not signalled.
    fn reset_event(&mut self, handle: u32) -> Option<bool>;

    /// Wait on an object until it signals or the timeout expires.
    ///
    /// Returns whether it signalled.  A timeout of zero polls.
    fn wait_for_object(&mut self, handle: u32, timeout_millis: u64) -> Option<bool>;

    /// Create a mutant, signalled when nobody owns it.
    fn create_mutant(&mut self, initial_owner: bool) -> Option<u32>;

    /// Release a mutant, giving it up.
    ///
    /// Returns the previous recursion count.
    fn release_mutant(&mut self, handle: u32) -> Option<i32>;

    /// Create a counting semaphore.
    fn create_semaphore(&mut self, initial: i32, limit: i32) -> Option<u32>;

    /// Release a semaphore, raising its count.
    ///
    /// Returns the count before the release.
    fn release_semaphore(&mut self, handle: u32, count: i32) -> Option<i32>;

    /// Wait on several objects, waiting for any one or for all of them.
    ///
    /// Returns the index that satisfied the wait, or `None` on a timeout.
    fn wait_for_objects(
        &mut self,
        handles: &[u32],
        wait_all: bool,
        timeout_millis: u64,
    ) -> Option<Option<usize>>;

    /// Create a thread that runs in user space.
    ///
    /// Returns a thread id, which is what `NtWaitForSingleObject` on the thread
    /// handle waits for.
    fn create_user_thread(&mut self, start: u64, parameter: u64) -> Option<u32>;

    /// Give up the CPU to another thread of the same priority.
    fn yield_thread(&mut self);

    /// Close an object handle, reporting whether the object's last reference
    /// went away.  `None` when the handle is not an object this system knows.
    fn close_object(&mut self, handle: u32) -> Option<bool>;

    /// Duplicate a handle, with at most the access the original holds.
    fn duplicate_handle(&mut self, handle: u32, access: u32) -> Option<u32>;

    /// Map `size` bytes of zeroed memory into the calling process and return its
    /// address.
    ///
    /// The Win32 heap is built on this.  `HeapAlloc` has to return memory the
    /// *program* can write to, and the kernel's own heap lives at a
    /// supervisor-only address, so handing out pointers from it faults the
    /// moment the program touches its allocation.
    fn map_user_memory(&mut self, size: usize) -> Option<u64>;

    /// Base of the current executable or an already mapped image.
    fn module_base(&self, name: Option<&str>) -> Option<u64>;
    fn is_system_module(&self, base: u64) -> bool;
    fn module_proc(&self, base: u64, name: &str) -> Option<u64>;
    fn string_resource(&self, base: u64, id: u16) -> Option<(u64, Vec<u16>)>;
    /// Check that the entire buffer is accessible to the calling program.
    fn user_buffer(&self, address: usize, length: usize) -> bool;
}
