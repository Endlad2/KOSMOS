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
    fn close_file(&mut self, handle: u64);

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

    /// Map `size` bytes of zeroed memory into the calling process and return its
    /// address.
    ///
    /// The Win32 heap is built on this.  `HeapAlloc` has to return memory the
    /// *program* can write to, and the kernel's own heap lives at a
    /// supervisor-only address, so handing out pointers from it faults the
    /// moment the program touches its allocation.
    fn map_user_memory(&mut self, size: usize) -> Option<u64>;
}
