//! The bridge between the Win32 subsystem and KOSMOS.
//!
//! The subsystem knows Windows semantics; it knows nothing about ATA, FAT32 or
//! the framebuffer console.  Everything it needs arrives through
//! [`kosmos_win32::Host`], implemented here on top of the kernel's own file
//! system and console.
//!
//! This is the whole point of the split: the Win32 API is portable, the kernel
//! is not, and the two meet in exactly one file.

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_log::kinfo;
use kosmos_win32::host::{FileInfo, Host, KeyEvent, PointerState};

use crate::fs;
use crate::memory::frames;
use crate::memory::paging::{self, PAGE_SIZE};
use crate::process;

/// Start of the region set aside for the Win32 process heap.
///
/// It lies between the image region - which starts at
/// [`IMAGE_BASE`](crate::process::IMAGE_BASE) and grows by two megabytes per
/// loaded program - and the thunk page, so nothing else ever claims it.
const USER_HEAP_BASE: u64 = crate::process::IMAGE_BASE + 0x0800_0000;

/// An open file: the path plus how far into it we have read.
struct OpenFile {
    /// The resolved path, kept for diagnostics.
    #[allow(dead_code)]
    path: String,
    /// The whole file, read when it was opened.
    ///
    /// FAT32 reads in whole clusters anyway, and a shell program opens files it
    /// is about to read, so caching the contents is both simpler and faster
    /// than seeking for every `ReadFile`.
    contents: Vec<u8>,
    position: usize,
}

/// The installed host.
///
/// The subsystem owns a reference to it; this is the kernel's own handle on the
/// same object, used for the few things only the kernel does - replacing the
/// command line when a child starts.
static mut HOST: Option<&'static mut KernelHost> = None;

/// The kernel side of the Win32 subsystem.
pub struct KernelHost {
    /// The current working directory, as Windows spells it.
    directory: String,
    /// The command line of the running program.
    command_line: String,
    /// Open files, indexed by the handle the subsystem handed out.
    files: Vec<Option<OpenFile>>,
    /// Next free address in the region reserved for the process heap.
    heap_next: u64,
}

impl KernelHost {
    /// Create the host with the given command line.
    pub fn new(command_line: String) -> Self {
        Self {
            directory: alloc::format!("{}:\\", fs::boot_letter() as char),
            command_line,
            files: Vec::new(),
            heap_next: USER_HEAP_BASE,
        }
    }

    /// Turn a Windows path into the path the file system understands.
    ///
    /// The FAT driver in KOSMOS takes `\NAME` style paths and searches every
    /// mounted volume, so a Windows path maps onto it directly.
    fn resolve(&self, path: &str) -> String {
        let mut path = String::from(path);
        if path.is_empty() {
            return self.directory.clone();
        }
        // An explicit drive letter is absolute: `D:\X` means exactly that.
        if path.len() >= 2 && path.as_bytes()[1] == b':' {
            let mut resolved = path.to_ascii_uppercase();
            if resolved.len() == 2 {
                resolved.push('\\');
            }
            return resolved;
        }
        if !path.starts_with('\\') {
            let base = if self.directory.ends_with('\\') {
                self.directory.clone()
            } else {
                alloc::format!("{}\\", self.directory)
            };
            path = alloc::format!("{base}{path}");
        }
        // Collapse a trailing backslash, except for the root itself.
        while path.len() > 1 && path.ends_with('\\') {
            path.pop();
        }
        path
    }
}

impl Host for KernelHost {
    fn console_write(&mut self, text: &str) {
        kosmos_log::write_bytes(text.as_bytes());
    }

    fn console_read_line(&mut self) -> Option<String> {
        let mut line = String::new();
        loop {
            let byte = loop {
                if let Some(byte) = crate::arch::cpu::irq::read_char() {
                    break byte;
                }
                // SAFETY: the IDT is installed and every unmasked line has a
                // handler.
                unsafe { crate::arch::cpu::enable_interrupts() };
                crate::arch::cpu::halt();
            };
            match byte {
                b'\n' => return Some(line),
                0x08 => {
                    // Backspace: remove the last character and erase it from
                    // the screen so the console matches what the program sees.
                    if line.pop().is_some() {
                        kosmos_log::write_bytes(b"\x08 \x08");
                    }
                }
                byte if byte >= 0x20 => {
                    line.push(byte as char);
                }
                _ => {}
            }
        }
    }

    fn open_file(&mut self, path: &str) -> Option<u64> {
        let resolved = self.resolve(path);
        let contents = fs::read_file(&resolved)?;
        let slot = match self.files.iter().position(|slot| slot.is_none()) {
            Some(slot) => slot,
            None => {
                self.files.push(None);
                self.files.len() - 1
            }
        };
        self.files[slot] = Some(OpenFile { path: resolved, contents, position: 0 });
        Some(slot as u64)
    }

    fn read_file(&mut self, handle: u64, buffer: &mut [u8]) -> Option<usize> {
        let file = self.files.get_mut(handle as usize)?.as_mut()?;
        let available = file.contents.len().saturating_sub(file.position);
        let count = available.min(buffer.len());
        buffer[..count].copy_from_slice(&file.contents[file.position..file.position + count]);
        file.position += count;
        Some(count)
    }

    fn close_file(&mut self, handle: u64) -> bool {
        match self.files.get_mut(handle as usize) {
            Some(slot) if slot.is_some() => {
                *slot = None;
                true
            }
            // A slot that was already empty is not a close: reporting it as one
            // would let a program close the same handle twice and believe both
            // worked.
            _ => false,
        }
    }

    fn list_directory(&mut self, path: &str) -> Option<Vec<FileInfo>> {
        let resolved = self.resolve(path);
        // The root of a volume has no directory entry of its own, so listing it
        // goes straight to the file system's cluster zero.
        let entries = fs::list_directory(&resolved)?;
        Some(
            entries
                .into_iter()
                .map(|entry| FileInfo {
                    // FAT stores the date and time in two 16 bit fields; the
                    // Win32 structure wants them in one 32 bit value with the
                    // date in the high half.
                    timestamp: (u32::from(entry.date) << 16) | u32::from(entry.time),
                    name: String::from(entry.name()),
                    size: u64::from(entry.size),
                    is_directory: entry.is_dir(),
                    read_only: entry.attributes & kosmos_fat::ATTR_READ_ONLY != 0,
                })
                .collect(),
        )
    }

    fn current_directory(&self) -> String {
        self.directory.clone()
    }

    fn resolve_path(&self, path: &str) -> String {
        self.resolve(path)
    }

    fn volumes(&mut self) -> Vec<(char, alloc::string::String)> {
        let mut volumes = Vec::new();
        for index in 0..fs::volume_count() {
            let letter = (fs::boot_letter() + index as u8) as char;
            volumes.push((letter, alloc::format!("{letter}:")));
        }
        volumes
    }

    fn set_current_directory(&mut self, path: &str) -> bool {
        let resolved = self.resolve(path);
        // A volume root exists by definition; anything else has to be found.
        if !fs::is_volume_root(&resolved) && fs::lookup(&resolved).is_none() {
            return false;
        }
        self.directory = resolved;
        true
    }

    fn command_line(&self) -> String {
        self.command_line.clone()
    }

    fn uptime_millis(&self) -> u64 {
        // The timer runs at a fixed frequency, so ticks convert to milliseconds
        // exactly.
        crate::arch::ticks() * (1000 / u64::from(crate::arch::cpu::TIMER_HZ))
    }

    fn exit_process(&mut self, code: i32) -> ! {
        process::exit(code)
    }

    fn console_clear(&mut self) {
        kosmos_log::clear();
    }

    fn console_move_cursor(&mut self, column: usize, row: usize) -> bool {
        kosmos_log::move_cursor(column, row)
    }

    fn console_size(&mut self) -> Option<(usize, usize)> {
        kosmos_log::size()
    }

    fn read_whole_file(&mut self, path: &str) -> Option<Vec<u8>> {
        fs::read_file(&self.resolve(path))
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> bool {
        fs::write_file(&self.resolve(path), data).is_some()
    }

    fn append_file(&mut self, path: &str, data: &[u8]) -> bool {
        fs::append_file(&self.resolve(path), data).is_some()
    }

    fn create_directory(&mut self, path: &str) -> bool {
        fs::create_directory(&self.resolve(path)).is_some()
    }

    fn remove(&mut self, path: &str) -> bool {
        fs::remove(&self.resolve(path)).is_some()
    }

    fn rename(&mut self, from: &str, to: &str) -> bool {
        fs::rename(&self.resolve(from), &self.resolve(to)).is_some()
    }

    fn system_time(&mut self) -> Option<kosmos_rtc::DateTime> {
        kosmos_rtc::Rtc::now()
    }

    fn screen_size(&mut self) -> (u32, u32) {
        match crate::arch::console() {
            Some(console) => {
                let (width, height) = console.size();
                (width as u32, height as u32)
            }
            None => (640, 480),
        }
    }

    fn fill_rect(&mut self, x: i32, y: i32, width: i32, height: i32, colour: u32) {
        if let Some(console) = crate::arch::console() {
            console.fill(x, y, width, height, colorref_to_rgb(colour));
        }
    }

    fn draw_text(&mut self, x: i32, y: i32, text: &str, colour: u32, background: Option<u32>) {
        if let Some(console) = crate::arch::console() {
            console.draw_text(
                x,
                y,
                text,
                colorref_to_rgb(colour),
                background.map(colorref_to_rgb),
            );
        }
    }

    fn font_size(&mut self) -> (i32, i32) {
        match crate::arch::console() {
            Some(console) => {
                let (width, height) = console.cell_size();
                (width as i32, height as i32)
            }
            None => (6, 8),
        }
    }

    fn pointer(&mut self) -> PointerState {
        let pointer = crate::arch::pointer();
        // The cursor is drawn by the kernel, not by a program: it has to appear
        // on top of every window, and a program that forgot to draw it would
        // leave the user without a pointer.
        if pointer.moved {
            if let Some(console) = crate::arch::console() {
                console.cursor_show(pointer.x, pointer.y);
            }
        }
        PointerState {
            x: pointer.x,
            y: pointer.y,
            left: pointer.left,
            right: pointer.right,
            middle: pointer.middle,
            moved: pointer.moved,
            clicked: pointer.clicked,
        }
    }

    fn poll_key(&mut self) -> Option<KeyEvent> {
        crate::arch::cpu::irq::read_key().map(|event| KeyEvent {
            character: event.character,
            control: event.control,
            alt: event.alt,
            shift: event.shift,
        })
    }

    fn idle(&mut self) {
        // SAFETY: interrupts are enabled, and an interrupt is what ends the
        // halt.
        unsafe { crate::arch::cpu::enable_interrupts() };
        crate::arch::cpu::halt();
    }

    fn create_event(&mut self, manual_reset: bool, initial: bool) -> Option<u32> {
        crate::objects::create_event(manual_reset, initial, EVENT_ALL_ACCESS)
    }

    fn set_event(&mut self, handle: u32) -> Option<usize> {
        crate::objects::set_event(handle, EVENT_MODIFY_STATE)
    }

    fn reset_event(&mut self, handle: u32) -> Option<bool> {
        crate::objects::reset_event(handle, EVENT_MODIFY_STATE)
    }

    fn wait_for_object(&mut self, handle: u32, timeout_millis: u64) -> Option<bool> {
        crate::objects::wait(handle, SYNCHRONIZE, timeout_millis)
    }

    fn create_mutant(&mut self, initial_owner: bool) -> Option<u32> {
        crate::objects::create_mutant(initial_owner, MUTANT_ALL_ACCESS)
    }

    fn release_mutant(&mut self, handle: u32) -> Option<i32> {
        crate::objects::release_mutant(handle)
    }

    fn create_semaphore(&mut self, initial: i32, limit: i32) -> Option<u32> {
        crate::objects::create_semaphore(initial, limit, SEMAPHORE_ALL_ACCESS)
    }

    fn release_semaphore(&mut self, handle: u32, count: i32) -> Option<i32> {
        crate::objects::release_semaphore(handle, SEMAPHORE_MODIFY_STATE, count)
    }

    fn wait_for_objects(
        &mut self,
        handles: &[u32],
        wait_all: bool,
        timeout_millis: u64,
    ) -> Option<Option<usize>> {
        crate::objects::wait_multiple(handles, wait_all, timeout_millis)
    }

    fn create_user_thread(&mut self, start: u64, parameter: u64) -> Option<u32> {
        // A stack for the thread.  Its own, not shared with the thread that
        // started it: two threads on one stack overwrite each other's frames, and
        // the failure looks like a random corruption somewhere else entirely.
        const STACK: usize = 64 * 1024;
        let base = self.map_user_memory(STACK)?;
        let id = crate::thread::create_user(start, parameter, base, STACK as u64, 8)?;
        // A handle to the thread, so that waiting on it goes through the object
        // manager like any other wait.
        crate::objects::create_thread_object(id, THREAD_ALL_ACCESS)
    }

    fn yield_thread(&mut self) {
        crate::thread::yield_now();
    }

    fn close_object(&mut self, handle: u32) -> Option<bool> {
        crate::objects::close(handle)
    }

    fn duplicate_handle(&mut self, handle: u32, access: u32) -> Option<u32> {
        crate::objects::duplicate(handle, access)
    }

    fn process_id(&self) -> u32 { crate::pe_loader::current_pid() }
    fn thread_id(&self) -> u32 { crate::thread::current().unwrap_or(0) as u32 + 1 }

    fn module_base(&self, name: Option<&str>) -> Option<u64> {
        let name = name.map(|n| n.rsplit(['\\', '/']).next().unwrap_or(n));
        crate::pe_loader::module_base(name)
            .or_else(|| name.and_then(crate::dlls::module_base))
    }

    fn is_system_module(&self, base: u64) -> bool {
        crate::dlls::is_system_module(base)
    }

    fn module_proc(&self, base: u64, name: &str) -> Option<u64> {
        crate::dlls::proc_by_name(base, name)
    }

    fn pe_resource(&self, base: u64, kind: u16, id: u16) -> Option<Vec<u8>> {
        crate::pe_loader::resource(base, kind, id)
    }

    fn string_resource(&self, base: u64, id: u16) -> Option<(u64, Vec<u16>)> {
        crate::pe_loader::string_resource(base, id)
    }

    fn user_buffer(&self, address: usize, length: usize) -> bool {
        crate::syscall::user_pointer(address as u64, length).is_some()
    }

    fn map_user_memory(&mut self, size: usize) -> Option<u64> {
        // Round to whole pages: the heap asks for chunks, and a partial page
        // would leave the rest of it unusable and unmapped.
        let bytes = (size as u64).next_multiple_of(PAGE_SIZE);
        let base = self.heap_next;
        let pages = bytes / PAGE_SIZE;
        for index in 0..pages {
            let frame = frames::allocate_zeroed()?;
            // SAFETY: the range from `USER_HEAP_BASE` upward belongs to user
            // space and the heap never asks for the same address twice.
            let ok = unsafe {
                paging::map_page(
                    base + index * PAGE_SIZE,
                    frame,
                    paging::FLAG_PRESENT | paging::FLAG_WRITABLE | paging::FLAG_USER,
                )
            };
            if !ok {
                // SAFETY: the frame is ours and unused.
                unsafe { frames::free(frame) };
                return None;
            }
        }
        self.heap_next += bytes;
        Some(base)
    }

    fn sleep_millis(&mut self, millis: u64) {
        let ticks = millis / (1000 / u64::from(crate::arch::cpu::TIMER_HZ)).max(1);
        let deadline = crate::arch::ticks() + ticks;
        while crate::arch::ticks() < deadline {
            crate::arch::cpu::halt();
        }
    }
}

/// Replace the command line, returning the previous one.
///
/// A child process sees its own command line and the parent must get its own
/// back when the child exits, so the host hands the old value to the caller
/// rather than keeping a stack of them.
pub fn set_command_line(command_line: &str) -> String {
    // SAFETY: single threaded; only one program runs at a time.
    let host = unsafe { &mut *core::ptr::addr_of_mut!(HOST) };
    match host {
        Some(host) => {
            let previous = core::mem::replace(&mut host.command_line, String::from(command_line));
            previous
        }
        None => String::new(),
    }
}

/// Install the host and report what the subsystem provides.
pub fn init(command_line: String) {
    // SAFETY: single threaded boot; the host lives for the rest of the run.
    let host: &'static mut KernelHost =
        alloc::boxed::Box::leak(alloc::boxed::Box::new(KernelHost::new(command_line)));
    // Take the raw pointer once and hand out two references to the same object:
    // one to the subsystem, one for the kernel's own use.  They are never used
    // concurrently - only one program runs at a time, and the kernel's handle is
    // only touched while the subsystem is not running.
    let pointer: *mut KernelHost = host;
    // SAFETY: `pointer` points at a leaked `Box`, so it is valid forever.
    kosmos_win32::module::install_user_callback(crate::callbacks::invoke);
    kosmos_win32::module::install_spawn(crate::spawn::run_file);
    kosmos_win32::install_host(unsafe { &mut *pointer });
    // SAFETY: as above; single threaded.
    unsafe { *core::ptr::addr_of_mut!(HOST) = Some(&mut *pointer) };

    for (module, exports) in kosmos_win32::modules::table() {
        kinfo!("win32: {module}.dll with {} exports", exports.len());
    }
}

/// The access rights an event can carry.
///
/// Spelled out rather than imported so that the kernel side and the subsystem
/// side cannot drift: these are the values a program passes.
const EVENT_MODIFY_STATE: u32 = 0x0002_0000;
/// The right to wait on an object.
const SYNCHRONIZE: u32 = 0x0010_0000;
/// Everything a mutant can be opened with.
const MUTANT_ALL_ACCESS: u32 = 0x1F_0001;
/// Everything a thread can be opened with.
const THREAD_ALL_ACCESS: u32 = 0x1F_FFFF;
/// The right to release a semaphore.
const SEMAPHORE_MODIFY_STATE: u32 = 0x0002_0000;
/// Everything a semaphore can be opened with.
const SEMAPHORE_ALL_ACCESS: u32 = 0x1F_0003;
/// Everything an event can be opened with.
const EVENT_ALL_ACCESS: u32 = 0x1F_0003;

/// Convert a `COLORREF` to the framebuffer's own order.
///
/// Windows stores a colour as `0x00BBGGRR` - red in the low byte - because that
/// is the order the original VGA hardware wanted.  A modern framebuffer is
/// `0x00RRGGBB`.  The swap lives here so that exactly one place in the system
/// knows which way round it is.
fn colorref_to_rgb(colour: u32) -> u32 {
    let red = colour & 0x0000_00FF;
    let green = colour & 0x0000_FF00;
    let blue = colour & 0x00FF_0000;
    (red << 16) | green | (blue >> 16)
}
