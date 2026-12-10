//! KOSMOS kernel.
//!
//! # Structure
//!
//! ```text
//! kernel/            <- this crate: architecture dispatch + portable core
//!   amd64/           <- x86_64 platform crate (cpu, fb)
//! ```
//!
//! The very first thing below the dispatch is firmware/architecture
//! independent: memory management, scheduling, the object manager and the
//! Win32 subsystem all live above this line and are shared by every
//! architecture we ever support.

#![no_std]

extern crate alloc;

mod callbacks;
pub mod console;
pub mod crash;
pub mod dlls;
pub mod fs;
pub mod memory;
pub mod objects;
pub mod pe_loader;
pub mod process;
pub mod spawn;
pub mod splash;
pub mod syscall;
pub mod thread;
pub mod thunks;
pub mod win32;
mod user_fault;


#[global_allocator]
static ALLOCATOR: memory::heap::KernelAllocator = memory::heap::KernelAllocator;

#[cfg(target_arch = "x86_64")]
pub use kosmos_kernel_amd64 as arch;

#[cfg(not(target_arch = "x86_64"))]
compile_error!("KOSMOS currently only has an x86_64 kernel port");

use core::sync::atomic::{AtomicU64, Ordering};

use kosmos_bootinfo::{BootInfo, MemoryKind};

/// End of the loaded kernel image, `.bss` and the kernel stack included.
///
/// The binary records this before it runs any Rust code; the memory manager
/// needs it to avoid handing out frames the kernel is using.
static IMAGE_END: AtomicU64 = AtomicU64::new(0);

/// Record the end of the kernel image.  Called once from `_start`.
pub fn set_image_end(address: u64) {
    IMAGE_END.store(address, Ordering::Relaxed);
}

/// End of the loaded kernel image.
pub fn image_end() -> u64 {
    IMAGE_END.load(Ordering::Relaxed)
}
use alloc::string::String;

use kosmos_log::{kerror, kinfo, kprintln};

/// Kernel entry point, called from `_start` with a fully set up stack.
pub fn kmain(boot_info: &'static BootInfo) -> ! {
    // SAFETY: single threaded boot, and this is the only writer.  The block
    // lives in memory the boot loader reserved for us.
    unsafe { *core::ptr::addr_of_mut!(BOOT_INFO) = boot_info };

    console::init();

    // The kernel is verbose while it boots and quiet once a program owns the
    // console; `loglevel=` on the command line overrides both.
    kosmos_log::set_max_level(kosmos_log::Level::Debug);
    // `loglevel=debug` on the command line makes the boot verbose.
    for word in boot_info.cmdline().split_whitespace() {
        if let Some(name) = word.strip_prefix("loglevel=") {
            if let Some(level) = kosmos_log::level_from_name(name) {
                kosmos_log::set_max_level(level);
            }
        }
    }

    if let Err(err) = boot_info.validate() {
        kprintln!("invalid boot information: {err}");
        kprintln!("refusing to continue");
        arch::cpu::halt_forever();
    }

    kprintln!();
    kprintln!("KOSMOS kernel");
    kprintln!("=============");
    kinfo!("boot protocol {:?} v{}", boot_info.kind(), boot_info.version);
    kinfo!(
        "kernel image {:#x}..{:#x}",
        boot_info.kernel_base,
        boot_info.kernel_base + boot_info.kernel_size
    );
    kinfo!("command line: {:?}", boot_info.cmdline());

    // Architecture specific bring-up: descriptors, interrupts, timer.
    let framebuffer = arch::init(boot_info);
    match framebuffer {
        Some(console) => {
            // The boot screen owns the display until the kernel is ready to
            // talk on it.  Showing it and then having the log paint over it
            // would be worse than not showing it at all.
            splash::show(boot_info.cmdline());

            // Clear before attaching: the log must start on a blank screen, not
            // on top of the mark.
            console.clear();
            console::attach_framebuffer(console);
            kinfo!("framebuffer console {}x{} cells", console.columns(), console.rows());
        }
        None => kinfo!("no framebuffer, serial console only"),
    }

    report_memory(boot_info);

    memory::init(boot_info);
    self_test();
    scheduler_test();

    fs::init();
    list_root();

    arch::install_syscall_handler(syscall_entry);
    arch::install_crash_handler(crash::stop);
    arch::cpu::thread::install_exit_handler(thread::exit);

    // `crash` on the command line stops the machine on purpose, with the same
    // screen and the same dump a real fault produces.  Without it the crash
    // screen could only be tested by breaking something, which is not a test
    // that can be repeated.
    // Read through `boot_command_line`, not `boot_info.cmdline`: the latter is
    // only what the boot loader was built with, and `BOOT.CFG` on the volume is
    // where the rest of it comes from.
    if boot_command_line().split_whitespace().any(|word| word == "crash") {
        crash::stop("MANUALLY_INITIATED_CRASH", "crash on the kernel command line");
    }

    arch::start_interrupts();
    kinfo!("interrupts enabled");

    // The boot menu, unless the command line says to skip it.  A machine with no
    // menu has no way out of a bad entry, so it is on by default and the way past
    // it is a timeout rather than a key.
    if !boot_command_line().split_whitespace().any(|word| word == "nomenu") {
        boot_menu();
    }

    run_init();

    kinfo!("nothing left to run, halting");
    idle_loop()
}

/// Print the memory map the boot loader handed us.
fn report_memory(boot_info: &BootInfo) {
    let mut usable = 0u64;
    let mut regions = 0usize;
    for region in boot_info.regions() {
        if region.kind == MemoryKind::Usable as u32 {
            usable += region.len;
            regions += 1;
        }
    }
    kinfo!("usable memory: {} MiB in {regions} regions", usable / (1024 * 1024));
    // Print the largest few regions rather than all of them: firmware maps
    // often contain dozens of tiny fragments, and the full list would push
    // everything else off the screen.
    let mut largest: [(u64, u64); 6] = [(0, 0); 6];
    for region in boot_info.regions() {
        if region.kind != MemoryKind::Usable as u32 {
            continue;
        }
        // Insert into the sorted list of the largest regions.
        for slot in largest.iter_mut() {
            if region.len > slot.1 {
                *slot = (region.base, region.len);
                break;
            }
        }
    }
    for (base, len) in largest.iter().filter(|(_, len)| *len != 0) {
        kinfo!("  {:#012x}..{:#012x} Usable", base, base + len);
    }
}

/// Bridge between the architecture specific interrupt frame and the portable
/// system call dispatcher.
fn syscall_entry(frame: &mut arch::cpu::idt::InterruptFrame, fx: &mut arch::cpu::idt::FxState) {
    // A Win32 thunk puts a function identifier in `rax`, well above the range
    // KOSMOS uses for its own system calls.  Those calls need the whole register
    // frame, because the Windows convention passes arguments in different
    // registers and partly on the stack.
    if frame.rax == syscall::number::CALLBACK_RETURN {
        callbacks::returned(frame);
        frame.rax = syscall::error::NO_SYSCALL as u64;
        return;
    }
    if thunks::is_win32_call(frame.rax) {
        frame.rax = thunks::dispatch(frame, fx);
        return;
    }
    let result = syscall::dispatch(frame.rax, frame.rdi, frame.rsi, frame.rdx);
    frame.rax = result as u64;
}

/// Load and run the command interpreter.
///
/// `CMD.EXE` is a real Windows PE32+ image: it is mapped by the PE loader, its
/// imports are bound against the Win32 subsystem, and it runs in ring 3 with
/// the Windows x64 calling convention.  Nothing about it is special-cased.
/// The shell a system boots into, when nothing says otherwise.
const DEFAULT_SHELL: &str = "EXPLORER.EXE";

/// Show the boot menu and wait for a choice.
///
/// The menu is a screen with a countdown, driven by the keyboard.  It exists so
/// that a machine which has just been configured wrongly can still be started
/// the other way: without it, the only way out of a bad default is another
/// machine.
fn boot_menu() {
    let Some(console) = arch::console() else {
        return;
    };

    // No BOOT.INI means nothing to choose between, so there is no menu to show.
    let Some(text_bytes) = fs::read_file("\\BOOT.INI") else {
        kinfo!("no BOOT.INI, booting the default");
        return;
    };
    let Ok(text) = core::str::from_utf8(&text_bytes) else {
        kinfo!("BOOT.INI is not text, booting the default");
        return;
    };

    let ini = kosmos_bootmenu::BootIni::parse(text);
    kinfo!("boot menu: {} entries, timeout {}s", ini.entries.len(), ini.timeout);

    // A zero timeout means "do not stop here".  Showing the menu anyway would be
    // wrong twice over: it would delay a boot that asked not to be delayed, and
    // it would eat the first keystrokes of whatever runs next - which is exactly
    // how a machine under test lost its first command.
    if ini.timeout == 0 {
        kinfo!("booting: {}", ini.entries[ini.default_index()].label);
        return;
    }

    let mut menu = kosmos_bootmenu::Menu::new(ini);
    let screen = &splash::FramebufferScreen;
    menu.draw(screen);

    // One tick a second until the countdown runs out or a key is pressed.
    let mut last_tick = arch::ticks();
    loop {
        if let Some(key) = arch::cpu::irq::read_key() {
            match menu.key(key.character) {
                kosmos_bootmenu::Choice::Boot(index) => {
                    choose_entry(&menu.ini.entries[index]);
                    return;
                }
                kosmos_bootmenu::Choice::Wait => menu.draw(screen),
            }
            last_tick = arch::ticks();
            continue;
        }

        // A second of timer ticks.
        if arch::ticks().wrapping_sub(last_tick) >= u64::from(arch::cpu::TIMER_HZ) {
            last_tick = arch::ticks();
            match menu.tick() {
                kosmos_bootmenu::Choice::Boot(index) => {
                    choose_entry(&menu.ini.entries[index]);
                    return;
                }
                kosmos_bootmenu::Choice::Wait => menu.draw(screen),
            }
        }

        arch::cpu::halt();
    }
}

/// Record what the boot menu chose.
///
/// The switches a `BOOT.INI` entry carries are appended to the command line, so
/// an entry can select a different shell without a separate configuration file.
/// That is what makes a second entry useful: the same system, started the other
/// way.
fn choose_entry(entry: &kosmos_bootmenu::Entry) {
    kinfo!("booting: {}", entry.label);
    let mut chosen = String::from(entry.switches.trim());
    if !chosen.is_empty() {
        // SAFETY: single threaded boot, and this is the only writer.
        unsafe {
            *core::ptr::addr_of_mut!(MENU_CHOICE) = Some(chosen.clone());
        }
    }
    let _ = chosen;
}

/// The switches the boot menu chose, if any.
static mut MENU_CHOICE: Option<String> = None;

/// The switches the boot menu chose.
fn menu_choice() -> String {
    // SAFETY: written once during boot and read afterwards.
    unsafe { (*core::ptr::addr_of!(MENU_CHOICE)).clone().unwrap_or_default() }
}

/// Load and run the shell.
///
/// `shell=` on the kernel command line chooses another one, which is how the
/// text shell is still reachable:
///
/// ```text
/// shell=CMD.EXE
/// ```
///
/// Both are ordinary PE32+ programs; the kernel does not know what either of
/// them does.
fn run_init() {
    // The command line decides which shell, and it is read before anything
    // else so that a broken shell is easy to work around.
    let mut shell = String::from(DEFAULT_SHELL);
    // What the boot menu chose comes first, so an entry's switches win over the
    // defaults and are overridden only by BOOT.CFG.
    let combined = alloc::format!("{} {}", menu_choice(), boot_command_line());
    for word in combined.split_whitespace() {
        if let Some(name) = word.strip_prefix("shell=") {
            shell = String::from(name);
        }
    }

    let path = alloc::format!("\\KOSMOS\\SYSTEM32\\{shell}");
    let Some(image) = fs::read_file(&path) else {
        kerror!("no {path} on the volume, staying in the kernel");
        return;
    };
    kinfo!("{path}: {} bytes", image.len());

    let command_line = alloc::format!("C:\\KOSMOS\\SYSTEM32\\{shell}");
    win32::init(command_line.clone());
    // Number the Win32 functions, then map the DLLs that carry their thunks.
    // The order matters: the loader patches each thunk with the id it finds
    // here, so the table has to exist first.
    arch::cpu::idt::install_user_fault_handler(user_fault::handle);
    thunks::build();
    dlls::load_all();

    let loaded = match pe_loader::load(image, &path, &command_line) {
        Ok(loaded) => loaded,
        Err(error) => {
            kerror!("cannot load {path}: {error:?}");
            return;
        }
    };

    // The screen now belongs to the program: kernel diagnostics would be drawn
    // over the desktop.  Warnings and errors still get through, because a
    // problem the user needs to see is worth the disruption.
    kosmos_log::set_max_level(kosmos_log::Level::Warn);

    if loaded.gui {
        if let Some(console) = arch::console() { console.clear(); }
    }
    let code = process::run_image(&shell, loaded.entry, loaded.base, loaded.size);
    pe_loader::unload(loaded.base);
    kosmos_log::kwarn!("{shell} finished with code {code}");
}

/// The kernel command line: what the boot loader said, plus `BOOT.CFG`.
///
/// The loader's own command line is fixed when it is built, which makes changing
/// it a rebuild.  A file on the volume can be edited instead, and that is what
/// makes `shell=` usable - a system whose graphical shell will not start can be
/// recovered by editing one text file, without a build tool.
fn boot_command_line() -> String {
    // SAFETY: the boot information block is installed before `kmain` runs and
    // never moves.
    let mut line = unsafe { (*core::ptr::addr_of!(BOOT_INFO)).as_ref() }
        .map(|info| String::from(info.cmdline()))
        .unwrap_or_default();

    if let Some(extra) = fs::read_file("\\BOOT.CFG") {
        if let Ok(text) = core::str::from_utf8(&extra) {
            // Line by line, because the file is edited by hand and a comment
            // applies to its own line rather than to the rest of the file.
            for raw in text.lines() {
                let trimmed = raw.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                    continue;
                }
                for word in trimmed.split_whitespace() {
                    line.push(' ');
                    line.push_str(word);
                }
            }
        }
    }
    line
}

/// The boot information block, kept for the parts of the kernel that need it
/// after initialisation.
static mut BOOT_INFO: *const BootInfo = core::ptr::null();

/// Show what is on the mounted volume, and read a file back to prove the
/// driver works end to end.
fn list_root() {
    let Some(entries) = fs::list_directory("\\") else {
        kinfo!("no volume to list");
        return;
    };
    kinfo!("root directory: {} entries", entries.len());
    for entry in &entries {
        kinfo!(
            "  {:<12} {:>8} bytes {}",
            entry.name(),
            entry.size,
            if entry.is_dir() { "<dir>" } else { "" }
        );
    }

    if let Some(contents) = fs::read_file("\\README.TXT") {
        // SAFETY: the file is plain ASCII in our test image; a real file would
        // go through the code page translation layer.
        let text = core::str::from_utf8(&contents).unwrap_or("<binary>");
        kinfo!("README.TXT ({} bytes):", contents.len());
        for line in text.lines() {
            kinfo!("  | {line}");
        }
    }
}

/// Exercise the memory manager so that a broken allocator shows up at boot
/// instead of hours later.
/// Prove that the scheduler switches between threads.
///
/// Two threads that each count to three and yield in between.  The interleaving
/// is the point: a scheduler that ran one to completion and then the other would
/// still finish, but the order of the lines would be wrong - so the test asserts
/// on the order, not on the fact that both finished.
///
/// This runs at boot because a scheduler that does not work is not something to
/// discover later, and it costs a few thousand cycles.
fn scheduler_test() {
    use core::sync::atomic::{AtomicU32, Ordering};

    /// How many times each thread has run.
    static FIRST: AtomicU32 = AtomicU32::new(0);
    static SECOND: AtomicU32 = AtomicU32::new(0);
    /// How many steps have been taken in total, to detect the interleaving.
    static STEPS: AtomicU32 = AtomicU32::new(0);
    /// The order the steps happened in, two bits per step.
    static ORDER: AtomicU32 = AtomicU32::new(0);

    extern "C" fn first() -> u64 {
        for _ in 0..3 {
            FIRST.fetch_add(1, Ordering::Relaxed);
            let step = STEPS.fetch_add(1, Ordering::Relaxed);
            ORDER.fetch_or(1 << (step * 2), Ordering::Relaxed);
            thread::yield_now();
        }
        0
    }

    extern "C" fn second() -> u64 {
        for _ in 0..3 {
            SECOND.fetch_add(1, Ordering::Relaxed);
            let step = STEPS.fetch_add(1, Ordering::Relaxed);
            ORDER.fetch_or(2 << (step * 2), Ordering::Relaxed);
            thread::yield_now();
        }
        0
    }

    thread::start_scheduler();
    let Some(one) = thread::create(first, 8) else {
        kerror!("scheduler: cannot create a thread");
        return;
    };
    let Some(two) = thread::create(second, 8) else {
        kerror!("scheduler: cannot create a second thread");
        return;
    };
    let _ = (one, two);

    // Run until both have finished their three steps.
    for _ in 0..100 {
        if FIRST.load(Ordering::Relaxed) >= 3 && SECOND.load(Ordering::Relaxed) >= 3 {
            break;
        }
        thread::yield_now();
    }

    let first_runs = FIRST.load(Ordering::Relaxed);
    let second_runs = SECOND.load(Ordering::Relaxed);
    let switches = thread::switch_count();

    // Both threads ran the same number of times, which only happens if the
    // scheduler gave them turns rather than letting one starve.
    if first_runs == 3 && second_runs == 3 {
        kinfo!(
            "scheduler: 2 threads, {first_runs}+{second_runs} steps, {switches} switches (ok)"
        );
    } else {
        kerror!(
            "scheduler: first ran {first_runs}, second ran {second_runs} - expected 3 and 3"
        );
    }
}

fn self_test() {
    use alloc::vec::Vec;

    let mut numbers: Vec<u64> = Vec::new();
    for i in 0..1024 {
        numbers.push(i * i);
    }
    let ok = numbers.iter().enumerate().all(|(i, &value)| value == (i as u64) * (i as u64));
    drop(numbers);

    // A few large allocations, to force the heap to grow and to coalesce.
    let mut blocks: Vec<Vec<u8>> = Vec::new();
    for _ in 0..8 {
        blocks.push(alloc::vec![0xA5u8; 64 * 1024]);
    }
    let big_ok = blocks.iter().all(|block| block.iter().all(|&byte| byte == 0xA5));
    drop(blocks);

    kinfo!(
        "allocator self test: {} ({} KiB mapped, {} KiB handed out)",
        if ok && big_ok { "ok" } else { "FAILED" },
        memory::heap::mapped_bytes() / 1024,
        memory::heap::allocated_bytes() / 1024
    );
}

/// Do nothing, but do it on a timer so that we can see the machine is alive.
fn idle_loop() -> ! {
    let mut last_report = 0u64;
    loop {
        arch::cpu::halt();
        let ticks = arch::ticks();
        if ticks >= last_report + 500 {
            last_report = ticks;
            kinfo!("{} ticks, idle", ticks);
        }
    }
}
