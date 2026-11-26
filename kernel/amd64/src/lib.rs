//! x86_64 kernel platform crate.
//!
//! Everything in here is specific to the x86_64 architecture: descriptor
//! tables, interrupt controllers, the framebuffer console.  The portable kernel
//! core in the parent crate only sees the small interface exported at the
//! bottom of this file.

#![no_std]

pub mod cpu;
pub mod fb;

use kosmos_bootinfo::BootInfo;

/// The framebuffer console, once it exists.
///
/// It lives for the rest of the kernel's life, so it is leaked into a static
/// slot rather than owned by anything.  A shadowing copy of this inside `init`
/// was, for one debugging session, the reason a window painted into nothing.
static mut FB_CONSOLE: Option<fb::FramebufferConsole> = None;

/// Bring up the architecture specific parts of the kernel.
///
/// Returns the framebuffer console when the firmware gave us a linear
/// framebuffer, so that the portable console layer can chain it behind the
/// serial port.
pub fn init(boot_info: &BootInfo) -> Option<&'static fb::FramebufferConsole> {
    cpu::init();

    // SAFETY: the framebuffer belongs to us, nobody else touches it.
    let console = unsafe { fb::FramebufferConsole::new(&boot_info.framebuffer) };

    // The console lives for the rest of the kernel's life; leaking it into a
    // static slot is exactly what we want here.
    if let Some(console) = console {
        // SAFETY: single threaded init.
        unsafe {
            FB_CONSOLE = Some(console);

            // The mouse needs to know how big the screen is so the cursor
            // cannot leave it, and it has to be initialised before interrupts
            // are unmasked or the first packets are lost.
            let width = boot_info.framebuffer.width;
            let height = boot_info.framebuffer.height;
            let found = cpu::mouse::init(width, height);
            if found {
                kosmos_log::kdebug!("[boot] PS/2 mouse present, {}x{}", width, height);
            } else {
                kosmos_log::kdebug!("[boot] no PS/2 mouse");
            }
            cpu::pic::unmask(12);

            return (*core::ptr::addr_of!(FB_CONSOLE)).as_ref();
        }
    }
    None
}

/// The pointer: position and buttons.
pub fn pointer() -> cpu::mouse::PointerState {
    cpu::mouse::take_pointer()
}

/// The framebuffer console, once it exists.
pub fn console() -> Option<&'static fb::FramebufferConsole> {
    // SAFETY: written once during boot, read afterwards.
    unsafe { (*core::ptr::addr_of!(FB_CONSOLE)).as_ref() }
}

/// Install the system call handler.
///
/// The architecture crate owns the trap, the portable kernel owns the policy:
/// this is the one line that connects them.
pub fn install_syscall_handler(handler: fn(&mut cpu::idt::InterruptFrame)) {
    cpu::syscall::install(handler);
}

/// Enable interrupts and return the frequency of the system timer.
pub fn start_interrupts() {
    // SAFETY: the IDT is loaded and every unmasked line has a handler.
    unsafe { cpu::enable_interrupts() };
}

/// Number of timer ticks since boot.
pub fn ticks() -> u64 {
    cpu::idt::TICKS.load(core::sync::atomic::Ordering::Relaxed)
}
