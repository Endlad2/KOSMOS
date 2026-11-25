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
    static mut FB_CONSOLE: Option<fb::FramebufferConsole> = None;
    if let Some(console) = console {
        // SAFETY: single threaded init.
        unsafe {
            FB_CONSOLE = Some(console);
            return (*core::ptr::addr_of!(FB_CONSOLE)).as_ref();
        }
    }
    None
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
