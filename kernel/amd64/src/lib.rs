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

/// Install what runs when the CPU faults.
pub fn install_crash_handler(handler: fn(&str, &str) -> !) {
    cpu::install_crash_handler(handler);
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

/// The frequency the time stamp counter is assumed to run at.
///
/// Not measured: the kernel has no way to calibrate it before the timer exists,
/// and a few percent either way is invisible in an animation.  Three gigahertz
/// is a safe middle for the hardware this runs on, and being wrong only makes
/// the boot screen slightly faster or slower than intended - it never makes it
/// hang.
const TSC_HZ: u64 = 3_000_000_000;

/// Read the time stamp counter.
fn rdtsc() -> u64 {
    let low: u32;
    let high: u32;
    // SAFETY: reading the counter changes nothing and is allowed in ring 0.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") low,
            out("edx") high,
            options(nostack, preserves_flags)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

/// Wait for roughly this many milliseconds.
///
/// Spins on the time stamp counter.  Deliberately independent of interrupts:
/// the boot screen runs before they are enabled, and a delay that waits for an
/// interrupt which will never arrive is a hang.  Halting with interrupts off was
/// exactly that - the boot screen froze on its first frame and stayed frozen.
///
/// The trade is that this keeps the CPU busy.  It is used only for the boot
/// animation, which lasts about a second; everything after that can sleep on the
/// timer, because by then interrupts are on.
pub fn delay_millis(millis: u32) {
    let ticks = (u64::from(millis) * TSC_HZ) / 1000;
    let start = rdtsc();
    while rdtsc().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}
