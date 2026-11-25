//! CPU level initialisation: descriptors, interrupts, timers.

pub mod gdt;
pub mod idt;
pub mod irq;
pub mod pic;
pub mod pit;

/// Bring the CPU into a state where the portable kernel code can run:
/// our own GDT, a working IDT, remapped PIC and a ticking timer.
///
/// Interrupts are left disabled; [`enable_interrupts`] turns them on once the
/// rest of the kernel is ready for them.
pub fn init() {
    gdt::init();
    idt::init();
    pic::remap();
    let hz = pit::init(TIMER_HZ);
    kosmos_log::kwrite_args(format_args!("[boot] timer at {hz} Hz\n"));
}

/// Frequency of the system timer in Hz.
pub const TIMER_HZ: u32 = 100;

/// Enable maskable interrupts on this CPU.
///
/// # Safety
/// The IDT must be loaded and every interrupt source must have a handler.
#[inline]
pub unsafe fn enable_interrupts() {
    core::arch::asm!("sti", options(nomem, nostack, preserves_flags));
}

/// Disable maskable interrupts on this CPU.
#[inline]
pub unsafe fn disable_interrupts() {
    core::arch::asm!("cli", options(nomem, nostack, preserves_flags));
}

/// Wait for the next interrupt.
#[inline]
pub fn halt() {
    // SAFETY: `hlt` in ring 0 is always allowed.
    unsafe { core::arch::asm!("hlt", options(nomem, nostack)) }
}

/// Stop this CPU for good.
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: see `halt`.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
