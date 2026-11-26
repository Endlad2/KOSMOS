//! CPU level initialisation: descriptors, interrupts, timers.

pub mod gdt;
pub mod idt;
pub mod irq;
pub mod mouse;
pub mod pic;
pub mod pit;
pub mod syscall;
pub mod usermode;
pub mod win64;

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
///
/// Note the absence of `options(nomem)`: enabling interrupts lets a handler run
/// at any point after this instruction, and that handler may change any memory.
/// Telling the compiler otherwise lets it hoist loads out of a polling loop,
/// which turns "wait for a key" into an infinite loop.
#[inline]
pub unsafe fn enable_interrupts() {
    core::arch::asm!("sti", options(nostack, preserves_flags));
}

/// Disable maskable interrupts on this CPU.
#[inline]
pub unsafe fn disable_interrupts() {
    core::arch::asm!("cli", options(nostack, preserves_flags));
}

/// Wait for the next interrupt.
///
/// See [`enable_interrupts`] for why this is not `nomem`.
#[inline]
pub fn halt() {
    // SAFETY: `hlt` in ring 0 is always allowed.
    unsafe { core::arch::asm!("hlt", options(nostack)) }
}

/// Stop this CPU for good.
pub fn halt_forever() -> ! {
    loop {
        // SAFETY: see `halt`.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
