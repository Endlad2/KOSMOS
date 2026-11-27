//! CPU level initialisation: descriptors, interrupts, timers.

pub mod gdt;
pub mod idt;
pub mod irq;
pub mod mouse;
pub mod pic;
pub mod pit;
pub mod syscall;
pub mod thread;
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

/// What to do when the CPU faults.
///
/// A function pointer rather than a direct call, because the crash screen lives
/// in the portable kernel and this crate cannot depend on it: the dependency
/// runs the other way.  The kernel installs the handler during boot.
type CrashHandler = fn(&str, &str) -> !;

static CRASH_HANDLER: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Install the handler a CPU exception ends in.
pub fn install_crash_handler(handler: CrashHandler) {
    CRASH_HANDLER.store(handler as usize, core::sync::atomic::Ordering::Relaxed);
}

/// Stop the machine and show why.
///
/// Falls back to a halt when no handler has been installed yet, which is the
/// case for a fault during the earliest part of boot - before there is anything
/// to draw with, there is nothing better to do than stop.
pub fn crash(stop_code: &str, detail: &str) -> ! {
    let address = CRASH_HANDLER.load(core::sync::atomic::Ordering::Relaxed);
    if address != 0 {
        // SAFETY: the value was stored by `install_crash_handler` from a
        // function of exactly this type.
        let handler: CrashHandler = unsafe { core::mem::transmute(address) };
        handler(stop_code, detail)
    }
    halt_forever()
}

/// The stop code a CPU exception reports.
///
/// The names are the ones a Windows crash screen uses, because they are what a
/// user will find when they search, and what a support person will recognise.
pub fn exception_stop_code(vector: u64) -> &'static str {
    match vector {
        0 => "EXCEPTION_DIVIDED_BY_ZERO",
        1 => "EXCEPTION_DEBUG",
        2 => "NMI_HARDWARE_FAILURE",
        3 => "BREAKPOINT",
        4 => "EXCEPTION_OVERFLOW",
        5 => "EXCEPTION_BOUND_CHECK",
        6 => "INVALID_OPCODE",
        7 => "KMODE_EXCEPTION_NOT_HANDLED",
        8 => "KERNEL_MODE_EXCEPTION_NOT_HANDLED",
        10 => "EXCEPTION_INVALID_TSS",
        11 => "EXCEPTION_SEGMENT_NOT_PRESENT",
        12 => "EXCEPTION_STACK_FAULT",
        13 => "KMODE_EXCEPTION_NOT_HANDLED",
        14 => "PAGE_FAULT_IN_NONPAGED_AREA",
        16 => "EXCEPTION_FLOAT_INVALID_OPERATION",
        17 => "EXCEPTION_ALIGNMENT_CHECK",
        18 => "MACHINE_CHECK_EXCEPTION",
        19 => "EXCEPTION_SIMD_INVALID_OPERATION",
        28 => "KERNEL_SECURITY_CHECK_FAILURE",
        29 => "KERNEL_SECURITY_CHECK_FAILURE",
        _ => "UNEXPECTED_KERNEL_MODE_TRAP",
    }
}
