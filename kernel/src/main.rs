//! Kernel entry point.
//!
//! The boot loader jumps to `_start` at the kernel link address
//! ([`KERNEL_LOAD_ADDR`]) with a pointer to the boot information in the first
//! argument register, a flat identity map of the first 4 GiB and a valid
//! stack.
//!
//! This file is architecture specific only in the way it switches stacks; the
//! real work happens in `kosmos_kernel::kmain`.

#![no_std]
#![no_main]

use core::panic::PanicInfo;

use kosmos_bootinfo::BootInfo;
use kosmos_log::kprintln;

/// Addresses of the two linker symbols that bracket the `.bss` section.
///
/// Published so the memory manager can reserve the whole image: the boot
/// protocol only reports the size of the flat binary on disk, and `.bss` is not
/// part of it, yet the kernel's variables and its stack live there.
///
/// They are read with a direct RIP-relative `lea` in inline assembly rather
/// than through an `extern static`.  An `extern static` is preemptible from
/// LLVM's point of view, so taking its address can go through the GOT; that is
/// harmless for a normal program but fatal here, because the very first thing
/// we do is zero the memory the GOT lives in.
///
/// # Safety
/// Only meaningful inside the kernel image.
pub unsafe fn bss_bounds() -> (u64, u64) {
    let start: u64;
    let end: u64;
    core::arch::asm!(
        "lea {start}, [rip + __bss_start]",
        "lea {end}, [rip + __bss_end]",
        start = out(reg) start,
        end = out(reg) end,
        options(nostack, nomem, preserves_flags),
    );
    (start, end)
}

/// Zero the `.bss` section: the flat binary we were loaded from does not carry
/// it.
unsafe fn zero_bss() {
    let (start, end) = bss_bounds();
    let mut p = start as *mut u64;
    let end = end as *mut u64;
    while p < end {
        core::ptr::write_volatile(p, 0);
        p = p.add(1);
    }
}

/// The kernel entry point.
///
/// The ABI is `sysv64`, not `C`: the boot loader may be compiled for
/// `x86_64-unknown-uefi`, whose `extern "C"` is the Windows x64 convention,
/// and the boot information pointer has to land in the same register either
/// way.
///
/// # Safety
/// Called by the boot loader exactly once, with a valid boot information
/// pointer.
#[no_mangle]
#[link_section = ".text._start"]
pub unsafe extern "sysv64" fn _start(boot_info: *const BootInfo) -> ! {
    // Enable the FPU and SSE before any Rust code runs: the compiler emits
    // SSE2 instructions for memcpy/memset, and those fault with #UD while
    // CR0.EM is set or CR4.OSFXSR is clear.  The BIOS path already did this in
    // its assembly stage, but the UEFI path cannot rely on the firmware
    // leaving the registers in a known state.
    core::arch::asm!(
        "mov {tmp}, cr0",
        "and {tmp}, {clear_em}",
        "or {tmp}, 2",
        "mov cr0, {tmp}",
        "mov {tmp}, cr4",
        "or {tmp}, {sse}",
        "mov cr4, {tmp}",
        tmp = out(reg) _,
        clear_em = in(reg) !4u64,
        sse = in(reg) 0x600u64,
        options(nostack),
    );

    zero_bss();
    // Record the image extent *after* zeroing: the variable it lands in lives
    // in `.bss` like everything else.
    kosmos_kernel::set_image_end(bss_bounds().1);

    // Move to our own stack before running any Rust code that might use a lot
    // of it.  The boot loader's stack is fine, but it is small and about to be
    // reused by the memory manager.
    // The stack lives at the very end of `.bss`, so it is zeroed by
    // `zero_bss` and 16 byte aligned by the linker script.
    let stack_top = bss_bounds().1 & !0xF;
    core::arch::asm!(
        "mov rsp, {stack}",
        "xor rbp, rbp",
        stack = in(reg) stack_top,
        options(nomem, nostack),
    );

    // Validation happens in `kmain`, *after* the console is up: if the boot
    // information is broken, we want to be told why, not just halt.
    let info: &'static BootInfo = &*boot_info;
    kosmos_kernel::kmain(info)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!();
    kprintln!("*** KERNEL PANIC ***");
    kprintln!("{info}");
    loop {
        // SAFETY: halting a CPU in ring 0 is always fine.
        unsafe { core::arch::asm!("cli; hlt", options(nomem, nostack)) }
    }
}
