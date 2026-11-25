//! x86 port I/O helpers.
//!
//! This crate is the only place in KOSMOS that knows about the `in`/`out`
//! instructions, so porting the rest of the tree to another architecture means
//! providing an equivalent crate with the same interface.
//!
//! Deliberately hand written instead of pulling in a crate: the boot path must
//! not depend on anything that needs the standard library, and these are four
//! instructions.

#![no_std]

use core::arch::asm;

/// Read a byte from `port`.
///
/// # Safety
/// The caller must know the port exists and has no side effects it cannot
/// tolerate.
#[inline]
pub unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    asm!("in al, dx", in("dx") port, out("al") value, options(nomem, nostack, preserves_flags));
    value
}

/// Write a byte to `port`.
///
/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn outb(port: u16, value: u8) {
    asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
}

/// Read a 16 bit word from `port`.
///
/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn inw(port: u16) -> u16 {
    let value: u16;
    asm!("in ax, dx", in("dx") port, out("ax") value, options(nomem, nostack, preserves_flags));
    value
}

/// Write a 16 bit word to `port`.
///
/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn outw(port: u16, value: u16) {
    asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack, preserves_flags));
}

/// Read a 32 bit dword from `port`.
///
/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn inl(port: u16) -> u32 {
    let value: u32;
    asm!("in eax, dx", in("dx") port, out("eax") value, options(nomem, nostack, preserves_flags));
    value
}

/// Write a 32 bit dword to `port`.
///
/// # Safety
/// See [`inb`].
#[inline]
pub unsafe fn outl(port: u16, value: u32) {
    asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack, preserves_flags));
}

/// A small delay, used to give slow ISA devices time to react.
#[inline]
pub unsafe fn io_wait() {
    outb(0x80, 0);
}

/// Read `count` 16 bit words from `port` into `dst`.
///
/// Note the absence of `options(nomem)`: this instruction writes memory, and
/// telling the compiler otherwise lets it hoist loads of `dst` above the
/// transfer.
///
/// # Safety
/// `dst` must be valid for `count` writes.
#[inline]
pub unsafe fn insw(port: u16, dst: *mut u16, count: usize) {
    asm!("rep insw",
        in("dx") port,
        inout("rcx") count => _,
        inout("rdi") dst => _,
        options(nostack, preserves_flags));
}

/// Write `count` 16 bit words from `src` to `port`.
///
/// See [`insw`] for why `nomem` is not an option here.
///
/// # Safety
/// `src` must be valid for `count` reads.
#[inline]
pub unsafe fn outsw(port: u16, src: *const u16, count: usize) {
    asm!("rep outsw",
        in("dx") port,
        inout("rcx") count => _,
        inout("rsi") src => _,
        options(nostack, preserves_flags));
}

/// Disable interrupts on the current CPU and return the previous state.
#[inline]
pub fn interrupts_disable() -> bool {
    let flags: u64;
    // SAFETY: reading RFLAGS and clearing IF is always allowed in ring 0.
    unsafe {
        asm!("pushfq; pop {}", out(reg) flags, options(preserves_flags));
        asm!("cli", options(nostack, preserves_flags));
    }
    flags & (1 << 9) != 0
}

/// Restore the interrupt flag to a state captured by [`interrupts_disable`].
#[inline]
pub fn interrupts_restore(was_enabled: bool) {
    if was_enabled {
        // SAFETY: `sti` in ring 0 is fine, and the caller is restoring a state
        // it captured itself.
        unsafe { asm!("sti", options(nostack, preserves_flags)) };
    } else {
        // SAFETY: as above.
        unsafe { asm!("cli", options(nostack, preserves_flags)) };
    }
}

/// Halt the CPU until the next interrupt arrives.
///
/// Deliberately not `options(nomem)`: an interrupt handler may change any
/// memory, and the compiler has to know that.
#[inline]
pub fn halt() {
    // SAFETY: `hlt` in ring 0 is fine.
    unsafe { asm!("hlt", options(nostack)) }
}
