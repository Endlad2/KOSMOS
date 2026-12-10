//! System call entry.
//!
//! User code enters the kernel with `int 0x80`, the one interrupt gate that is
//! reachable from ring 3.  The CPU switches to the kernel stack recorded in the
//! task state segment, the common interrupt stub saves the register state, and
//! this module forwards that frame to whichever handler the kernel installed.
//!
//! The split is deliberate: the *mechanism* lives here, with the rest of the
//! architecture specific code, while the *policy* - which system calls exist and
//! what they do - lives in the portable kernel.  The platform crate therefore
//! knows nothing about processes, file descriptors or the Win32 subsystem.

use core::sync::atomic::{AtomicUsize, Ordering};

use super::idt::{FxState, InterruptFrame};

/// Interrupt vector used for system calls.
pub const VECTOR: u64 = 0x80;

/// Signature of the handler the kernel installs.
pub type Handler = fn(&mut InterruptFrame, &mut FxState);

/// The installed handler, or zero when none has been installed yet.
static HANDLER: AtomicUsize = AtomicUsize::new(0);

/// Install the system call handler.
pub fn install(handler: Handler) {
    HANDLER.store(handler as usize, Ordering::Release);
}

/// Called from the interrupt dispatcher for [`VECTOR`].
pub fn dispatch(frame: &mut InterruptFrame, fx: &mut FxState) {
    let address = HANDLER.load(Ordering::Acquire);
    if address == 0 {
        // No handler yet: refuse the call rather than running wild.
        frame.rax = (-1i64) as u64;
        return;
    }
    // SAFETY: the address was stored by `install` from a function item of the
    // declared type.
    let handler: Handler = unsafe { core::mem::transmute(address) };
    handler(frame, fx);
}
