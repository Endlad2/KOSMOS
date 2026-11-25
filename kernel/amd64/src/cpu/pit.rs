//! 8253/8254 programmable interval timer.

use kosmos_port_io::outb;

const PIT_CHANNEL0: u16 = 0x40;
const PIT_COMMAND: u16 = 0x43;
/// Frequency of the PIT input clock in Hz.
const PIT_FREQUENCY: u32 = 1_193_182;

/// Program channel 0 in mode 3 (square wave) at `hz` interrupts per second.
///
/// Returns the frequency that was actually programmed, which is `hz` rounded
/// to what the 16 bit divisor can express.
pub fn init(hz: u32) -> u32 {
    let hz = hz.clamp(19, PIT_FREQUENCY);
    let divisor = (PIT_FREQUENCY / hz) as u16;
    // SAFETY: the PIT is at the standard ports.
    unsafe {
        outb(PIT_COMMAND, 0x36); // channel 0, lo/hi byte, mode 3, binary
        outb(PIT_CHANNEL0, divisor as u8);
        outb(PIT_CHANNEL0, (divisor >> 8) as u8);
    }
    PIT_FREQUENCY / u32::from(divisor)
}
