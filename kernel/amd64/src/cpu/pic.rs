//! 8259A programmable interrupt controller.

use kosmos_port_io::{inb, outb};

const PIC1_COMMAND: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_COMMAND: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;

/// Vector the master PIC starts at after remapping.
pub const IRQ_BASE: u8 = 32;

/// Remap the PIC so that IRQ0..15 become vectors 32..47, away from the CPU
/// exception vectors, and mask everything except the timer and the keyboard.
pub fn remap() {
    // SAFETY: the PIC is at the standard ports on every PC.
    unsafe {
        // Start the initialisation sequence in cascade mode.
        outb(PIC1_COMMAND, 0x11);
        outb(PIC2_COMMAND, 0x11);

        outb(PIC1_DATA, IRQ_BASE);
        outb(PIC2_DATA, IRQ_BASE + 8);

        // Master has a slave on line 2, slave is cascaded into line 2.
        outb(PIC1_DATA, 0x04);
        outb(PIC2_DATA, 0x02);

        outb(PIC1_DATA, 0x01); // 8086 mode
        outb(PIC2_DATA, 0x01);

        // Mask everything but IRQ0 (timer) and IRQ1 (keyboard).
        outb(PIC1_DATA, 0xFC);
        outb(PIC2_DATA, 0xFF);
    }
}

/// Allow an IRQ line to reach the CPU.
///
/// # Safety
/// The vector must have a handler installed in the IDT.
pub unsafe fn unmask(irq: u8) {
    let (port, bit) = if irq < 8 { (PIC1_DATA, irq) } else { (PIC2_DATA, irq - 8) };
    let value = inb(port) & !(1 << bit);
    outb(port, value);
    if irq >= 8 {
        // Make sure the cascade line is open as well.
        outb(PIC1_DATA, inb(PIC1_DATA) & !(1 << 2));
    }
}

/// Signal the end of an interrupt.
pub fn end_of_interrupt(irq: u8) {
    // SAFETY: the PIC is at the standard ports.
    unsafe {
        if irq >= 8 {
            outb(PIC2_COMMAND, 0x20);
        }
        outb(PIC1_COMMAND, 0x20);
    }
}
