//! 16550 UART driver, COM1 only.
//!
//! Serial output is the one channel that works identically on every machine
//! and in every emulator, so it is brought up before anything else.

#![no_std]

use core::fmt;

use kosmos_log::Console;

use kosmos_port_io::{inb, outb};

const COM1: u16 = 0x3F8;

/// Serial port writer.
pub struct Serial {
    base: u16,
}

impl Serial {
    /// Bring up COM1 at 115200 8N1 and return the console.
    ///
    /// # Safety
    /// Must only be called once, from a single threaded context.
    pub unsafe fn init() -> Serial {
        let base = COM1;
        outb(base + 1, 0x00); // disable interrupts
        outb(base + 3, 0x80); // enable DLAB
        outb(base + 0, 0x01); // divisor low  (115200 baud)
        outb(base + 1, 0x00); // divisor high
        outb(base + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(base + 2, 0xC7); // enable and clear FIFOs, 14 byte threshold
        outb(base + 4, 0x0B); // IRQs enabled, RTS/DSR set
        Serial { base }
    }

    fn tx_empty(&self) -> bool {
        // SAFETY: COM1 is ours.
        unsafe { inb(self.base + 5) & 0x20 != 0 }
    }

    fn write_byte(&self, byte: u8) {
        // Wait for the transmitter, but do not hang forever on machines where
        // the port does not exist: after a bounded number of spins give up.
        for _ in 0..100_000 {
            if self.tx_empty() {
                // SAFETY: COM1 is ours.
                unsafe { outb(self.base, byte) };
                return;
            }
        }
    }
}

impl Console for Serial {
    fn write_bytes(&self, bytes: &[u8]) {
        for &byte in bytes {
            if byte == b'\n' {
                self.write_byte(b'\r');
            }
            self.write_byte(byte);
        }
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.write_bytes(s.as_bytes());
        Ok(())
    }
}
