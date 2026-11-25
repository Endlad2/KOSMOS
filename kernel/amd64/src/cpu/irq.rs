//! Interrupt request handlers.

use core::cell::UnsafeCell;

use kosmos_log::kdebug;
use kosmos_port_io::inb;

/// Scan code set 1 -> ASCII, US layout, unshifted.
const SCANCODE_MAP: [u8; 128] = {
    let mut map = [0u8; 128];
    map[0x01] = 0x1B; // escape
    map[0x02] = b'1';
    map[0x03] = b'2';
    map[0x04] = b'3';
    map[0x05] = b'4';
    map[0x06] = b'5';
    map[0x07] = b'6';
    map[0x08] = b'7';
    map[0x09] = b'8';
    map[0x0A] = b'9';
    map[0x0B] = b'0';
    map[0x0C] = b'-';
    map[0x0D] = b'=';
    map[0x0E] = 0x08; // backspace
    map[0x0F] = b'\t';
    map[0x10] = b'q';
    map[0x11] = b'w';
    map[0x12] = b'e';
    map[0x13] = b'r';
    map[0x14] = b't';
    map[0x15] = b'y';
    map[0x16] = b'u';
    map[0x17] = b'i';
    map[0x18] = b'o';
    map[0x19] = b'p';
    map[0x1A] = b'[';
    map[0x1B] = b']';
    map[0x1C] = b'\n';
    map[0x1E] = b'a';
    map[0x1F] = b's';
    map[0x20] = b'd';
    map[0x21] = b'f';
    map[0x22] = b'g';
    map[0x23] = b'h';
    map[0x24] = b'j';
    map[0x25] = b'k';
    map[0x26] = b'l';
    map[0x27] = b';';
    map[0x28] = b'\'';
    map[0x29] = b'`';
    map[0x2B] = b'\\';
    map[0x2C] = b'z';
    map[0x2D] = b'x';
    map[0x2E] = b'c';
    map[0x2F] = b'v';
    map[0x30] = b'b';
    map[0x31] = b'n';
    map[0x32] = b'm';
    map[0x33] = b',';
    map[0x34] = b'.';
    map[0x35] = b'/';
    map[0x39] = b' ';
    map
};

/// Capacity of the keyboard ring buffer.
const KEY_BUFFER_LEN: usize = 256;

/// Shared state between the keyboard interrupt and the console reader.
struct KeyboardState {
    buffer: [u8; KEY_BUFFER_LEN],
    head: usize,
    tail: usize,
}

/// Wrapper that makes the keyboard state usable in a `static`.
struct Keyboard(UnsafeCell<KeyboardState>);

/// SAFETY: `head` is only written by the keyboard IRQ, `tail` only by the
/// reader, and both are plain integers, so there is no data race on the buffer
/// contents themselves (the IRQ fills a slot before publishing it through
/// `head`).
unsafe impl Sync for Keyboard {}

static KEYBOARD: Keyboard =
    Keyboard(UnsafeCell::new(KeyboardState { buffer: [0; KEY_BUFFER_LEN], head: 0, tail: 0 }));

/// Handle one IRQ.
pub fn handle(irq: u8) {
    match irq {
        0 => {}
        1 => keyboard(),
        _ => kdebug!("unhandled IRQ {irq}"),
    }
}

fn keyboard() {
    // SAFETY: the 8042 data port is at 0x60 and only IRQ1 reads it here.
    let scancode = unsafe { inb(0x60) };
    if scancode & 0x80 != 0 {
        return; // key release
    }
    let ch = SCANCODE_MAP[(scancode & 0x7F) as usize];
    if ch == 0 {
        return;
    }
    // Echo printable characters and newlines: the console has no line
    // discipline of its own yet, and a user typing into a program needs to see
    // what they typed.
    if ch >= 0x20 || ch == b'\n' {
        let text = [ch];
        kosmos_log::write_bytes(&text);
    }

    // SAFETY: single producer (this IRQ) and single consumer (the console).
    unsafe {
        let state = &mut *KEYBOARD.0.get();
        let next = (state.head + 1) % KEY_BUFFER_LEN;
        if next != state.tail {
            state.buffer[state.head] = ch;
            state.head = next;
        }
    }
}

/// Pop one character from the keyboard buffer.
pub fn read_char() -> Option<u8> {
    // SAFETY: see `keyboard`.
    unsafe {
        let state = &mut *KEYBOARD.0.get();
        if state.tail == state.head {
            return None;
        }
        let ch = state.buffer[state.tail];
        state.tail = (state.tail + 1) % KEY_BUFFER_LEN;
        Some(ch)
    }
}
