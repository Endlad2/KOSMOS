//! Interrupt request handlers.

use core::cell::UnsafeCell;

use kosmos_log::kdebug;
use kosmos_port_io::inb;

/// Scan code set 1 -> ASCII, US layout, unshifted.
///
/// Scan code set 1 is what a PC keyboard sends after the firmware has left it in
/// its default mode: one byte per key, with bit 7 set on release.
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

/// The same keys with shift held.
///
/// A separate table rather than arithmetic: `shift-2` is `@` and `shift-6` is
/// `^` on a US keyboard, which no formula produces, and the layout is a fact
/// about the hardware rather than something to compute.
const SHIFTED_MAP: [u8; 128] = {
    let mut map = [0u8; 128];
    map[0x02] = b'!';
    map[0x03] = b'@';
    map[0x04] = b'#';
    map[0x05] = b'$';
    map[0x06] = b'%';
    map[0x07] = b'^';
    map[0x08] = b'&';
    map[0x09] = b'*';
    map[0x0A] = b'(';
    map[0x0B] = b')';
    map[0x0C] = b'_';
    map[0x0D] = b'+';
    map[0x10] = b'Q';
    map[0x11] = b'W';
    map[0x12] = b'E';
    map[0x13] = b'R';
    map[0x14] = b'T';
    map[0x15] = b'Y';
    map[0x16] = b'U';
    map[0x17] = b'I';
    map[0x18] = b'O';
    map[0x19] = b'P';
    map[0x1A] = b'{';
    map[0x1B] = b'}';
    map[0x1E] = b'A';
    map[0x1F] = b'S';
    map[0x20] = b'D';
    map[0x21] = b'F';
    map[0x22] = b'G';
    map[0x23] = b'H';
    map[0x24] = b'J';
    map[0x25] = b'K';
    map[0x26] = b'L';
    map[0x27] = b':';
    map[0x28] = b'"';
    map[0x29] = b'~';
    map[0x2B] = b'|';
    map[0x2C] = b'Z';
    map[0x2D] = b'X';
    map[0x2E] = b'C';
    map[0x2F] = b'V';
    map[0x30] = b'B';
    map[0x31] = b'N';
    map[0x32] = b'M';
    map[0x33] = b'<';
    map[0x34] = b'>';
    map[0x35] = b'?';
    map[0x39] = b' ';
    map
};

/// Scan code of the left shift key.
const LEFT_SHIFT: u8 = 0x2A;
/// Scan code of the right shift key.
const RIGHT_SHIFT: u8 = 0x36;
/// Scan code of caps lock.
const CAPS_LOCK: u8 = 0x3A;
/// Scan code of the left control key.
const LEFT_CONTROL: u8 = 0x1D;
/// Scan code of the left alt key.
const LEFT_ALT: u8 = 0x38;

/// Capacity of the keyboard ring buffer.
const KEY_BUFFER_LEN: usize = 256;

/// Shared state between the keyboard interrupt and the console reader.
struct KeyboardState {
    buffer: [u8; KEY_BUFFER_LEN],
    head: usize,
    tail: usize,
    /// Modifier state, maintained by the interrupt.
    shift: bool,
    caps: bool,
    control: bool,
    alt: bool,
}

/// Wrapper that makes the keyboard state usable in a `static`.
struct Keyboard(UnsafeCell<KeyboardState>);

/// SAFETY: `head` is only written by the keyboard IRQ, `tail` only by the
/// reader, and both are plain integers, so there is no data race on the buffer
/// contents themselves (the IRQ fills a slot before publishing it through
/// `head`).
unsafe impl Sync for Keyboard {}

static KEYBOARD: Keyboard = Keyboard(UnsafeCell::new(KeyboardState {
    buffer: [0; KEY_BUFFER_LEN],
    head: 0,
    tail: 0,
    shift: false,
    caps: false,
    control: false,
    alt: false,
}));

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

    // SAFETY: single producer (this IRQ) and single consumer (the console).
    let state = unsafe { &mut *KEYBOARD.0.get() };

    let pressed = scancode & 0x80 == 0;
    let code = scancode & 0x7F;

    // Modifiers change the meaning of every other key, so they are tracked
    // before the key itself is translated.
    match code {
        LEFT_SHIFT | RIGHT_SHIFT => {
            state.shift = pressed;
            return;
        }
        CAPS_LOCK => {
            if pressed {
                state.caps = !state.caps;
            }
            return;
        }
        LEFT_CONTROL => {
            state.control = pressed;
            return;
        }
        LEFT_ALT => {
            state.alt = pressed;
            return;
        }
        _ => {}
    }

    if !pressed {
        return;
    }

    // Shift XOR caps lock, which is how a keyboard behaves: shift inverts the
    // lock rather than overriding it.
    let shifted = state.shift ^ state.caps;
    let ch = if shifted { SHIFTED_MAP[code as usize] } else { SCANCODE_MAP[code as usize] };
    if ch == 0 {
        return;
    }

    // Control turns a letter into its control code, which is what `Ctrl-C`
    // means to a terminal.
    let ch = if state.control && ch.is_ascii_alphabetic() { ch & 0x1F } else { ch };

    // Echo printable characters and newlines: the console has no line
    // discipline of its own yet, and a user typing into a program needs to see
    // what they typed.
    if ch >= 0x20 || ch == b'\n' {
        let text = [ch];
        kosmos_log::write_bytes(&text);
    }

    let next = (state.head + 1) % KEY_BUFFER_LEN;
    if next != state.tail {
        state.buffer[state.head] = ch;
        state.head = next;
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
