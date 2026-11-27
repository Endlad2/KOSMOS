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
    // The navigation keys have no character of their own, so they are given
    // the codes the rest of the system already uses for them: the same values a
    // Windows program sees in a `WM_KEYDOWN`, which is what lets a menu, a
    // window manager and a console agree without translating between them.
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
    map[0x1C] = b'\r'; // enter
    // Arrows, Home, End, Page Up and Page Down.
    map[0x47] = 0x24; // home
    map[0x48] = 0x26; // up
    map[0x49] = 0x21; // page up
    map[0x4B] = 0x25; // left
    map[0x4D] = 0x27; // right
    map[0x4F] = 0x23; // end
    map[0x50] = 0x28; // down
    map[0x51] = 0x22; // page down
    map[0x52] = 0x2D; // insert
    map[0x53] = 0x2E; // delete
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
/// One key press, with the modifiers that were held.
///
/// The character alone is not enough: Control and Alt produce no character of
/// their own, so a chord like Control-Escape has to be reported as the Escape
/// key *plus* the modifier, or the program on the other end cannot tell it from
/// a bare Escape.
#[derive(Clone, Copy, Default)]
pub struct KeyEvent {
    /// The character the key produces, already shifted.
    pub character: u8,
    /// Whether Control was held.
    pub control: bool,
    /// Whether Alt was held.
    pub alt: bool,
    /// Whether Shift was held.
    pub shift: bool,
}

struct KeyboardState {
    buffer: [KeyEvent; KEY_BUFFER_LEN],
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
    buffer: [KeyEvent { character: 0, control: false, alt: false, shift: false }; KEY_BUFFER_LEN],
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
        12 => mouse(),
        _ => kdebug!("unhandled IRQ {irq}"),
    }
}

/// Empty the controller's output buffer, dispatching each byte to the device
/// that produced it.
///
/// The 8042 has a single byte of output buffering.  If an interrupt is missed -
/// because it arrived while interrupts were disabled, or because the controller
/// raised the wrong line - that byte stays there and the controller refuses to
/// deliver anything else, so the pointer freezes.  Draining on a timer as well
/// as on the interrupt makes the driver immune to a missed edge, which is the
/// difference between a mouse that stutters and one that stops.
pub fn drain() {
    // A bounded loop: a stuck controller must not hang the caller.
    for _ in 0..64 {
        let status = super::mouse::status();
        if status & 0x01 == 0 {
            return;
        }
        // SAFETY: the status register said a byte is waiting.
        let byte = unsafe { inb(0x60) };
        if super::mouse::data_is_aux(status) {
            super::mouse::handle_byte(byte);
        } else {
            keyboard_byte(byte);
        }
    }
}

/// IRQ 12: one byte of a mouse packet.
fn mouse() {
    // The byte has to be read even if it is not wanted, or the controller stops
    // reporting.
    if !super::mouse::data_is_aux(super::mouse::status()) {
        return;
    }
    // SAFETY: the status said the auxiliary channel has data.
    let byte = unsafe { inb(0x60) };
    super::mouse::handle_byte(byte);
}

fn keyboard() {
    // The keyboard and the mouse share the data port; the status register says
    // which channel produced the byte.  Reading a mouse byte as a scancode would
    // type a random character, so it is checked rather than assumed.
    if super::mouse::data_is_aux(super::mouse::status()) {
        return;
    }
    // SAFETY: the 8042 data port is at 0x60 and only IRQ1 reads it here.
    let scancode = unsafe { inb(0x60) };
    keyboard_byte(scancode);
}

/// Process one keyboard scan code.
fn keyboard_byte(scancode: u8) {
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
    // means to a terminal.  Escape and the function keys keep their own code,
    // because a chord built from them is a command rather than a character.
    let ch = if state.control && ch.is_ascii_alphabetic() { ch & 0x1F } else { ch };

    // Echo printable characters and newlines: the console has no line
    // discipline of its own yet, and a user typing into a program needs to see
    // what they typed.
    if ch >= 0x20 || ch == b'\n' {
        let text = [ch];
        kosmos_log::write_bytes(&text);
    }

    let event = KeyEvent { character: ch, control: state.control, alt: state.alt, shift: state.shift };
    let next = (state.head + 1) % KEY_BUFFER_LEN;
    if next != state.tail {
        state.buffer[state.head] = event;
        state.head = next;
    }
}

/// Pop one character from the keyboard buffer.
pub fn read_char() -> Option<u8> {
    read_key().map(|event| event.character)
}

/// The next key press, with its modifiers.
pub fn read_key() -> Option<KeyEvent> {
    // SAFETY: see `keyboard`.
    unsafe {
        let state = &mut *KEYBOARD.0.get();
        if state.tail == state.head {
            return None;
        }
        let event = state.buffer[state.tail];
        state.tail = (state.tail + 1) % KEY_BUFFER_LEN;
        Some(event)
    }
}
