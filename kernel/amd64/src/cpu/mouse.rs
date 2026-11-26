//! The PS/2 mouse.
//!
//! The keyboard and the mouse share one controller - the 8042 - and one data
//! port.  The controller has two channels, and the second one is where the
//! mouse lives.  That is why this driver sits next to the keyboard driver rather
//! than in a crate of its own: they are two halves of one device, and the
//! initialisation sequence for one is entangled with the other.
//!
//! # What it does
//!
//! Reads three byte packets from IRQ 12 and keeps a running cursor position and
//! button state.  A program asks for the position through a system call; nothing
//! here knows what a window is.
//!
//! # The packet
//!
//! ```text
//! byte 0   flags:   bit 3 always set, bit 0 left, bit 1 right, bit 2 middle,
//!                   bits 6 and 7 the sign of the vertical and horizontal delta
//! byte 1   horizontal movement, as a signed 8 bit number
//! byte 2   vertical movement, as a signed 8 bit number, positive upwards
//! ```
//!
//! A byte with bit 3 clear in the first position means the packet is out of
//! step - usually because a byte was lost - so the driver resynchronises rather
//! than misreading it as movement.

use core::cell::UnsafeCell;

use kosmos_port_io::{inb, outb, io_wait};

/// The controller's status register.
const STATUS: u16 = 0x64;
/// The controller's command register.
const COMMAND: u16 = 0x64;
/// The controller's data port, which both channels share.
const DATA: u16 = 0x60;

/// Status bit: the output buffer holds a byte for the auxiliary channel.
const STATUS_AUX_DATA: u8 = 0x20;
/// Status bit: the output buffer is full.
const STATUS_OUTPUT_FULL: u8 = 0x01;
/// Status bit: the input buffer is full, so a write must wait.
const STATUS_INPUT_FULL: u8 = 0x02;

/// Controller command: enable the auxiliary (mouse) channel.
const COMMAND_ENABLE_AUX: u8 = 0xA8;
/// Controller command: write the next byte to the mouse.
const COMMAND_WRITE_AUX: u8 = 0xD4;
/// Controller command: read the configuration byte.
const COMMAND_READ_CONFIG: u8 = 0x20;
/// Controller command: write the configuration byte.
const COMMAND_WRITE_CONFIG: u8 = 0x60;

/// Configuration bit: the auxiliary interrupt is enabled.
const CONFIG_AUX_INTERRUPT: u8 = 0x02;
/// Configuration bit: the auxiliary clock is disabled.
const CONFIG_AUX_CLOCK_OFF: u8 = 0x20;

/// Mouse command: use the defaults.
const MOUSE_SET_DEFAULTS: u8 = 0xF6;
/// Mouse command: start reporting movement.
const MOUSE_ENABLE: u8 = 0xF4;

/// Screen bounds the cursor is kept inside.
///
/// The driver clamps to these rather than asking the video layer, because a
/// cursor that can leave the screen is a cursor the user loses.
static mut WIDTH: u32 = 640;
static mut HEIGHT: u32 = 480;

/// Where the pointer is and what its buttons are doing.
#[derive(Clone, Copy, Default)]
pub struct PointerState {
    /// Horizontal position, in pixels from the left.
    pub x: u32,
    /// Vertical position, in pixels from the top.
    pub y: u32,
    /// Left button held.
    pub left: bool,
    /// Right button held.
    pub right: bool,
    /// Middle button held.
    pub middle: bool,
    /// Whether the position has changed since it was last read.
    pub moved: bool,
    /// Whether a button has changed since it was last read.
    pub clicked: bool,
}

/// Shared state between the interrupt and the reader.
struct MouseState {
    pointer: PointerState,
    /// Bytes of the current packet received so far.
    packet: [u8; 3],
    /// How many bytes of the current packet are valid.
    received: usize,
    /// Whether the mouse was found at initialisation.
    present: bool,
}

/// Wrapper that makes the state usable in a `static`.
struct Mouse(UnsafeCell<MouseState>);

// SAFETY: the interrupt writes, the reader writes, and both run on one CPU with
// interrupts disabled for the reader's critical section.  The fields are plain
// integers and booleans, so there is no torn state to observe.
unsafe impl Sync for Mouse {}

static MOUSE: Mouse = Mouse(UnsafeCell::new(MouseState {
    pointer: PointerState { x: 0, y: 0, left: false, right: false, middle: false, moved: false, clicked: false },
    packet: [0; 3],
    received: 0,
    present: false,
}));

/// Wait until the controller will accept a byte.
fn wait_input_clear() -> bool {
    for _ in 0..100_000 {
        // SAFETY: the status port is read-only and always present, and the delay
        // is a write to an unused port the 8042 provides for exactly this.
        if unsafe { inb(STATUS) } & STATUS_INPUT_FULL == 0 {
            return true;
        }
        // SAFETY: see above.
        unsafe { io_wait() };
    }
    false
}

/// Wait until the controller has a byte to give.
fn wait_output_full() -> bool {
    for _ in 0..100_000 {
        // SAFETY: as above.
        if unsafe { inb(STATUS) } & STATUS_OUTPUT_FULL != 0 {
            return true;
        }
        // SAFETY: see above.
        unsafe { io_wait() };
    }
    false
}

/// Send a command to the controller.
fn controller_command(command: u8) -> bool {
    if !wait_input_clear() {
        return false;
    }
    // SAFETY: the command port takes one byte and the controller is ready.
    unsafe { outb(COMMAND, command) };
    true
}

/// Send a byte to the mouse, through the auxiliary channel.
fn mouse_write(value: u8) -> bool {
    if !controller_command(COMMAND_WRITE_AUX) {
        return false;
    }
    if !wait_input_clear() {
        return false;
    }
    // SAFETY: the controller is ready and the channel is selected.
    unsafe { outb(DATA, value) };
    true
}

/// Read one byte from the mouse, if it has one.
fn mouse_read() -> Option<u8> {
    if !wait_output_full() {
        return None;
    }
    // SAFETY: the output buffer is full, so reading it is valid.
    Some(unsafe { inb(DATA) })
}

/// Initialise the controller's second channel and start reporting.
///
/// Returns whether a mouse answered.  A machine without one is not an error:
/// the desktop simply has no pointer.
///
/// # Safety
/// Must be called once, during boot, before interrupts are unmasked.
pub unsafe fn init(width: u32, height: u32) -> bool {
    WIDTH = width;
    HEIGHT = height;

    // SAFETY: the ports belong to the 8042, which nothing else drives here.
    unsafe {
        // Let the controller talk to the auxiliary channel.
        if !controller_command(COMMAND_ENABLE_AUX) {
            return false;
        }

        // Read the configuration byte and enable the auxiliary interrupt.  The
        // clock bit has to be clear as well, or the mouse will not report.
        if !controller_command(COMMAND_READ_CONFIG) {
            return false;
        }
        let Some(mut config) = mouse_read() else {
            return false;
        };
        config |= CONFIG_AUX_INTERRUPT;
        config &= !CONFIG_AUX_CLOCK_OFF;
        if !controller_command(COMMAND_WRITE_CONFIG) {
            return false;
        }
        if !wait_input_clear() {
            return false;
        }
        outb(DATA, config);

        // Reset the mouse, then start reporting.
        if !mouse_write(MOUSE_SET_DEFAULTS) {
            return false;
        }
        // The mouse acknowledges each command; the acknowledgement has to be
        // consumed or it will be mistaken for the first byte of a packet.
        let _ = mouse_read();
        if !mouse_write(MOUSE_ENABLE) {
            return false;
        }
        let acknowledged = mouse_read() == Some(0xFA);

        let state = &mut *MOUSE.0.get();
        state.present = acknowledged;
        state.received = 0;
        state.pointer.x = width / 2;
        state.pointer.y = height / 2;
        acknowledged
    }
}

/// Handle one byte from the auxiliary channel.
///
/// Called from the interrupt handler, which has already established that the
/// byte belongs to the mouse rather than the keyboard.
pub fn handle_byte(byte: u8) {
    // SAFETY: single producer (this interrupt) and single consumer (the
    // reader), with interrupts disabled in the reader.
    let state = unsafe { &mut *MOUSE.0.get() };

    // The first byte of a packet always has bit 3 set.  Anything else means the
    // stream is out of step, so the packet is dropped and the search restarts.
    if state.received == 0 && byte & 0x08 == 0 {
        return;
    }

    state.packet[state.received] = byte;
    state.received += 1;
    if state.received < 3 {
        return;
    }
    state.received = 0;

    let flags = state.packet[0];

    // Movement is a *nine* bit two's complement number: the low eight bits are
    // in the packet and the ninth is bit 4 (horizontal) or bit 5 (vertical) of
    // the flags byte.  Reading the byte as a plain signed number is right for
    // movements in -255..255 and wrong beyond that, which is exactly the range
    // a large jump falls outside of.
    let mut dx = i32::from(state.packet[1]);
    let mut dy = i32::from(state.packet[2]);
    if flags & 0x10 != 0 {
        dx -= 256;
    }
    if flags & 0x20 != 0 {
        dy -= 256;
    }

    let left = flags & 0x01 != 0;
    let right = flags & 0x02 != 0;
    let middle = flags & 0x04 != 0;

    let pointer = &mut state.pointer;
    let previous_buttons = (pointer.left, pointer.right, pointer.middle);

    // Movement is reported as positive upwards; screen coordinates grow
    // downwards, so the vertical delta is subtracted.
    let new_x = pointer.x as i32 + dx;
    let new_y = pointer.y as i32 - dy;
    // SAFETY: the bounds are plain statics written once during boot.
    let width = unsafe { WIDTH } as i32;
    let height = unsafe { HEIGHT } as i32;
    let new_x = new_x.clamp(0, width.saturating_sub(1));
    let new_y = new_y.clamp(0, height.saturating_sub(1));

    if new_x != pointer.x as i32 || new_y != pointer.y as i32 {
        pointer.moved = true;
    }
    pointer.x = new_x as u32;
    pointer.y = new_y as u32;
    pointer.left = left;
    pointer.right = right;
    pointer.middle = middle;

    if previous_buttons != (left, right, middle) {
        pointer.clicked = true;
    }
}

/// Read and clear the pointer state.
///
/// The `moved` and `clicked` flags are cleared by reading, so a program that
/// polls sees each change exactly once.
pub fn take_pointer() -> PointerState {
    // SAFETY: the packet assembly is a state machine that must not be entered
    // twice, so everything that touches it - including the drain below - runs
    // with interrupts off.  Draining with them on was, for one debugging
    // session, the reason two packets in five vanished: a real interrupt landing
    // in the middle of a drained one left the assembly out of step, and the
    // resynchronisation then discarded the rest of the packet.
    unsafe {
        let was_enabled = kosmos_port_io::interrupts_disable();

        let state = &mut *MOUSE.0.get();
        let pointer = state.pointer;
        state.pointer.moved = false;
        state.pointer.clicked = false;
        kosmos_port_io::interrupts_restore(was_enabled);
        pointer
    }
}

/// The pointer position without clearing the flags.
pub fn position() -> (u32, u32) {
    // SAFETY: two integers read atomically enough for a position.
    unsafe {
        let state = &*MOUSE.0.get();
        (state.pointer.x, state.pointer.y)
    }
}

/// Whether a mouse answered during initialisation.
pub fn present() -> bool {
    // SAFETY: written once during boot.
    unsafe { (*MOUSE.0.get()).present }
}

/// Read the controller status, so the interrupt handler can tell which channel
/// produced a byte.
pub fn status() -> u8 {
    // SAFETY: the status port is read-only.
    unsafe { inb(STATUS) }
}

/// Whether the byte waiting in the output buffer came from the mouse.
pub fn data_is_aux(status: u8) -> bool {
    status & STATUS_AUX_DATA != 0
}
