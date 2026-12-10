//! US keyboard layout and the state accompanying delivered keyboard messages.
#![allow(non_snake_case)]
use crate::{base_api::valid, host::KeyEvent, module::with_host, types::*};

const US: usize = 0x04090409;
const PUNCT: &[(u32, u8, u8, u8)] = &[
    (0xba, b';', b':', 0x27),
    (0xbb, b'=', b'+', 0x0d),
    (0xbc, b',', b'<', 0x33),
    (0xbd, b'-', b'_', 0x0c),
    (0xbe, b'.', b'>', 0x34),
    (0xbf, b'/', b'?', 0x35),
    (0xc0, b'`', b'~', 0x29),
    (0xdb, b'[', b'{', 0x1a),
    (0xdc, b'\\', b'|', 0x2b),
    (0xdd, b']', b'}', 0x1b),
    (0xde, b'\'', b'"', 0x28),
];
const LETTER_SCANS: &[u8; 26] = &[
    0x1e, 0x30, 0x2e, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19,
    0x10, 0x13, 0x1f, 0x14, 0x16, 0x2f, 0x11, 0x2d, 0x15, 0x2c,
];
const DIGIT_SCANS: &[u8; 10] = &[11, 2, 3, 4, 5, 6, 7, 8, 9, 10];
const SHIFT_DIGITS: &[u8; 10] = b")!@#$%^&*(";
static mut KEY_STATE: [u8; 256] = [0; 256];
static mut WAS_PRESSED: [bool; 256] = [false; 256];

pub(crate) fn virtual_key(ch: u8) -> (u32, bool) {
    match ch {
        b'\n' | b'\r' => (13, false),
        b'\t' | 8 | 27 | 32 => (ch as u32, false),
        b'0'..=b'9' => (ch as u32, false),
        b'a'..=b'z' | b'A'..=b'Z' => (u32::from(ch.to_ascii_uppercase()), ch.is_ascii_uppercase()),
        1..=26 => (u32::from(ch + 64), false),
        _ => {
            if let Some(i) = SHIFT_DIGITS.iter().position(|&b| b == ch) {
                return (48 + i as u32, true);
            }
            PUNCT
                .iter()
                .find(|p| p.1 == ch || p.2 == ch)
                .map_or((0, false), |p| (p.0, p.2 == ch))
        }
    }
}

pub(crate) fn publish(event: KeyEvent, vk: u32, shift: bool) {
    let state = unsafe { &mut *core::ptr::addr_of_mut!(KEY_STATE) };
    state.fill(0);
    if vk == 0 {
        return;
    }
    state[vk as usize] = 128;
    state[16] = u8::from(event.shift || shift) << 7;
    state[17] = u8::from(event.control) << 7;
    state[18] = u8::from(event.alt) << 7;
    unsafe {
        (*core::ptr::addr_of_mut!(WAS_PRESSED))[vk as usize] = true;
    }
}
pub extern "win64" fn GetKeyboardLayout(_thread: u32) -> usize {
    US
}
pub extern "win64" fn GetKeyboardState(out: *mut u8) -> BOOL {
    if !with_host(|h| h.user_buffer(out as usize, 256)) {
        return FALSE;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(core::ptr::addr_of!(KEY_STATE).cast::<u8>(), out, 256)
    };
    TRUE
}
pub extern "win64" fn GetAsyncKeyState(key: i32) -> i16 {
    if !(0..256).contains(&key) {
        return 0;
    }
    let i = key as usize;
    unsafe {
        let pressed = core::mem::replace(&mut (*core::ptr::addr_of_mut!(WAS_PRESSED))[i], false);
        (i16::from((*core::ptr::addr_of!(KEY_STATE))[i] >> 7) << 15) | i16::from(pressed)
    }
}
fn scan(vk: u32) -> u32 {
    match vk {
        65..=90 => LETTER_SCANS[(vk - 65) as usize] as u32,
        48..=57 => DIGIT_SCANS[(vk - 48) as usize] as u32,
        13 => 28,
        8 => 14,
        9 => 15,
        27 => 1,
        32 => 57,
        16 => 42,
        17 => 29,
        18 => 56,
        _ => PUNCT
            .iter()
            .find(|p| p.0 == vk)
            .map_or(0, |p| u32::from(p.3)),
    }
}
fn ascii(vk: u32, shift: bool, ctrl: bool) -> u8 {
    match vk {
        65..=90 if ctrl => (vk - 64) as u8,
        65..=90 if shift => vk as u8,
        65..=90 => (vk + 32) as u8,
        48..=57 if shift => SHIFT_DIGITS[(vk - 48) as usize],
        48..=57 | 8 | 9 | 13 | 27 | 32 => vk as u8,
        96..=105 => (vk - 96 + 48) as u8,
        106 => b'*',
        107 => b'+',
        109 => b'-',
        110 => b'.',
        111 => b'/',
        _ => PUNCT
            .iter()
            .find(|p| p.0 == vk)
            .map_or(0, |p| if shift { p.2 } else { p.1 }),
    }
}
pub extern "win64" fn MapVirtualKeyExW(code: u32, kind: u32, layout: usize) -> u32 {
    if layout != 0 && layout != US {
        return 0;
    }
    match kind {
        0 | 4 => scan(code),
        1 | 3 if code != 0 => (1..=255).find(|&vk| scan(vk) == code).unwrap_or(0),
        2 => u32::from(ascii(code, false, false).to_ascii_uppercase()),
        _ => 0,
    }
}
pub extern "win64" fn ToAsciiEx(
    vk: u32,
    scan_code: u32,
    keys: *const u8,
    out: *mut u16,
    _flags: u32,
    layout: usize,
) -> i32 {
    if scan_code & 0x8000 != 0
        || !valid(out)
        || (layout != US && layout != 0)
        || !with_host(|h| h.user_buffer(keys as usize, 256))
    {
        return 0;
    }
    let (shift, ctrl) = unsafe { (*keys.add(16) & 128 != 0, *keys.add(17) & 128 != 0) };
    let letter = ascii(vk, shift, ctrl);
    if letter == 0 {
        return 0;
    }
    unsafe { out.write_unaligned(u16::from(letter)) };
    1
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shifted_digits_and_punctuation_match_virtual_key_layout() {
        let (vk, shift) = virtual_key(b'*');
        assert_eq!(vk, b'8' as u32);
        assert_eq!(ascii(vk, shift, false), b'*');
        assert_eq!(scan(vk), 9);
        let (vk, shift) = virtual_key(b'=');
        assert_eq!(ascii(vk, shift, false), b'=');
        assert_eq!(ascii(b'C' as u32, false, true), 3);
    }
}
