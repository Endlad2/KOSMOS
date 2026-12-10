//! `gdi32.dll`: drawing.
//!
//! A window that cannot be drawn on is a rectangle; the desktop needs text,
//! filled rectangles and lines.  This module implements the subset of the
//! Graphics Device Interface that a shell uses, with the same names, the same
//! argument order and the same colour convention as Windows.
//!
//! # The surface
//!
//! There is one screen.  A device context carries a *clip rectangle* - the
//! window being painted - and every primitive is clipped to it.  That is what
//! keeps a window from drawing over its neighbours without needing a per-window
//! backing store, which would cost a frame per window and buy nothing at this
//! size.
//!
//! # Colour
//!
//! A `COLORREF` is `0x00BBGGRR`: red in the low byte.  A framebuffer is usually
//! `0x00RRGGBB`.  The conversion lives in the host, so that exactly one place
//! knows which way round the bytes are.

use alloc::string::String;
use alloc::vec::Vec;

use crate::module::with_host;
use crate::types::*;

/// A rectangle in pixels.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RECT {
    /// Left edge.
    pub left: i32,
    /// Top edge.
    pub top: i32,
    /// Right edge, exclusive.
    pub right: i32,
    /// Bottom edge, exclusive.
    pub bottom: i32,
}

impl RECT {
    /// A rectangle from its edges.
    pub const fn new(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
        RECT { left, top, right, bottom }
    }

    /// Width in pixels.
    pub fn width(&self) -> i32 {
        self.right - self.left
    }

    /// Height in pixels.
    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }

    /// Whether the rectangle has no area.
    pub fn is_empty(&self) -> bool {
        self.right <= self.left || self.bottom <= self.top
    }

    /// Whether a point is inside.
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }

    /// The overlap of two rectangles.
    pub fn intersect(&self, other: &RECT) -> RECT {
        RECT {
            left: self.left.max(other.left),
            top: self.top.max(other.top),
            right: self.right.min(other.right),
            bottom: self.bottom.min(other.bottom),
        }
    }
}

/// How the background behind text is treated.
pub mod background {
    /// Paint the background with the current background colour.
    pub const OPAQUE: i32 = 2;
    /// Leave the background alone.
    pub const TRANSPARENT: i32 = 1;
}

/// A device context: where drawing goes and what it looks like.
#[derive(Clone)]
pub struct DeviceContext {
    /// Clip rectangle.
    pub clip: RECT,
    /// Text colour.
    pub text_colour: COLORREF,
    /// Background colour.
    pub background_colour: COLORREF,
    /// Background mode.
    pub background_mode: i32,
    /// Current pen colour, used by the line and frame primitives.
    pub pen_colour: COLORREF,
    /// Whether the context is in use.
    pub in_use: bool,
}

impl DeviceContext {
    const fn new() -> DeviceContext {
        DeviceContext {
            clip: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            text_colour: 0x00FF_FFFF,
            background_colour: 0,
            background_mode: background::OPAQUE,
            pen_colour: 0x00FF_FFFF,
            in_use: false,
        }
    }
}

/// The device contexts.
static mut CONTEXTS: Vec<DeviceContext> = Vec::new();

/// Handles start here, so a context is never mistaken for the standard handles.
const FIRST_CONTEXT: usize = 0x400;

/// Create a device context clipped to `clip`.
pub fn create_context(clip: RECT) -> HDC {
    // SAFETY: the subsystem is single threaded.
    let contexts = unsafe { &mut *core::ptr::addr_of_mut!(CONTEXTS) };
    let mut context = DeviceContext::new();
    context.clip = clip;
    context.in_use = true;

    for (index, slot) in contexts.iter_mut().enumerate() {
        if !slot.in_use {
            *slot = context;
            return (FIRST_CONTEXT + index * 4) as HDC;
        }
    }
    contexts.push(context);
    (FIRST_CONTEXT + (contexts.len() - 1) * 4) as HDC
}

/// Look up a device context.
fn context_mut(hdc: HDC) -> Option<&'static mut DeviceContext> {
    let value = hdc as usize;
    if value < FIRST_CONTEXT || (value - FIRST_CONTEXT) % 4 != 0 {
        return None;
    }
    let index = (value - FIRST_CONTEXT) / 4;
    // SAFETY: the subsystem is single threaded.
    let contexts = unsafe { &mut *core::ptr::addr_of_mut!(CONTEXTS) };
    let context = contexts.get_mut(index)?;
    if context.in_use {
        Some(context)
    } else {
        None
    }
}

/// Release a device context.
pub fn destroy_context(hdc: HDC) {
    if let Some(context) = context_mut(hdc) {
        context.in_use = false;
    }
}

/// Fill `rect`, clipped to the context.
pub fn fill(hdc: HDC, rect: RECT, colour: COLORREF) {
    let Some(context) = context_mut(hdc) else {
        return;
    };
    let clipped = rect.intersect(&context.clip);
    if clipped.is_empty() {
        return;
    }
    with_host(|host| {
        host.fill_rect(
            clipped.left,
            clipped.top,
            clipped.width(),
            clipped.height(),
            colour,
        )
    });
}

/// Draw a one pixel frame.
pub fn frame(hdc: HDC, rect: RECT, colour: COLORREF) {
    if rect.is_empty() {
        return;
    }
    // Four thin rectangles rather than a line primitive: a frame is all the
    // shell needs, and this way the clipping is the same code path as a fill.
    fill(hdc, RECT::new(rect.left, rect.top, rect.right, rect.top + 1), colour);
    fill(hdc, RECT::new(rect.left, rect.bottom - 1, rect.right, rect.bottom), colour);
    fill(hdc, RECT::new(rect.left, rect.top, rect.left + 1, rect.bottom), colour);
    fill(hdc, RECT::new(rect.right - 1, rect.top, rect.right, rect.bottom), colour);
}

/// Draw text, clipped to the context.
pub fn draw_text(hdc: HDC, x: i32, y: i32, string: &str) {
    let Some(context) = context_mut(hdc) else {
        return;
    };
    // A run of text that starts outside the clip and ends inside it is still
    // wrong to draw from the beginning, but trimming the string would need the
    // font metrics.  Clipping the rectangle is enough: the host draws and the
    // clip is applied per rectangle, so an off-screen line is simply not
    // reached.
    if y >= context.clip.bottom || y + 8 < context.clip.top {
        return;
    }
    let colour = context.text_colour;
    let background = if context.background_mode == background::TRANSPARENT {
        None
    } else {
        Some(context.background_colour)
    };
    with_host(|host| host.draw_text(x, y, string, colour, background));
}

/// Measure a string, in pixels.
///
/// The console font is fixed width, so this is a multiplication - but it is
/// behind a function because a program must not assume that.
pub fn text_extent(text: &str) -> (i32, i32) {
    let (width, height) = with_host(|host| host.font_size());
    (text.chars().count() as i32 * width, height)
}

/// Height of one line of text.
pub fn line_height() -> i32 {
    with_host(|host| host.font_size()).1
}

// ---------------------------------------------------------------------------
// The exported API
// ---------------------------------------------------------------------------

/// A brush: a colour to fill with.
///
/// Real GDI keeps a table of objects.  A brush here is its colour with a marker
/// in the high bits, which makes `CreateSolidBrush` free and `SelectObject`
/// unnecessary - and no program can tell the difference through this API.
const BRUSH_MARKER: u32 = 0x0100_0000;

/// `CreateSolidBrush`.
#[no_mangle]
pub extern "win64" fn CreateSolidBrush(colour: COLORREF) -> HBRUSH {
    (BRUSH_MARKER | (colour & 0x00FF_FFFF)) as HBRUSH
}

/// `CreatePen`.
#[no_mangle]
pub extern "win64" fn CreatePen(_style: i32, _width: i32, colour: COLORREF) -> HPEN {
    (BRUSH_MARKER | (colour & 0x00FF_FFFF)) as HPEN
}

/// `DeleteObject`.
///
/// Brushes and pens are values rather than objects, so there is nothing to
/// free; reporting success keeps a program that cleans up after itself happy.
#[no_mangle]
pub extern "win64" fn DeleteObject(_object: HGDIOBJ) -> BOOL {
    TRUE
}

/// `SelectObject`.
#[no_mangle]
pub extern "win64" fn SelectObject(hdc: HDC, object: HGDIOBJ) -> HGDIOBJ {
    let colour = (object as u32) & 0x00FF_FFFF;
    if let Some(context) = context_mut(hdc) {
        context.pen_colour = colour;
    }
    // GDI returns the previous object; there is no previous object to return
    // here, so the argument comes back, which no caller examines.
    object
}

/// `FillRect`.
#[no_mangle]
pub extern "win64" fn FillRect(hdc: HDC, rect: *const RECT, brush: HBRUSH) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: the caller supplied a rectangle.
    let rect = unsafe { *rect };
    fill(hdc, rect, (brush as u32) & 0x00FF_FFFF);
    1
}

/// `FrameRect`.
#[no_mangle]
pub extern "win64" fn FrameRect(hdc: HDC, rect: *const RECT, brush: HBRUSH) -> i32 {
    if rect.is_null() {
        return 0;
    }
    // SAFETY: the caller supplied a rectangle.
    let rect = unsafe { *rect };
    frame(hdc, rect, (brush as u32) & 0x00FF_FFFF);
    1
}

/// `Rectangle`.
#[no_mangle]
pub extern "win64" fn Rectangle(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32) -> BOOL {
    let Some(context) = context_mut(hdc) else {
        return FALSE;
    };
    let colour = context.pen_colour;
    fill(hdc, RECT::new(left, top, right, bottom), colour);
    TRUE
}

/// `PatBlt`.
#[no_mangle]
pub extern "win64" fn PatBlt(hdc: HDC, x: i32, y: i32, width: i32, height: i32, _rop: DWORD) -> BOOL {
    let Some(context) = context_mut(hdc) else {
        return FALSE;
    };
    let colour = context.pen_colour;
    fill(hdc, RECT::new(x, y, x + width, y + height), colour);
    TRUE
}

/// `SetTextColor`.
#[no_mangle]
pub extern "win64" fn SetTextColor(hdc: HDC, colour: COLORREF) -> COLORREF {
    match context_mut(hdc) {
        Some(context) => core::mem::replace(&mut context.text_colour, colour),
        None => 0,
    }
}

/// `SetBkColor`.
#[no_mangle]
pub extern "win64" fn SetBkColor(hdc: HDC, colour: COLORREF) -> COLORREF {
    match context_mut(hdc) {
        Some(context) => core::mem::replace(&mut context.background_colour, colour),
        None => 0,
    }
}

/// `SetBkMode`.
#[no_mangle]
pub extern "win64" fn SetBkMode(hdc: HDC, mode: i32) -> i32 {
    match context_mut(hdc) {
        Some(context) => core::mem::replace(&mut context.background_mode, mode),
        None => 0,
    }
}

/// `TextOutW`.
#[no_mangle]
pub extern "win64" fn TextOutW(hdc: HDC, x: i32, y: i32, string: LPCWSTR, count: i32) -> BOOL {
    if string.is_null() || count <= 0 {
        return FALSE;
    }
    // SAFETY: the caller promised `count` readable UTF-16 units.
    let wide = unsafe { core::slice::from_raw_parts(string, count as usize) };
    let mut utf8 = alloc::vec![0u8; count as usize * 4 + 4];
    let Some(length) = wide_to_utf8(wide, &mut utf8) else {
        return FALSE;
    };
    utf8.truncate(length);
    if let Ok(text) = core::str::from_utf8(&utf8) {
        text_at(hdc, x, y, text);
    }
    TRUE
}

/// Draw a string with a context's current colours.
fn text_at(hdc: HDC, x: i32, y: i32, string: &str) {
    draw_text(hdc, x, y, string);
}

/// `DrawTextW`.
///
/// Only the flags the shell uses are honoured: single line, left aligned, with
/// vertical centring when asked.
#[no_mangle]
pub extern "win64" fn DrawTextW(
    hdc: HDC,
    string: LPCWSTR,
    count: i32,
    rect: *mut RECT,
    format: DWORD,
) -> i32 {
    if string.is_null() || rect.is_null() {
        return 0;
    }
    let count = if count < 0 {
        // -1 means "to the terminator", as documented.
        let mut length = 0usize;
        // SAFETY: the caller promised a terminated string.
        while unsafe { *string.add(length) } != 0 {
            length += 1;
        }
        length as i32
    } else {
        count
    };
    if count <= 0 {
        return 0;
    }
    // SAFETY: `count` units were validated above.
    let wide = unsafe { core::slice::from_raw_parts(string, count as usize) };
    let mut utf8 = alloc::vec![0u8; count as usize * 4 + 4];
    let Some(length) = wide_to_utf8(wide, &mut utf8) else {
        return 0;
    };
    utf8.truncate(length);
    let Ok(text) = core::str::from_utf8(&utf8) else {
        return 0;
    };

    // SAFETY: the caller supplied a rectangle.
    let rect = unsafe { &*rect };
    let (_, height) = text_extent(text);
    let mut y = rect.top;
    if format & 0x0000_0004 != 0 {
        // DT_VCENTER
        y = rect.top + (rect.height() - height) / 2;
    }
    let mut x = rect.left;
    if format & 0x0000_0002 != 0 {
        // DT_CENTER
        let (width, _) = text_extent(text);
        x = rect.left + (rect.width() - width) / 2;
    } else if format & 0x0000_0001 != 0 {
        // DT_RIGHT
        let (width, _) = text_extent(text);
        x = rect.right - width;
    }

    text_at(hdc, x, y, text);
    height
}

/// `GetTextExtentPoint32W`.
#[no_mangle]
pub extern "win64" fn GetTextExtentPoint32W(
    _hdc: HDC,
    string: LPCWSTR,
    count: i32,
    size: *mut SIZE,
) -> BOOL {
    if string.is_null() || size.is_null() || count < 0 {
        return FALSE;
    }
    // SAFETY: the caller promised `count` readable units and an out parameter.
    let wide = unsafe { core::slice::from_raw_parts(string, count as usize) };
    let mut utf8 = alloc::vec![0u8; count as usize * 4 + 4];
    let Some(length) = wide_to_utf8(wide, &mut utf8) else {
        return FALSE;
    };
    utf8.truncate(length);
    let Ok(text) = core::str::from_utf8(&utf8) else {
        return FALSE;
    };
    let (width, height) = text_extent(text);
    // SAFETY: the caller supplied an out parameter.
    unsafe {
        *size = SIZE { cx: width, cy: height };
    }
    TRUE
}

/// `GetDC`.
///
/// The whole screen, clipped to the window when one is given.
#[no_mangle]
pub extern "win64" fn GetDC(hwnd: HWND) -> HDC {
    let clip = crate::user32::window_rect(hwnd).unwrap_or_else(|| {
        let (width, height) = with_host(|host| host.screen_size());
        RECT::new(0, 0, width as i32, height as i32)
    });
    create_context(clip)
}

/// `ReleaseDC`.
#[no_mangle]
pub extern "win64" fn ReleaseDC(_hwnd: HWND, hdc: HDC) -> i32 {
    destroy_context(hdc);
    1
}

/// Keep `String` referenced; the module uses it through `alloc` in one place.
#[allow(dead_code)]
fn _unused(_: String) {}

/// Stock solid brushes; ownership stays with GDI.
#[no_mangle]
pub extern "win64" fn GetStockObject(index: i32) -> HGDIOBJ {
    match index {
        0 => CreateSolidBrush(0xffffff),
        1 => CreateSolidBrush(0xc0c0c0),
        2 => CreateSolidBrush(0x808080),
        3 => CreateSolidBrush(0x404040),
        4 => CreateSolidBrush(0x000000),
        _ => core::ptr::null_mut(),
    }
}

pub extern "win64" fn DrawFrameControl(hdc: HDC, area: *mut RECT, kind: u32, state: u32) -> BOOL {
    if kind != 4 || !crate::base_api::valid(area) || context_mut(hdc).is_none() {
        return FALSE;
    }
    let area = unsafe { area.read_unaligned() };
    if area.is_empty() { return FALSE; }
    let pressed = state & 0x0200 != 0;
    fill(hdc, area, if pressed { 0xbfbfbf } else { 0xe9e9e9 });
    frame(hdc, area, 0x757575);
    if area.width() > 2 && area.height() > 2 {
        let bevel = if pressed { 0x969696 } else { 0xffffff };
        fill(hdc, RECT::new(area.left+1,area.top+1,area.right-1,area.top+2), bevel);
        fill(hdc, RECT::new(area.left+1,area.top+1,area.left+2,area.bottom-1), bevel);
    }
    TRUE
}

pub extern "win64" fn DrawStateW(hdc: HDC, brush: HBRUSH, callback: usize, data: LPARAM,
    word: WPARAM, x: i32, y: i32, _width: i32, _height: i32, flags: u32) -> BOOL
{
    if callback != 0 || !matches!(flags & 0xf, 1 | 2) { return FALSE; }
    let string = data as LPCWSTR;
    let text = if word != 0 {
        if word > 32768 || !with_host(|h| h.user_buffer(string as usize, word * 2)) { return FALSE; }
        let units: alloc::vec::Vec<_> = (0..word).map(|i| unsafe { string.add(i).read_unaligned() }).collect();
        String::from_utf16_lossy(&units)
    } else {
        let Some(text) = crate::base_api::load_wide(string, 32768) else { return FALSE; };
        text
    };
    let Some(context) = context_mut(hdc) else { return FALSE; };
    let saved = context.text_colour;
    if flags & 0x0020 != 0 { context.text_colour = 0x808080; }
    if flags & 0x0080 != 0 && !brush.is_null() { context.text_colour = brush as u32 & 0xffffff; }
    draw_text(hdc, x, y, &text);
    SetTextColor(hdc, saved);
    TRUE
}
