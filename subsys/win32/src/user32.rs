//! `user32.dll`: windows, messages and the pointer.
//!
//! The shell of a graphical system.  A program registers a window class, creates
//! windows, and runs a message loop; the system delivers input to whichever
//! window is under the pointer and asks windows to paint themselves when they
//! are uncovered.
//!
//! # Composition
//!
//! There is no per-window backing store.  A window paints directly into the
//! screen, clipped to its own rectangle, and the window manager decides *when* it
//! paints:
//!
//! * when it is first shown,
//! * when something that was covering it goes away,
//! * when it asks to be repainted with `InvalidateRect`.
//!
//! For a shell at this size that is the right trade.  A backing store costs a
//! screen sized allocation per window and a copy per paint, and it buys nothing
//! until there are overlapping windows being dragged, which is the next step
//! rather than this one.
//!
//! # The message loop
//!
//! `GetMessageW` blocks.  KOSMOS has no scheduler yet, so blocking means polling
//! the input sources with the CPU halted between polls, and returning a message
//! as soon as one exists.  A program cannot tell the difference: it calls
//! `GetMessageW` and a message comes back.

use alloc::string::String;
use alloc::vec::Vec;

use kosmos_log::kdebug;

use crate::gdi32::{self, RECT};
use crate::host::PointerState;
use crate::kernel32::wide_to_string;
use crate::module::with_host;
use crate::types::*;

/// How many windows can exist at once.
const MAX_WINDOWS: usize = 64;

/// A registered window class.
pub struct WindowClass {
    /// The name programs create windows with.
    pub name: String,
    /// The procedure every window of this class uses.
    pub procedure: WNDPROC,
    /// Background brush.
    pub background: HBRUSH,
}

/// One window.
pub struct Window {
    /// Its handle.
    pub handle: HWND,
    /// Index of the class it belongs to.
    pub class: usize,
    /// Its title.
    pub title: String,
    /// Style flags.
    pub style: u32,
    /// Position and size, in screen coordinates.
    pub rect: RECT,
    /// Whether it is visible.
    pub visible: bool,
    /// Its parent, or null for a top level window.
    pub parent: HWND,
    /// Whether it needs painting.
    pub invalid: bool,
    /// Whether it is the window that receives keyboard input.
    pub focused: bool,
}

impl Window {
    /// The rectangle inside the window's frame.
    ///
    /// Only the border is accounted for; there is no caption to subtract
    /// because a window here has no decorations of its own - the shell draws
    /// whatever it wants inside.
    pub fn client(&self) -> RECT {
        self.rect
    }
}

/// The window table.
static mut WINDOWS: Vec<Window> = Vec::new();
/// Registered classes.
static mut CLASSES: Vec<WindowClass> = Vec::new();
/// Z-order, back to front.
static mut ZORDER: Vec<HWND> = Vec::new();
/// Posted messages waiting to be delivered.
static mut QUEUE: Vec<MSG> = Vec::new();
/// The window with the keyboard focus.
static mut FOCUS: HWND = core::ptr::null_mut();
/// Whether `PostQuitMessage` has been called.
static mut QUIT: bool = false;
/// The value `PostQuitMessage` was given.
static mut QUIT_CODE: i32 = 0;
/// The last pointer position, so a move can be detected.
static mut LAST_POINTER: PointerState = PointerState {
    x: 0,
    y: 0,
    left: false,
    right: false,
    middle: false,
    moved: false,
    clicked: false,
};
/// The window the pointer is currently inside.
static mut HOVER: HWND = core::ptr::null_mut();
/// Handles are indices with a marker, so a null handle is obviously null.
const HANDLE_BASE: usize = 0x1000;

/// Every window, back to front.
fn windows() -> &'static mut Vec<Window> {
    // SAFETY: the subsystem is single threaded.
    unsafe { &mut *core::ptr::addr_of_mut!(WINDOWS) }
}

fn zorder() -> &'static mut Vec<HWND> {
    // SAFETY: as above.
    unsafe { &mut *core::ptr::addr_of_mut!(ZORDER) }
}

fn queue() -> &'static mut Vec<MSG> {
    // SAFETY: as above.
    unsafe { &mut *core::ptr::addr_of_mut!(QUEUE) }
}

fn classes() -> &'static mut Vec<WindowClass> {
    // SAFETY: as above.
    unsafe { &mut *core::ptr::addr_of_mut!(CLASSES) }
}

/// Turn a handle back into a window.
pub fn find(hwnd: HWND) -> Option<&'static mut Window> {
    let value = hwnd as usize;
    if value < HANDLE_BASE {
        return None;
    }
    let index = (value - HANDLE_BASE) / 16;
    windows().get_mut(index)
}

/// A window's rectangle, or `None` when the handle is not a window.
pub fn window_rect(hwnd: HWND) -> Option<RECT> {
    find(hwnd).map(|window| window.rect)
}

/// The window under a point, topmost first.
fn window_at(x: i32, y: i32) -> Option<HWND> {
    let order = zorder();
    let table = windows();
    for handle in order.iter().rev() {
        if let Some(window) = table.iter().find(|window| window.handle == *handle) {
            if window.visible && window.rect.contains(x, y) {
                return Some(window.handle);
            }
        }
    }
    None
}

/// Post a message to the queue.
pub fn post(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) {
    let pointer = with_host(|host| host.pointer());
    let (x, y) = (pointer.x, pointer.y);
    queue().push(MSG {
        hwnd,
        message,
        wParam: wparam,
        lParam: lparam,
        time: with_host(|host| host.uptime_millis()) as DWORD,
        pt: POINT { x: x as i32, y: y as i32 },
    });
}

/// Make `hwnd` the topmost window.
fn bring_to_front(hwnd: HWND) {
    let order = zorder();
    if let Some(position) = order.iter().position(|handle| *handle == hwnd) {
        order.remove(position);
    }
    order.push(hwnd);
}

/// Ask a window to repaint.
fn invalidate(hwnd: HWND) {
    if let Some(window) = find(hwnd) {
        window.invalid = true;
    }
}

/// Ask everything a window was covering to repaint.
///
/// Without a backing store this is what makes an uncovered window correct: the
/// area it occupied is now whatever was underneath, and that has to be redrawn.
fn invalidate_below(hwnd: HWND) {
    let rect = match window_rect(hwnd) {
        Some(rect) => rect,
        None => return,
    };
    let order = zorder();
    let table = windows();
    let mut below = false;
    for handle in order.iter().rev() {
        if *handle == hwnd {
            below = true;
            continue;
        }
        if !below {
            continue;
        }
        if let Some(window) = table.iter_mut().find(|window| window.handle == *handle) {
            if window.visible && !window.rect.intersect(&rect).is_empty() {
                window.invalid = true;
            }
        }
    }
}

/// Poll the input sources and turn changes into messages.
///
/// Called from the message loop.  Everything that can produce a message is
/// drained here, so a program that stops calling `GetMessageW` stops receiving
/// input - which is exactly what blocking means.
fn pump_input() {
    let pointer = with_host(|host| host.pointer());
    // SAFETY: single threaded.
    let last = unsafe { LAST_POINTER };

    if pointer.moved {
        let target = window_at(pointer.x as i32, pointer.y as i32);
        // SAFETY: single threaded.
        let previous = unsafe { HOVER };
        if previous != target.unwrap_or(core::ptr::null_mut()) {
            if !previous.is_null() {
                post(previous, message::WM_MOUSELEAVE, 0, 0);
            }
            // SAFETY: single threaded.
            unsafe { HOVER = target.unwrap_or(core::ptr::null_mut()) };
        }
        if let Some(hwnd) = target {
            if let Some(window) = find(hwnd) {
                let x = (pointer.x as i32 - window.rect.left) as isize;
                let y = (pointer.y as i32 - window.rect.top) as isize;
                post(hwnd, message::WM_MOUSEMOVE, 0, (y << 16) | (x & 0xFFFF));
            }
        }
    }

    if pointer.clicked {
        let target = window_at(pointer.x as i32, pointer.y as i32);
        if let Some(hwnd) = target {
            if let Some(window) = find(hwnd) {
                let x = (pointer.x as i32 - window.rect.left) as isize;
                let y = (pointer.y as i32 - window.rect.top) as isize;
                let position = (y << 16) | (x & 0xFFFF);
                // A press focuses the window and raises it, which is what every
                // windowing system does and what makes a menu usable.
                if !window.focused {
                    set_focus(hwnd);
                    bring_to_front(hwnd);
                    invalidate(hwnd);
                }
                if pointer.left && !last.left {
                    post(hwnd, message::WM_LBUTTONDOWN, 1, position);
                } else if !pointer.left && last.left {
                    post(hwnd, message::WM_LBUTTONUP, 0, position);
                }
                if pointer.right && !last.right {
                    post(hwnd, message::WM_RBUTTONDOWN, 2, position);
                } else if !pointer.right && last.right {
                    post(hwnd, message::WM_RBUTTONUP, 0, position);
                }
            }
        }
    }

    // SAFETY: single threaded.
    unsafe { LAST_POINTER = pointer };

    // Keyboard: goes to the focused window.  Control and Escape together are
    // the start menu, exactly as they are on Windows; the shell cannot see a
    // modifier on its own, so the pair is recognised here.
    // SAFETY: single threaded.
    let focus = unsafe { FOCUS };
    if !focus.is_null() {
        while let Some(key) = with_host(|host| host.poll_key()) {
            // Control and Escape together are the start menu, as on Windows.
            // The shell decides what the command means; the window manager only
            // recognises the chord.
            if key.control && key.character == 0x1B {
                post(focus, message::WM_SYSCOMMAND, 0xF100, 0);
                continue;
            }
            post(focus, message::WM_KEYDOWN, key.character as WPARAM, 1);
            // Only a printable key produces a character message: a bare Control
            // or an arrow key must not be typed into anything.
            if key.character >= 0x20 || key.character == b'\n' || key.character == b'\t' {
                post(focus, message::WM_CHAR, key.character as WPARAM, 1);
            }
        }
    }
}

/// Turn every invalid window into a paint message.
///
/// `InvalidateRect` only sets a flag: the paint has to happen between messages,
/// not inside one, or a window procedure would recurse into itself.  This is the
/// step that makes the flag mean something - without it a window that asked to
/// be repainted never is, which is what a desktop with a frozen clock looks
/// like.
fn flush_paint() {
    let table = windows();
    let mut pending: Vec<HWND> = Vec::new();
    for window in table.iter_mut() {
        if window.invalid && window.visible {
            window.invalid = false;
            pending.push(window.handle);
        }
    }
    // Posted in z-order, back to front, so a window is drawn after whatever is
    // underneath it.
    let order = zorder();
    pending.sort_by_key(|handle| order.iter().position(|other| other == handle).unwrap_or(0));
    for handle in pending {
        post(handle, message::WM_PAINT, 0, 0);
    }
}

/// Give the keyboard to a window.
fn set_focus(hwnd: HWND) {
    let table = windows();
    for window in table.iter_mut() {
        window.focused = window.handle == hwnd;
    }
    // SAFETY: single threaded.
    unsafe { FOCUS = hwnd };
}

// ---------------------------------------------------------------------------
// The exported API
// ---------------------------------------------------------------------------

/// `RegisterClassW`.
#[no_mangle]
pub extern "win64" fn RegisterClassW(class: *const WNDCLASSW) -> u16 {
    if class.is_null() {
        return 0;
    }
    // SAFETY: the caller supplied a class structure.
    let class = unsafe { &*class };
    let Some(name) = wide_to_string(class.lpszClassName) else {
        return 0;
    };

    let table = classes();
    if table.iter().any(|existing| existing.name.eq_ignore_ascii_case(&name)) {
        // Registering the same class twice is allowed and returns the same
        // atom; the second definition is ignored, as documented.
        return (table.iter().position(|c| c.name.eq_ignore_ascii_case(&name)).unwrap_or(0) + 1)
            as u16;
    }
    table.push(WindowClass {
        name,
        procedure: class.lpfnWndProc,
        background: class.hbrBackground,
    });
    table.len() as u16
}

/// `CreateWindowExW`.
#[no_mangle]
pub extern "win64" fn CreateWindowExW(
    _exstyle: DWORD,
    class_name: LPCWSTR,
    window_name: LPCWSTR,
    style: DWORD,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    parent: HWND,
    _menu: LPVOID,
    _instance: HINSTANCE,
    _param: LPVOID,
) -> HWND {
    let Some(class_name) = wide_to_string(class_name) else {
        return core::ptr::null_mut();
    };
    let Some(class) = classes().iter().position(|c| c.name.eq_ignore_ascii_case(&class_name)) else {
        kdebug!("user32: no class named {class_name}");
        return core::ptr::null_mut();
    };

    let table = windows();
    if table.len() >= MAX_WINDOWS {
        return core::ptr::null_mut();
    }

    let title = wide_to_string(window_name).unwrap_or_default();
    let handle = (HANDLE_BASE + table.len() * 16) as HWND;

    table.push(Window {
        handle,
        class,
        title,
        style,
        rect: RECT::new(x, y, x + width, y + height),
        // WS_VISIBLE decides whether it appears at once; `ShowWindow` otherwise.
        visible: style & style::VISIBLE != 0,
        parent,
        invalid: true,
        focused: false,
    });
    zorder().push(handle);

    if !parent.is_null() {
        // A child is clipped to its parent, which is what makes a taskbar stay
        // inside the desktop.
        if let Some(parent_rect) = window_rect(parent) {
            if let Some(window) = find(handle) {
                window.rect = window.rect.intersect(&parent_rect);
            }
        }
    }

    post(handle, message::WM_CREATE, 0, 0);
    if style & style::VISIBLE != 0 {
        invalidate(handle);
        bring_to_front(handle);
    }
    handle
}

/// `DestroyWindow`.
#[no_mangle]
pub extern "win64" fn DestroyWindow(hwnd: HWND) -> BOOL {
    // The program gets a chance to clean up before the window goes away.
    let procedure = find(hwnd).and_then(|window| classes().get(window.class).map(|c| c.procedure));
    if let Some(procedure) = procedure {
        procedure(hwnd, message::WM_DESTROY, 0, 0);
    }

    invalidate_below(hwnd);
    zorder().retain(|handle| *handle != hwnd);
    windows().retain(|window| window.handle != hwnd);
    // SAFETY: single threaded.
    unsafe {
        if FOCUS == hwnd {
            FOCUS = core::ptr::null_mut();
        }
        if HOVER == hwnd {
            HOVER = core::ptr::null_mut();
        }
    }
    TRUE
}

/// `ShowWindow`.
#[no_mangle]
pub extern "win64" fn ShowWindow(hwnd: HWND, command: i32) -> BOOL {
    let Some(window) = find(hwnd) else {
        return FALSE;
    };
    let was_visible = window.visible;
    window.visible = command != show::HIDE;

    if !window.visible && was_visible {
        // Uncovering: everything under it has to be redrawn.
        invalidate_below(hwnd);
    }
    if window.visible {
        invalidate(hwnd);
        bring_to_front(hwnd);
        if window.parent.is_null() {
            set_focus(hwnd);
        }
    }
    TRUE
}

/// `UpdateWindow`.
///
/// Paints now if the window is invalid.  With no backing store this is the same
/// as posting a paint message, but doing it immediately is what the caller
/// expects after `ShowWindow`.
#[no_mangle]
pub extern "win64" fn UpdateWindow(hwnd: HWND) -> BOOL {
    let Some(window) = find(hwnd) else {
        return FALSE;
    };
    if !window.invalid {
        return TRUE;
    }
    window.invalid = false;
    if let Some(procedure) = classes().get(window.class).map(|c| c.procedure) {
        procedure(hwnd, message::WM_PAINT, 0, 0);
    }
    TRUE
}

/// `InvalidateRect`.
#[no_mangle]
pub extern "win64" fn InvalidateRect(hwnd: HWND, _rect: *const RECT, _erase: BOOL) -> BOOL {
    invalidate(hwnd);
    TRUE
}

/// `GetMessageW`.
///
/// Blocks until a message is available.  Returns 0 when `WM_QUIT` was posted,
/// which is what ends a message loop, and -1 on error.
#[no_mangle]
pub extern "win64" fn GetMessageW(message: *mut MSG, hwnd: HWND, _min: u32, _max: u32) -> BOOL {
    if message.is_null() {
        return -1;
    }
    loop {
        // SAFETY: single threaded.
        if unsafe { QUIT } {
            // SAFETY: the caller supplied a message structure.
            unsafe {
                let code = QUIT_CODE;
                *message = MSG {
                    hwnd: core::ptr::null_mut(),
                    message: message::WM_QUIT,
                    wParam: code as WPARAM,
                    lParam: 0,
                    time: 0,
                    pt: POINT { x: 0, y: 0 },
                };
            }
            return 0;
        }

        pump_input();
        flush_paint();

        let queue = queue();
        if let Some(position) = queue
            .iter()
            .position(|entry| hwnd.is_null() || entry.hwnd == hwnd)
        {
            let entry = queue.remove(position);
            // SAFETY: the caller supplied a message structure.
            unsafe { *message = entry };
            return 1;
        }

        // Nothing to do: let the CPU idle until the timer or an interrupt wakes
        // it.  A busy loop here would burn a core for no reason.
        crate::host::idle();
    }
}

/// `PeekMessageW`.
#[no_mangle]
pub extern "win64" fn PeekMessageW(
    message: *mut MSG,
    hwnd: HWND,
    _min: u32,
    _max: u32,
    remove: DWORD,
) -> BOOL {
    if message.is_null() {
        return FALSE;
    }
    pump_input();
    flush_paint();
    let queue = queue();
    let Some(position) = queue.iter().position(|entry| hwnd.is_null() || entry.hwnd == hwnd) else {
        return FALSE;
    };
    if remove != 0 {
        let entry = queue.remove(position);
        // SAFETY: the caller supplied a message structure.
        unsafe { *message = entry };
    } else {
        // SAFETY: the caller supplied a message structure.
        unsafe { *message = queue[position] };
    }
    TRUE
}

/// `TranslateMessage`.
///
/// The keyboard translation `WM_KEYDOWN` to `WM_CHAR` is done when the message
/// is produced, because the scan code to character mapping is the keyboard
/// driver's job rather than this function's.
#[no_mangle]
pub extern "win64" fn TranslateMessage(_message: *const MSG) -> BOOL {
    FALSE
}

/// `DispatchMessageW`.
#[no_mangle]
pub extern "win64" fn DispatchMessageW(message: *const MSG) -> LRESULT {
    if message.is_null() {
        return 0;
    }
    // SAFETY: the caller supplied a message structure.
    let message = unsafe { &*message };
    if message.hwnd.is_null() {
        return 0;
    }
    let Some(window) = find(message.hwnd) else {
        return 0;
    };
    let procedure = match classes().get(window.class) {
        Some(class) => class.procedure,
        None => return 0,
    };
    procedure(message.hwnd, message.message, message.wParam, message.lParam)
}

/// `PostQuitMessage`.
#[no_mangle]
pub extern "win64" fn PostQuitMessage(code: i32) {
    // SAFETY: single threaded.
    unsafe {
        QUIT = true;
        QUIT_CODE = code;
    }
}

/// `PostMessageW`.
#[no_mangle]
pub extern "win64" fn PostMessageW(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> BOOL {
    post(hwnd, message, wparam, lparam);
    TRUE
}

/// `SendMessageW`.
#[no_mangle]
pub extern "win64" fn SendMessageW(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let Some(window) = find(hwnd) else {
        return 0;
    };
    match classes().get(window.class) {
        Some(class) => (class.procedure)(hwnd, message, wparam, lparam),
        None => 0,
    }
}

/// `DefWindowProcW`.
///
/// The behaviours every window gets unless it says otherwise.  Painting a
/// window that does not handle `WM_PAINT` fills it with its class background,
/// which is what makes an unhandled window visible rather than transparent.
#[no_mangle]
pub extern "win64" fn DefWindowProcW(hwnd: HWND, message: u32, _wparam: WPARAM, _lparam: LPARAM) -> LRESULT {
    match message {
        message::WM_PAINT => {
            if let Some(window) = find(hwnd) {
                let background =
                    classes().get(window.class).map(|c| c.background).unwrap_or(core::ptr::null_mut());
                if !background.is_null() {
                    let rect = window.rect;
                    let hdc = gdi32::GetDC(hwnd);
                    gdi32::FillRect(hdc, &rect, background);
                    gdi32::ReleaseDC(hwnd, hdc);
                }
            }
            0
        }
        message::WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        _ => 0,
    }
}

/// `BeginPaint`.
#[no_mangle]
pub extern "win64" fn BeginPaint(hwnd: HWND, paint: *mut PAINTSTRUCT) -> HDC {
    let rect = window_rect(hwnd).unwrap_or_default();
    let hdc = gdi32::create_context(rect);
    if !paint.is_null() {
        // SAFETY: the caller supplied a paint structure.
        unsafe {
            *paint = PAINTSTRUCT::default();
            (*paint).hdc = hdc;
            (*paint).rcPaint = rect;
            (*paint).fErase = TRUE;
        }
    }
    hdc
}

/// `EndPaint`.
#[no_mangle]
pub extern "win64" fn EndPaint(_hwnd: HWND, paint: *const PAINTSTRUCT) -> BOOL {
    if paint.is_null() {
        return FALSE;
    }
    // SAFETY: the caller supplied a paint structure.
    let hdc = unsafe { (*paint).hdc };
    gdi32::destroy_context(hdc);
    TRUE
}

/// `GetClientRect`.
#[no_mangle]
pub extern "win64" fn GetClientRect(hwnd: HWND, rect: *mut RECT) -> BOOL {
    let Some(window) = find(hwnd) else {
        return FALSE;
    };
    if rect.is_null() {
        return FALSE;
    }
    // SAFETY: the caller supplied an out parameter.
    unsafe { *rect = RECT::new(0, 0, window.rect.width(), window.rect.height()) };
    TRUE
}

/// `GetWindowRect`.
#[no_mangle]
pub extern "win64" fn GetWindowRect(hwnd: HWND, rect: *mut RECT) -> BOOL {
    let Some(window) = find(hwnd) else {
        return FALSE;
    };
    if rect.is_null() {
        return FALSE;
    }
    // SAFETY: the caller supplied an out parameter.
    unsafe { *rect = window.rect };
    TRUE
}

/// `GetSystemMetrics`.
#[no_mangle]
pub extern "win64" fn GetSystemMetrics(index: i32) -> i32 {
    let (width, height) = with_host(|host| host.screen_size());
    match index {
        metric::SCREEN_WIDTH => width as i32,
        metric::SCREEN_HEIGHT => height as i32,
        metric::CAPTION_HEIGHT => 19,
        metric::BORDER_WIDTH => 1,
        metric::VSCROLL_WIDTH => 17,
        metric::HSCROLL_HEIGHT => 17,
        metric::CURSOR_WIDTH => 12,
        metric::CURSOR_HEIGHT => 19,
        metric::MOUSE_BUTTONS => 2,
        _ => 0,
    }
}

/// `SetWindowTextW`.
#[no_mangle]
pub extern "win64" fn SetWindowTextW(hwnd: HWND, text: LPCWSTR) -> BOOL {
    let Some(window) = find(hwnd) else {
        return FALSE;
    };
    if let Some(text) = wide_to_string(text) {
        window.title = text;
    }
    TRUE
}

/// `GetWindowTextW`.
#[no_mangle]
pub extern "win64" fn GetWindowTextW(hwnd: HWND, buffer: LPWSTR, capacity: i32) -> i32 {
    let Some(window) = find(hwnd) else {
        return 0;
    };
    if buffer.is_null() || capacity <= 0 {
        return 0;
    }
    // SAFETY: the caller supplied a buffer of `capacity` units.
    let wide = unsafe { core::slice::from_raw_parts_mut(buffer, capacity as usize) };
    match utf8_to_wide(&window.title, wide) {
        Some(written) => written as i32,
        None => 0,
    }
}

/// `SetFocus`.
#[no_mangle]
pub extern "win64" fn SetFocus(hwnd: HWND) -> HWND {
    // SAFETY: single threaded.
    let previous = unsafe { FOCUS };
    set_focus(hwnd);
    previous
}

/// `GetFocus`.
#[no_mangle]
pub extern "win64" fn GetFocus() -> HWND {
    // SAFETY: single threaded.
    unsafe { FOCUS }
}

/// `GetCursorPos`.
#[no_mangle]
pub extern "win64" fn GetCursorPos(point: *mut POINT) -> BOOL {
    if point.is_null() {
        return FALSE;
    }
    let pointer = with_host(|host| host.pointer());
    // SAFETY: the caller supplied an out parameter.
    unsafe {
        *point = POINT { x: pointer.x as i32, y: pointer.y as i32 };
    }
    TRUE
}

/// `SetCursorPos`.
///
/// The pointer is driven by the mouse, so this only records the request: a
/// program that warps the cursor and then reads it back sees the mouse's
/// position, which is honest.
#[no_mangle]
pub extern "win64" fn SetCursorPos(_x: i32, _y: i32) -> BOOL {
    TRUE
}

/// `LoadCursorW`.
#[no_mangle]
pub extern "win64" fn LoadCursorW(_instance: HINSTANCE, _name: LPCWSTR) -> LPVOID {
    // There is one cursor, drawn by the kernel.  A handle that is not null is
    // all a program uses it for.
    1 as LPVOID
}

/// `SetCursor`.
#[no_mangle]
pub extern "win64" fn SetCursor(_cursor: LPVOID) -> LPVOID {
    1 as LPVOID
}

/// `GetModuleHandleW`.
#[no_mangle]
pub extern "win64" fn GetModuleHandleW(_name: LPCWSTR) -> HINSTANCE {
    // One module per process so far; the value is only ever passed back.
    0x0040_0000 as HINSTANCE
}

/// `MessageBoxW`.
///
/// Drawn as a centred panel and dismissed by a click, because a modal dialog
/// with no window manager would otherwise have to block the message loop.
#[no_mangle]
pub extern "win64" fn MessageBoxW(_hwnd: HWND, text: LPCWSTR, caption: LPCWSTR, _flags: u32) -> i32 {
    let text = wide_to_string(text).unwrap_or_default();
    let caption = wide_to_string(caption).unwrap_or_default();
    kdebug!("MessageBox: {caption}: {text}");
    let (width, height) = with_host(|host| host.screen_size());
    let box_width = 420.min(width as i32 - 40);
    let box_height = 120;
    let left = (width as i32 - box_width) / 2;
    let top = (height as i32 - box_height) / 2;

    with_host(|host| {
        host.fill_rect(left - 2, top - 2, box_width + 4, box_height + 4, 0x0000_0000);
        host.fill_rect(left, top, box_width, box_height, 0x00C0_C0C0);
        host.fill_rect(left, top, box_width, 22, 0x0000_0080);
        host.draw_text(left + 8, top + 7, &caption, 0x00FF_FFFF, None);
        host.draw_text(left + 12, top + 44, &text, 0x0000_0000, None);
        host.draw_text(left + 12, top + 84, "Click to continue", 0x0080_8080, None);
    });

    // Wait for a click, so the message is actually seen.
    let mut was_down = with_host(|host| host.pointer()).left;
    loop {
        let pointer = with_host(|host| host.pointer());
        if pointer.left && !was_down {
            break;
        }
        was_down = pointer.left;
        crate::host::idle();
    }
    1
}

/// `CreateSolidBrush`, re-exported so a program can find it in `user32` as well.
pub use crate::gdi32::CreateSolidBrush;
