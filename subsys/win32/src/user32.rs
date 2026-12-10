#![allow(non_snake_case)]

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
const MAX_WINDOWS: usize = 128;
static NEXT_WINDOW: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[derive(Clone, Copy, PartialEq, Eq)]
enum ControlKind { Dialog, Button, Edit, Static, ListBox, ScrollBar, ComboBox }


/// A registered window class.
pub struct WindowClass {
    /// The name programs create windows with.
    pub name: String,
    owner: u32,
    /// The procedure every window of this class uses.
    pub procedure: WNDPROC,
    /// Background brush.
    pub background: HBRUSH,
}

/// One window.
pub struct Window {
    /// Its handle.
    pub handle: HWND,
    owner: u32,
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
    kind: Option<ControlKind>,
    id: usize,
    procedure: usize,
    user_data: isize,
    checked: u32,
    pressed: bool,
    repeat_destroy: bool,
    menu: usize,
    icons: [usize; 2],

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
static mut QUIT: Vec<(u32,i32)> = Vec::new();
fn quits() -> &'static mut Vec<(u32,i32)> { unsafe { &mut *core::ptr::addr_of_mut!(QUIT) } }

fn quit_message(remove: bool) -> Option<MSG> {
    let owner = crate::base_api::GetCurrentProcessId();
    let at = quits().iter().position(|(pid,_)| *pid == owner)?;
    let (_,code) = if remove { quits().swap_remove(at) } else { quits()[at] };
    Some(MSG { hwnd: core::ptr::null_mut(), message: message::WM_QUIT,
        wParam: code as usize, ..MSG::default() })
}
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
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MouseTracking { size: u32, flags: u32, hwnd: HWND, milliseconds: u32 }
struct Tracking { spec: MouseTracking, since: u64 }
static mut TRACKING: Vec<Tracking> = Vec::new();
fn tracking() -> &'static mut Vec<Tracking> { unsafe { &mut *core::ptr::addr_of_mut!(TRACKING) } }

pub extern "win64" fn TrackMouseEvent(event: *mut MouseTracking) -> BOOL {
    if !crate::base_api::valid(event) { return FALSE; }
    let mut spec = unsafe { event.read_unaligned() };
    if spec.size as usize != core::mem::size_of::<MouseTracking>() { return FALSE; }
    let i = tracking().iter().position(|t| t.spec.hwnd == spec.hwnd);
    if spec.flags & 0x40000000 != 0 {
        spec = i.map(|i| tracking()[i].spec).unwrap_or(MouseTracking {
            size: spec.size, flags: 0, hwnd: core::ptr::null_mut(), milliseconds: 0 });
        unsafe { event.write_unaligned(spec) };
        return TRUE;
    }
    if !i.is_some() && find(spec.hwnd).is_none() { return FALSE; }
    if spec.flags & 0x80000000 != 0 {
        if let Some(i) = i {
            let item = &mut tracking()[i];
            item.spec.flags &= !(spec.flags & 3);
            if item.spec.flags == 0 { tracking().remove(i); }
        }
        return TRUE;
    }
    if spec.flags & !3 != 0 || spec.flags == 0 { return FALSE; }
    let now = with_host(|h| h.uptime_millis());
    if let Some(i) = i {
        tracking()[i] = Tracking {spec, since: now};
    } else { tracking().push(Tracking {spec, since: now}); }
    TRUE
}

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
    windows().iter_mut().find(|window| window.handle == hwnd)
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
            if window.visible && window.style & 0x0800_0000 == 0 && window.rect.contains(x, y) {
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
    // Raise the whole owner tree without changing the order of the controls
    // inside it; a parent's repaint must never cover its own children.
    let mut root = hwnd;
    for _ in 0..MAX_WINDOWS {
        let parent = GetParent(root);
        if parent.is_null() || parent == root { break; }
        root = parent;
    }
    let belongs = |mut current: HWND| {
        for _ in 0..MAX_WINDOWS {
            if current == root { return true; }
            current = GetParent(current);
            if current.is_null() { break; }
        }
        false
    };
    let moved: Vec<_> = zorder().iter().copied().filter(|w| belongs(*w)).collect();
    zorder().retain(|w| !moved.contains(w));
    zorder().extend(moved);
}

/// Ask a window to repaint.
fn invalidate(hwnd: HWND) {
    let mut pending = alloc::vec![hwnd];
    for _ in 0..MAX_WINDOWS {
        let Some(next) = pending.pop() else { break; };
        if let Some(window) = find(next) { window.invalid = true; }
        pending.extend(windows().iter().filter(|w| w.parent == next).map(|w| w.handle));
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
                if let Some(i) = tracking().iter().position(|event| event.spec.hwnd == previous) {
                    let watch = tracking().remove(i);
                    if watch.spec.flags & 2 != 0 { post(previous, message::WM_MOUSELEAVE, 0, 0); }
                }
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

    if let Some(target) = window_at(pointer.x as i32, pointer.y as i32) {
        let now = with_host(|h| h.uptime_millis());
        if let Some(i) = tracking().iter().position(|event| event.spec.hwnd == target && event.spec.flags & 1 != 0) {
            let watch = &mut tracking()[i];
            if pointer.moved { watch.since = now; }
            let delay = if watch.spec.milliseconds == u32::MAX { 400 } else { watch.spec.milliseconds };
            if now.saturating_sub(watch.since) >= u64::from(delay) {
                watch.spec.flags &= !1;
                if watch.spec.flags == 0 { tracking().remove(i); }
                if let Some(r) = window_rect(target) {
                    let x = pointer.x as i32 - r.left;
                    let y = pointer.y as i32 - r.top;
                    post(target, 0x02a1, usize::from(pointer.left), ((y << 16) | (x & 0xffff)) as isize);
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
        let keys_queued = queue().iter().any(|m| matches!(m.message, message::WM_KEYDOWN | message::WM_KEYUP));
        if let Some(key) = (!keys_queued).then(|| with_host(|host| host.poll_key())).flatten() {
            // Control and Escape together are the start menu, as on Windows.
            // The shell decides what the command means; the window manager only
            // recognises the chord.
            if key.control && key.character == 0x1B {
                post(focus, message::WM_SYSCOMMAND, 0xF100, 0);
                return;
            }
            let (vk, implied_shift) = crate::keyboard::virtual_key(key.character);
            crate::keyboard::publish(key, vk, implied_shift);
            let scan = crate::keyboard::MapVirtualKeyExW(vk, 0, 0);
            let flags = (scan << 16 | 1) as isize;
            post(focus, message::WM_KEYDOWN, vk as usize, flags);
            post(focus, message::WM_KEYUP, vk as usize, flags | 0xc0000000);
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

    let owner = crate::base_api::GetCurrentProcessId();
    let table = classes();
    if table.iter().any(|existing| existing.owner == owner && existing.name.eq_ignore_ascii_case(&name)) {
        // Registering the same class twice is allowed and returns the same
        // atom; the second definition is ignored, as documented.
        return (table.iter().position(|c| c.owner == owner && c.name.eq_ignore_ascii_case(&name)).unwrap_or(0) + 1)
            as u16;
    }
    table.push(WindowClass {
        owner,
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
    let owner = crate::base_api::GetCurrentProcessId();
    let Some(class) = classes().iter().position(|c| c.owner == owner && c.name.eq_ignore_ascii_case(&class_name)) else {
        kdebug!("user32: no class named {class_name}");
        return core::ptr::null_mut();
    };

    let table = windows();
    if table.len() >= MAX_WINDOWS {
        return core::ptr::null_mut();
    }

    let title = wide_to_string(window_name).unwrap_or_default();
    let handle = new_window_handle();

    table.push(Window {
        handle,
        owner,
        class,
        title,
        style,
        rect: RECT::new(x, y, x + width, y + height),
        // WS_VISIBLE decides whether it appears at once; `ShowWindow` otherwise.
        visible: style & style::VISIBLE != 0,
        parent,
        invalid: true,
        focused: false,
        kind: None,
        id: _menu as usize,
        procedure: 0,
        user_data: 0,
        checked: 0,
        pressed: false,
        repeat_destroy: false,
        menu: 0,
        icons: [0; 2],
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

fn new_window_handle() -> HWND {
    let n = NEXT_WINDOW.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    (HANDLE_BASE + n * 16) as HWND
}

fn procedure_address(hwnd: HWND) -> Option<usize> {
    let window = find(hwnd)?;
    if window.procedure != 0 { return Some(window.procedure); }
    if window.kind.is_some() {
        return with_host(|host| {
            let dll = host.module_base(Some("user32"))?;
            host.module_proc(dll, "DefWindowProcW").map(|proc| proc as usize)
        });
    }
    classes().get(window.class).map(|class| class.procedure as usize)
}

fn send(hwnd: HWND, message: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    let Some(window) = find(hwnd) else { return 0; };
    let kind = window.kind;
    if kind.is_some() && window.procedure == 0 {
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
    let Some(procedure) = procedure_address(hwnd) else { return 0; };
    let result = CallWindowProcW(procedure, hwnd, message, wparam, lparam);
    if kind == Some(ControlKind::Dialog) && result == 0 {
        return DefWindowProcW(hwnd, message, wparam, lparam);
    }
    result
}

pub extern "win64" fn CallWindowProcW(procedure: usize, hwnd: HWND, message: u32,
    wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    crate::module::user_callback(procedure, [hwnd as u64, message as u64,
        wparam as u64, lparam as u64]).unwrap_or(0) as LRESULT
}

/// `DestroyWindow`.
#[no_mangle]
pub extern "win64" fn DestroyWindow(hwnd: HWND) -> BOOL {
    let Some(window) = find(hwnd) else { return FALSE; };
    if window.repeat_destroy { return FALSE; }
    window.repeat_destroy = true;
    send(hwnd, message::WM_DESTROY, 0, 0);
    let children: Vec<_> = windows().iter().filter(|w| w.parent == hwnd).map(|w| w.handle).collect();
    for child in children { DestroyWindow(child); }
    queue().retain(|m| m.hwnd != hwnd);
    tracking().retain(|t| t.spec.hwnd != hwnd);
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
    send(hwnd, message::WM_PAINT, 0, 0);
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
    if !crate::base_api::valid(message) { return -1; }
    let owner = crate::base_api::GetCurrentProcessId();
    loop {
        if let Some(quit) = quit_message(true) {
            unsafe { message.write_unaligned(quit); }
            return 0;
        }

        pump_input();
        flush_paint();

        let queue = queue();
        if let Some(position) = queue
            .iter()
            .position(|entry| (hwnd.is_null() || entry.hwnd == hwnd)
                && find(entry.hwnd).is_some_and(|window| window.owner == owner)
                && ((_min == 0 && _max == 0) || (_min..=_max).contains(&entry.message)))
        {
            let entry = queue.remove(position);
            // SAFETY: the caller supplied a message structure.
            unsafe { message.write_unaligned(entry); }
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
    if !crate::base_api::valid(message) { return FALSE; }
    if let Some(quit) = quit_message(remove & 1 != 0) {
        unsafe { message.write_unaligned(quit); }
        return TRUE;
    }
    pump_input();
    flush_paint();
    let owner = crate::base_api::GetCurrentProcessId();
    let queue = queue();
    let Some(position) = queue.iter().position(|entry| (hwnd.is_null() || entry.hwnd == hwnd)
        && find(entry.hwnd).is_some_and(|window| window.owner == owner)
        && ((_min == 0 && _max == 0) || (_min..=_max).contains(&entry.message)))
    else { return FALSE; };
    let entry = if remove & 1 != 0 { queue.remove(position) } else { queue[position] };
    unsafe { message.write_unaligned(entry); }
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
    send(message.hwnd, message.message, message.wParam, message.lParam)
}

/// `PostQuitMessage`.
#[no_mangle]
pub extern "win64" fn PostQuitMessage(code: i32) {
    let owner = crate::base_api::GetCurrentProcessId();
    if let Some((_,old)) = quits().iter_mut().find(|(pid,_)| *pid == owner) {
        *old = code;
    } else { quits().push((owner,code)); }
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
    send(hwnd, message, wparam, lparam)
}

/// `DefWindowProcW`.
///
/// The behaviours every window gets unless it says otherwise.  Painting a
/// window that does not handle `WM_PAINT` fills it with its class background,
/// which is what makes an unhandled window visible rather than transparent.
#[no_mangle]
pub extern "win64" fn DefWindowProcW(hwnd: HWND, message: u32, _wparam: WPARAM, _lparam: LPARAM) -> LRESULT {
    if let Some(kind) = find(hwnd).and_then(|window| window.kind) {
        if let Some(result) = dialog_default(hwnd, kind, message, _wparam, _lparam) {
            return result;
        }
    }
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
        invalidate(hwnd);
    }
    TRUE
}

/// `GetWindowTextW`.
#[no_mangle]
pub extern "win64" fn GetWindowTextW(hwnd: HWND, buffer: LPWSTR, capacity: i32) -> i32 {
    let Some(window) = find(hwnd) else {
        return 0;
    };
    write_window_text(&window.title, buffer, capacity)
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

// Modeless dialog templates and standard controls.
const WS_DISABLED: u32 = 0x0800_0000;
const WM_INITDIALOG: u32 = 0x0110;
const WM_COMMAND: u32 = 0x0111;
const BM_GETCHECK: u32 = 0x00f0;
const BM_SETCHECK: u32 = 0x00f1;
const BM_CLICK: u32 = 0x00f5;

impl ControlKind {
    fn name(self) -> &'static str {
        match self {
            Self::Dialog => "#32770", Self::Button => "Button", Self::Edit => "Edit",
            Self::Static => "Static", Self::ListBox => "ListBox",
            Self::ScrollBar => "ScrollBar", Self::ComboBox => "ComboBox",
        }
    }

    fn from_field(field: kosmos_pe::dialog::Field<'_>) -> Option<Self> {
        use kosmos_pe::dialog::Field::*;
        let name = field_text(field);
        match field {
            Id(0x80) => Some(Self::Button),
            Id(0x81) => Some(Self::Edit),
            Id(0x82) => Some(Self::Static),
            Id(0x83) => Some(Self::ListBox),
            Id(0x84) => Some(Self::ScrollBar),
            Id(0x85) => Some(Self::ComboBox),
            Text(_) => [Self::Button, Self::Edit, Self::Static, Self::ListBox,
                Self::ScrollBar, Self::ComboBox].into_iter()
                .find(|kind| kind.name().eq_ignore_ascii_case(&name)),
            _ => None,
        }
    }
}

fn field_text(field: kosmos_pe::dialog::Field<'_>) -> String {
    if let kosmos_pe::dialog::Field::Text(bytes) = field {
        let units: Vec<_> = bytes.chunks_exact(2)
            .map(|w| u16::from_le_bytes([w[0], w[1]])).collect();
        return String::from_utf16_lossy(&units);
    }
    String::new()
}

fn add_control(kind: ControlKind, title: String, style: u32, rect: RECT,
    parent: HWND, id: usize, procedure: usize) -> HWND
{
    let hwnd = new_window_handle();
    windows().push(Window { handle: hwnd, owner: crate::base_api::GetCurrentProcessId(), class: usize::MAX, kind: Some(kind),
        title, style, rect, parent, id, procedure, visible: style & style::VISIBLE != 0,
        invalid: true, focused: false, user_data: 0, checked: 0, pressed: false,
        repeat_destroy: false, menu: 0, icons: [0; 2] });
    zorder().push(hwnd);
    hwnd
}

fn dialog_rect(bounds: [i16; 4], origin: (i32, i32), font: (i32, i32)) -> RECT {
    let [x, y, w, h] = bounds.map(i32::from);
    let left = origin.0 + x * font.0 / 4;
    let top = origin.1 + y * font.1 / 8;
    RECT::new(left, top, left + w * font.0 / 4, top + h * font.1 / 8)
}

#[allow(non_snake_case)]
pub extern "win64" fn CreateDialogParamW(instance: HINSTANCE, template: LPCWSTR, parent: HWND,
    procedure: usize, parameter: LPARAM) -> HWND
{
    let fail = core::ptr::null_mut();
    let id = template as usize;
    if id == 0 || id > u16::MAX as usize || procedure == 0 { return fail; }
    let bytes = with_host(|host| {
        let module = if instance.is_null() { host.module_base(None)? } else { instance as u64 };
        host.pe_resource(module, 5, id as u16)
    });
    let Some(bytes) = bytes else { return fail; };
    let Ok(dialog) = kosmos_pe::dialog::Dialog::parse(&bytes) else { return fail; };
    let mut controls = Vec::new();
    if dialog.visit_controls(|control| controls.push(control)).is_err()
        || controls.len() + windows().len() >= MAX_WINDOWS
        || controls.iter().any(|control| ControlKind::from_field(control.class).is_none())
    {
        return fail;
    }
    let font = with_host(|host| host.font_size());
    let mut rect = dialog_rect(dialog.bounds, (12, 12), font);
    rect.right += 8;
    rect.bottom += gdi32::line_height() + 10;
    // Dialog resources encode CW_USEDEFAULT as the 16-bit value 0x8000.
    // It is a sentinel, not a negative position in dialog units.
    if dialog.style & 0x0800 != 0 || dialog.bounds[0] == i16::MIN || dialog.bounds[1] == i16::MIN {
        let (screen_w, screen_h) = with_host(|host| host.screen_size());
        let w = rect.width();
        let h = rect.height();
        let x = ((screen_w as i32 - w) / 2).max(0);
        let y = ((screen_h as i32 - h) / 2).max(0);
        rect = RECT::new(x, y, x + w, y + h);
    }
    let visible = dialog.style & style::VISIBLE != 0;
    let hwnd = add_control(ControlKind::Dialog, field_text(dialog.title),
        dialog.style & !style::VISIBLE, rect, parent, 0, procedure);
    let menu = match dialog.menu {
        kosmos_pe::dialog::Field::Id(menu) => crate::menu::LoadMenuW(instance, menu as LPCWSTR),
        _ => 0,
    };
    assign_menu(hwnd, menu);
    if menu != 0 {
        if let Some(win) = find(hwnd) { win.rect.bottom += gdi32::line_height() + 2; }
    }
    let origin = (rect.left + 4, rect.top + gdi32::line_height() + 6
        + if menu == 0 { 0 } else { gdi32::line_height() + 2 });
    let mut focus: HWND = core::ptr::null_mut();
    for control in controls {
        let kind = ControlKind::from_field(control.class).unwrap();
        let handle = add_control(kind, field_text(control.title), control.style,
            dialog_rect(control.bounds, origin, font), hwnd, control.id as usize, 0);
        if focus.is_null() && control.style & (0x0001_0000 | WS_DISABLED | style::VISIBLE)
            == 0x0001_0000 | style::VISIBLE
        {
            focus = handle;
        }
    }
    let focus_self = send(hwnd, WM_INITDIALOG, focus as usize, parameter) != 0;
    if find(hwnd).is_none() { return fail; }
    if visible {
        if let Some(win) = find(hwnd) { win.visible = true; }
        invalidate(hwnd);
    }
    if focus_self { set_focus(if focus.is_null() { hwnd } else { focus }); }
    else if unsafe { FOCUS }.is_null() { set_focus(hwnd); }
    hwnd
}

fn dialog_default(hwnd: HWND, kind: ControlKind, message: u32, wparam: WPARAM, _lparam: LPARAM)
    -> Option<LRESULT>
{
    let window = find(hwnd)?;
    match message {
        message::WM_PAINT => {
            let rect = window.rect;
            let title = window.title.clone();
            let disabled = window.style & WS_DISABLED != 0;
            let pressed = window.pressed;
            let focused = window.focused;
            let owner_draw = kind == ControlKind::Button && window.style & 0x0f == 0x0b;
            let (parent, control_id) = (window.parent, window.id);
            let checked = window.checked != 0;
            let menu = window.menu;
            let system_menu = window.style & style::SYSMENU != 0;
            let icon = if window.icons[0] != 0 { window.icons[0] } else { window.icons[1] };
            let rights = window.style & 3 == 2;
            let hdc = gdi32::GetDC(hwnd);
            if owner_draw {
                if let Some(parent_proc) = procedure_address(parent) {
                    let mut draw = [0u8; 64];
                    let state = u32::from(pressed) | (u32::from(disabled) << 2) | (u32::from(focused) << 4);
                    for (i,word) in [4, control_id as u32, 0, 1, state].into_iter().enumerate() {
                        draw[i*4..(i+1)*4].copy_from_slice(&word.to_le_bytes());
                    }
                    draw[24..32].copy_from_slice(&(hwnd as u64).to_le_bytes());
                    draw[32..40].copy_from_slice(&(hdc as u64).to_le_bytes());
                    for (i, coord) in [rect.left,rect.top,rect.right,rect.bottom].into_iter().enumerate() {
                        draw[40+i*4..44+i*4].copy_from_slice(&coord.to_le_bytes());
                    }
                    let painted = crate::module::user_callback_with_data(parent_proc,
                        [parent as u64, 0x2b, control_id as u64, 0], Some(&draw)).unwrap_or(0);
                    if painted != 0 { gdi32::ReleaseDC(hwnd, hdc); return Some(0); }
                }
            }
            let surface = if pressed { 0xbfbfbf } else { 0xe9e9e9 };
            match kind {
                ControlKind::Dialog => {
                    gdi32::fill(hdc, rect, 0xe9e9e9);
                    gdi32::frame(hdc, rect, 0x666666);
                    let bar = RECT::new(rect.left + 1, rect.top + 1, rect.right - 1,
                        rect.top + gdi32::line_height() + 4);
                    gdi32::fill(hdc, bar, 0x60380f);
                    gdi32::SetTextColor(hdc, 0xffffff);
                    gdi32::SetBkMode(hdc, gdi32::background::TRANSPARENT);
                    let icon_size = gdi32::line_height().min(16);
                    let drawn = crate::shell_ui::draw_icon(hdc, icon, rect.left + 3, rect.top + 2, icon_size);
                    gdi32::draw_text(hdc, rect.left + 5 + if drawn { icon_size + 2 } else { 0 }, rect.top + 2, &title);
                    if system_menu {
                        let close = RECT::new(rect.right - 20, bar.top, rect.right - 2, bar.bottom);
                        gdi32::fill(hdc, close, 0x3838a0);
                        gdi32::draw_text(hdc, close.left + 4, close.top + 1, "X");
                    }
                    if menu != 0 {
                        crate::menu::draw_bar(hdc, RECT::new(rect.left, bar.bottom + 1, rect.right,
                            bar.bottom + 1 + gdi32::line_height()), menu);
                    }
                }
                _ => {
                    let framed = kind == ControlKind::Button || kind == ControlKind::Edit;
                    let back = if kind == ControlKind::Edit || (kind == ControlKind::Static && rights) {
                        0xffffff
                    } else { surface };
                    gdi32::fill(hdc, rect, back);
                    if framed { gdi32::frame(hdc, rect, 0x777777); }
                    gdi32::SetTextColor(hdc, if disabled { 0x808080 } else { 0 });
                    gdi32::SetBkMode(hdc, gdi32::background::TRANSPARENT);
                    let (w, h) = gdi32::text_extent(&title);
                    let x = match kind {
                        ControlKind::Button => (rect.width() - w) / 2,
                        _ if rights => rect.width() - w - 3,
                        _ => 2,
                    }.max(1);
                    let y = ((rect.height() - h) / 2).max(0);
                    gdi32::draw_text(hdc, rect.left + x, rect.top + y, &title);
                    if checked && kind == ControlKind::Button {
                        gdi32::draw_text(hdc, rect.left + 2, rect.top + y, "•");
                    }
                }
            }
            gdi32::ReleaseDC(hwnd, hdc);
            Some(0)
        }
        0x0080 if kind == ControlKind::Dialog && wparam < 2 => {
            let old = core::mem::replace(&mut window.icons[wparam], _lparam as usize);
            invalidate(hwnd);
            Some(old as LRESULT)
        }
        0x00f3 if kind == ControlKind::Button => {
            window.pressed = wparam != 0;
            invalidate(hwnd);
            Some(0)
        }
        BM_GETCHECK if kind == ControlKind::Button => Some(window.checked as isize),
        BM_SETCHECK if kind == ControlKind::Button => {
            window.checked = (wparam as u32).min(2);
            invalidate(hwnd);
            Some(0)
        }
        message::WM_LBUTTONUP if kind == ControlKind::Dialog => {
            let x = (_lparam as i16) as i32;
            let y = ((_lparam >> 16) as i16) as i32;
            if window.style & style::SYSMENU != 0 && x >= window.rect.width() - 20
                && y >= 0 && y <= gdi32::line_height() + 4
            {
                post(hwnd, message::WM_CLOSE, 0, 0);
                return Some(0);
            }
            let (menu, top) = (window.menu, window.rect.top);
            crate::menu::click_bar(hwnd, menu, x, y, top + y);
            Some(0)
        }
        message::WM_LBUTTONDOWN if kind == ControlKind::Button => {
            window.pressed = true;
            invalidate(hwnd);
            Some(0)
        }
        message::WM_LBUTTONUP | BM_CLICK if kind == ControlKind::Button => {
            let click = window.style & WS_DISABLED == 0 && (window.pressed || message == BM_CLICK);
            window.pressed = false;
            let (parent, id) = (window.parent, window.id);
            invalidate(hwnd);
            if click && !parent.is_null() { post(parent, WM_COMMAND, id & 0xffff, hwnd as isize); }
            Some(0)
        }
        _ => None,
    }
}

pub extern "win64" fn IsWindow(hwnd: HWND) -> BOOL { find(hwnd).is_some().into() }
pub extern "win64" fn GetParent(hwnd: HWND) -> HWND {
    find(hwnd).map_or(core::ptr::null_mut(), |window| window.parent)
}
pub extern "win64" fn IsWindowEnabled(hwnd: HWND) -> BOOL {
    find(hwnd).is_some_and(|window| window.style & WS_DISABLED == 0).into()
}
pub extern "win64" fn EnableWindow(hwnd: HWND, enable: BOOL) -> BOOL {
    let Some(window) = find(hwnd) else { return FALSE; };
    let disabled = window.style & WS_DISABLED != 0;
    if enable == 0 { window.style |= WS_DISABLED; } else { window.style &= !WS_DISABLED; }
    invalidate(hwnd);
    disabled.into()
}
pub extern "win64" fn GetDlgItem(parent: HWND, id: i32) -> HWND {
    windows().iter().find(|win| win.id as i32 == id && win.parent == parent)
        .map_or(core::ptr::null_mut(), |win| win.handle)
}
pub extern "win64" fn SetDlgItemTextW(parent: HWND, id: i32, text: LPCWSTR) -> BOOL {
    SetWindowTextW(GetDlgItem(parent, id), text)
}
pub extern "win64" fn GetDlgItemTextW(parent: HWND, id: i32, buf: LPWSTR, cap: i32) -> u32 {
    GetWindowTextW(GetDlgItem(parent, id), buf, cap).max(0) as u32
}
pub extern "win64" fn SendDlgItemMessageW(parent: HWND, id: i32, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    send(GetDlgItem(parent, id), msg, w, l)
}
pub extern "win64" fn CheckDlgButton(parent: HWND, id: i32, value: u32) -> BOOL {
    let child = GetDlgItem(parent, id);
    if child.is_null() { return FALSE; }
    dialog_default(child, ControlKind::Button, BM_SETCHECK, value as usize, 0);
    TRUE
}
pub extern "win64" fn IsDlgButtonChecked(parent: HWND, id: i32) -> u32 {
    find(GetDlgItem(parent, id)).map_or(0, |w| w.checked)
}
pub extern "win64" fn CheckRadioButton(parent: HWND, first: i32, last: i32, checked: i32) -> BOOL {
    if GetDlgItem(parent, checked).is_null() || checked < first || checked > last { return FALSE; }
    let children: Vec<_> = windows().iter()
        .filter_map(|w| (w.parent == parent && (first..=last).contains(&(w.id as i32)))
            .then_some(w.id as i32)).collect();
    for child in children { CheckDlgButton(parent, child, u32::from(checked == child)); }
    TRUE
}
pub extern "win64" fn GetWindowLongPtrW(hwnd: HWND, index: i32) -> isize {
    let Some(window) = find(hwnd) else { return 0; };
    match index {
        -4 => procedure_address(hwnd).unwrap_or(0) as isize,
        -6 => with_host(|h| h.module_base(None)).unwrap_or(0) as isize,
        -8 => window.parent as isize,
        -12 => window.id as isize,
        -16 => window.style as isize,
        -21 => window.user_data,
        _ => 0,
    }
}
pub extern "win64" fn SetWindowLongPtrW(hwnd: HWND, index: i32, data: isize) -> isize {
    let old = GetWindowLongPtrW(hwnd, index);
    let Some(window) = find(hwnd) else { return 0; };
    match index {
        -4 if data != 0 && with_host(|host| host.user_buffer(data as usize, 1)) => window.procedure = data as usize,
        -12 => window.id = data as usize,
        -16 => window.style = data as u32,
        -21 => window.user_data = data,
        _ => return 0,
    }
    old
}
pub extern "win64" fn GetClassNameW(hwnd: HWND, buffer: LPWSTR, capacity: i32) -> i32 {
    let Some(window) = find(hwnd) else { return 0; };
    let name = match window.kind {
        Some(kind) => kind.name(),
        None => match classes().get(window.class) { Some(class) => &class.name, None => return 0 },
    };
    write_window_text(name, buffer, capacity)
}

fn write_window_text(text: &str, buffer: LPWSTR, capacity: i32) -> i32 {
    if capacity <= 0 { return 0; }
    let units: Vec<_> = text.encode_utf16().take(capacity as usize - 1).collect();
    if !with_host(|host| host.user_buffer(buffer as usize, (units.len() + 1) * 2)) { return 0; }
    for (index, unit) in units.iter().copied().chain(core::iter::once(0)).enumerate() {
        unsafe { buffer.add(index).write_unaligned(unit) };
    }
    units.len() as i32
}
pub extern "win64" fn EnumChildWindows(hwnd: HWND, callback: usize, parameter: LPARAM) -> BOOL {
    let mut scan = alloc::vec![hwnd];
    let mut ordered = Vec::new();
    while let Some(parent) = scan.pop() {
        for child in windows().iter().filter(|w| w.parent == parent) {
            if ordered.contains(&child.handle) { continue; }
            ordered.push(child.handle);
            scan.push(child.handle);
        }
    }
    for child in ordered {
        if find(child).is_some() && crate::module::user_callback(callback,
            [child as u64, parameter as u64, 0, 0]).unwrap_or(0) as i32 == 0
        { break; }
    }
    TRUE
}
pub extern "win64" fn MoveWindow(hwnd: HWND, x: i32, y: i32, width: i32, height: i32,
    repaint: BOOL) -> BOOL
{
    let Some(window) = find(hwnd) else { return FALSE; };
    if width < 0 || height < 0 { return FALSE; }
    let (screen_x, screen_y) = if let Some(parent) = window_rect(window.parent) {
        (parent.left.saturating_add(x), parent.top.saturating_add(y))
    } else { (x, y) };
    let dx = screen_x.saturating_sub(window.rect.left);
    let dy = screen_y.saturating_sub(window.rect.top);
    window.rect = RECT::new(screen_x, screen_y, screen_x.saturating_add(width), screen_y.saturating_add(height));
    let mut scan = alloc::vec![hwnd];
    while let Some(parent) = scan.pop() {
        for child in windows().iter_mut().filter(|w| w.parent == parent) {
            child.rect.left = child.rect.left.saturating_add(dx);
            child.rect.top = child.rect.top.saturating_add(dy);
            child.rect.right = child.rect.right.saturating_add(dx);
            child.rect.bottom = child.rect.bottom.saturating_add(dy);
            child.invalid |= repaint != 0;
            scan.push(child.handle);
        }
    }
    invalidate_below(hwnd);
    if repaint != 0 { invalidate(hwnd); }
    post(hwnd, message::WM_MOVE, 0, ((y & 0xffff) << 16 | (x & 0xffff)) as isize);
    post(hwnd, message::WM_SIZE, 0, ((height & 0xffff) << 16 | (width & 0xffff)) as isize);
    TRUE
}


pub(crate) fn window_menu(hwnd: HWND) -> Option<usize> { find(hwnd).map(|w| w.menu) }
pub(crate) fn assign_menu(hwnd: HWND, menu: usize) -> bool {
    let Some(window) = find(hwnd) else { return false; };
    window.menu = menu;
    window.invalid = true;
    true
}


pub fn cleanup_process(owner: u32) {
    let dead: Vec<_> = windows().iter().filter(|w| w.owner == owner).map(|w| w.handle).collect();
    for hwnd in &dead { invalidate_below(*hwnd); }
    zorder().retain(|hwnd| !dead.contains(hwnd));
    windows().retain(|w| w.owner != owner);
    queue().retain(|m| !dead.contains(&m.hwnd));
    tracking().retain(|event| !dead.contains(&event.spec.hwnd));
    quits().retain(|(pid,_)| *pid != owner);
    unsafe {
        if dead.contains(&{ FOCUS }) { FOCUS = core::ptr::null_mut(); }
        if dead.contains(&{ HOVER }) { HOVER = core::ptr::null_mut(); }
    }
    // Class indices are embedded in windows. Keep their slots stable, but
    // remove the retired app's callback addresses.
    for class in classes().iter_mut().filter(|class| class.owner == owner) {
        class.name.clear();
        class.owner = u32::MAX;
    }
}
