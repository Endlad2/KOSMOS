//! The KOSMOS shell.
//!
//! `explorer.exe` is the program a user actually sees: the desktop, the taskbar
//! and the start menu.  It is a Windows program like any other - a PE32+ image
//! that imports from `user32` and `gdi32` and runs a message loop - which is the
//! point.  Nothing about it is privileged, and the same binary would run on a
//! system that had those DLLs.
//!
//! # How it is built
//!
//! One full-screen window, `Progman`, covers the desktop.  Everything is drawn
//! inside its paint handler: the background, the icons, the taskbar and the
//! start menu when it is open.  Hit testing happens in the mouse handler against
//! the same rectangles the painter uses, computed by the same functions, so the
//! two cannot disagree about where a button is.
//!
//! That is a deliberate simplification: a real shell has a window per icon and
//! per taskbar button.  With one window and immediate-mode drawing there is one
//! place to look when something is in the wrong position.

#![no_std]
#![no_main]

extern crate alloc;

use core::alloc::{GlobalAlloc, Layout};
use core::panic::PanicInfo;

use kosmos_cmd::console;

// ---------------------------------------------------------------------------
// The window API this program uses
// ---------------------------------------------------------------------------

/// A window handle.
type Hwnd = *mut core::ffi::c_void;
/// A device context.
type Hdc = *mut core::ffi::c_void;
/// A brush.
type Hbrush = *mut core::ffi::c_void;
/// A rectangle.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

impl Rect {
    const fn new(left: i32, top: i32, right: i32, bottom: i32) -> Rect {
        Rect { left, top, right, bottom }
    }
    fn width(&self) -> i32 {
        self.right - self.left
    }
    fn height(&self) -> i32 {
        self.bottom - self.top
    }
    fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

/// A message.
#[repr(C)]
#[derive(Clone, Copy)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    x: i32,
    y: i32,
}

impl Msg {
    const fn zeroed() -> Msg {
        Msg { hwnd: core::ptr::null_mut(), message: 0, wparam: 0, lparam: 0, time: 0, x: 0, y: 0 }
    }
}

/// A paint structure.
#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    erase: i32,
    paint: Rect,
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

/// The window class description.
#[repr(C)]
struct WndClass {
    style: u32,
    wndproc: extern "win64" fn(Hwnd, u32, usize, isize) -> isize,
    cls_extra: i32,
    wnd_extra: i32,
    instance: *mut core::ffi::c_void,
    icon: *mut core::ffi::c_void,
    cursor: *mut core::ffi::c_void,
    background: Hbrush,
    menu_name: *const u16,
    class_name: *const u16,
}

// Style flags.
const WS_POPUP: u32 = 0x8000_0000;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;

// Messages.
const WM_PAINT: u32 = 0x000F;
const WM_DESTROY: u32 = 0x0002;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_KEYDOWN: u32 = 0x0100;
const WM_CLOSE: u32 = 0x0010;
const WM_TIMER: u32 = 0x0113;
/// A shell shortcut was pressed.
const WM_SYSCOMMAND: u32 = 0x0112;

// System metrics.
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;

// Background modes.
const TRANSPARENT: i32 = 2;
const OPAQUE: i32 = 1;

#[link(name = "user32")]
extern "win64" {
    fn RegisterClassW(class: *const WndClass) -> u16;
    fn CreateWindowExW(
        exstyle: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: *mut core::ffi::c_void,
        instance: *mut core::ffi::c_void,
        param: *mut core::ffi::c_void,
    ) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, command: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: i32) -> i32;
    fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn PostQuitMessage(code: i32);
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize;
    fn BeginPaint(hwnd: Hwnd, paint: *mut PaintStruct) -> Hdc;
    fn EndPaint(hwnd: Hwnd, paint: *const PaintStruct) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetCursorPos(point: *mut (i32, i32)) -> i32;
    fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32;
}

#[link(name = "gdi32")]
extern "win64" {
    fn CreateSolidBrush(colour: u32) -> Hbrush;
    fn FillRect(hdc: Hdc, rect: *const Rect, brush: Hbrush) -> i32;
    fn FrameRect(hdc: Hdc, rect: *const Rect, brush: Hbrush) -> i32;
    fn SetTextColor(hdc: Hdc, colour: u32) -> u32;
    fn SetBkColor(hdc: Hdc, colour: u32) -> u32;
    fn SetBkMode(hdc: Hdc, mode: i32) -> i32;
    fn DrawTextW(hdc: Hdc, text: *const u16, count: i32, rect: *mut Rect, format: u32) -> i32;
}

/// `DT_LEFT`, the default.
const DT_LEFT: u32 = 0x0000_0000;
/// `DT_CENTER`.
const DT_CENTER: u32 = 0x0000_0002;
/// `DT_VCENTER`.
const DT_VCENTER: u32 = 0x0000_0004;

// ---------------------------------------------------------------------------
// Colours, in the `0x00BBGGRR` order the Win32 API uses
// ---------------------------------------------------------------------------

/// The desktop background: the teal every Windows before XP used.
const DESKTOP: u32 = 0x0080_8080;
/// The taskbar.
const TASKBAR: u32 = 0x00C0_C0C0;
/// A raised edge: light.
const EDGE_LIGHT: u32 = 0x00FF_FFFF;
/// A raised edge: dark.
const EDGE_DARK: u32 = 0x0080_8080;
/// The start button when the pointer is over it.
const BUTTON_HOT: u32 = 0x00A0_A0A0;
/// The start menu.
const MENU: u32 = 0x00C0_C0C0;
/// Menu text.
const MENU_TEXT: u32 = 0x0000_0000;
/// The title bar of the start menu.
const MENU_TITLE: u32 = 0x0080_0000;
/// The title bar text.
const MENU_TITLE_TEXT: u32 = 0x00FF_FFFF;
/// Desktop icon labels.
const ICON_TEXT: u32 = 0x00FF_FFFF;
/// The icon's picture.
const ICON_BODY: u32 = 0x00E0_E0E0;
/// The icon's outline.
const ICON_EDGE: u32 = 0x0040_4040;

// ---------------------------------------------------------------------------
// Layout
// ---------------------------------------------------------------------------

/// Height of the taskbar, in pixels.
const TASKBAR_HEIGHT: i32 = 28;
/// Width of the start button.
const START_WIDTH: i32 = 74;
/// Size of a desktop icon.
const ICON_WIDTH: i32 = 48;
/// Height of a desktop icon, label included.
const ICON_HEIGHT: i32 = 56;
/// Spacing between desktop icons.
const ICON_SPACING: i32 = 76;
/// Where the first icon column starts.
const ICON_MARGIN: i32 = 8;

/// One entry in the start menu.
struct MenuEntry {
    label: &'static str,
    /// What to do when it is chosen.
    action: Action,
}

/// What choosing a menu entry does.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    /// Run a program.
    Run(&'static str),
    /// Shut the shell down.
    Exit,
    /// Do nothing yet; the entry is shown greyed out.
    Nothing,
}

/// The start menu.
static MENU_ENTRIES: &[MenuEntry] = &[
    MenuEntry { label: "Programs", action: Action::Nothing },
    MenuEntry { label: "Documents", action: Action::Nothing },
    MenuEntry { label: "Settings", action: Action::Nothing },
    MenuEntry { label: "Find", action: Action::Nothing },
    MenuEntry { label: "Help", action: Action::Nothing },
    MenuEntry { label: "Run...", action: Action::Run("C:\\KOSMOS\\SYSTEM32\\CMD.EXE") },
    MenuEntry { label: "Shut Down...", action: Action::Exit },
];

/// Height of one menu entry.
const MENU_ITEM_HEIGHT: i32 = 22;
/// Width of the start menu.
const MENU_WIDTH: i32 = 180;

/// The shell's state.
struct Shell {
    /// The desktop window.
    window: Hwnd,
    /// Screen size.
    width: i32,
    height: i32,
    /// Whether the start menu is open.
    menu_open: bool,
    /// Whether the pointer is over the start button.
    start_hot: bool,
    /// Which menu entry the pointer is over, or -1.
    menu_hot: i32,
    /// Desktop icon names, read once at startup.
    icons: alloc::vec::Vec<alloc::string::String>,
}

/// The one shell instance.
///
/// A single global rather than a field of anything: the window procedure is a
/// plain function pointer with no user data, which is exactly what Win32 gives a
/// program, so the state has to live somewhere it can reach.
static mut SHELL: Option<Shell> = None;

/// Access the shell state.
fn shell() -> &'static mut Shell {
    // SAFETY: the shell is created before the message loop starts and only
    // touched from it, on one thread.
    unsafe { (*core::ptr::addr_of_mut!(SHELL)).as_mut().unwrap() }
}

impl Shell {
    /// The taskbar rectangle.
    fn taskbar(&self) -> Rect {
        Rect::new(0, self.height - TASKBAR_HEIGHT, self.width, self.height)
    }

    /// The start button.
    fn start_button(&self) -> Rect {
        let bar = self.taskbar();
        Rect::new(bar.left + 2, bar.top + 2, bar.left + 2 + START_WIDTH, bar.bottom - 2)
    }

    /// The start menu panel.
    fn menu_rect(&self) -> Rect {
        let button = self.start_button();
        Rect::new(
            button.left,
            button.top - 4 - MENU_ITEM_HEIGHT * MENU_ENTRIES.len() as i32 - 24,
            button.left + MENU_WIDTH,
            button.top - 4,
        )
    }

    /// One menu entry's rectangle.
    fn menu_item(&self, index: usize) -> Rect {
        let menu = self.menu_rect();
        let top = menu.top + 24 + index as i32 * MENU_ITEM_HEIGHT;
        Rect::new(menu.left + 2, top, menu.right - 2, top + MENU_ITEM_HEIGHT)
    }

    /// One desktop icon's rectangle.
    fn icon_rect(&self, index: usize) -> Rect {
        // Icons fill the screen in a single column, top to bottom, the way a
        // fresh Windows installation arranges them.
        let left = ICON_MARGIN;
        let top = ICON_MARGIN + index as i32 * ICON_SPACING;
        Rect::new(left, top, left + ICON_WIDTH + 8, top + ICON_HEIGHT)
    }

    /// Which desktop icon is under a point.
    fn icon_at(&self, x: i32, y: i32) -> Option<usize> {
        (0..self.icons.len()).find(|index| self.icon_rect(*index).contains(x, y))
    }
}

// ---------------------------------------------------------------------------
// Drawing
// ---------------------------------------------------------------------------

/// Draw text in a rectangle.
fn text_in(hdc: Hdc, rect: Rect, text: &str, colour: u32, format: u32) {
    let mut wide: alloc::vec::Vec<u16> = text.encode_utf16().collect();
    let count = wide.len() as i32;
    wide.push(0);
    let mut rect = rect;
    // SAFETY: the string is valid for `count` units and the rectangle is a
    // local copy.
    unsafe {
        SetTextColor(hdc, colour);
        SetBkMode(hdc, TRANSPARENT);
        DrawTextW(hdc, wide.as_ptr(), count, &mut rect, format);
    }
}

/// Draw a raised or sunken edge around a rectangle.
fn edge(hdc: Hdc, rect: Rect, sunken: bool) {
    // SAFETY: brushes are values in this implementation, and every rectangle is
    // a local.
    unsafe {
        let light = CreateSolidBrush(if sunken { EDGE_DARK } else { EDGE_LIGHT });
        let dark = CreateSolidBrush(if sunken { EDGE_LIGHT } else { EDGE_DARK });
        // Top and left.
        FillRect(hdc, &Rect::new(rect.left, rect.top, rect.right, rect.top + 1), light);
        FillRect(hdc, &Rect::new(rect.left, rect.top, rect.left + 1, rect.bottom), light);
        // Bottom and right.
        FillRect(hdc, &Rect::new(rect.left, rect.bottom - 1, rect.right, rect.bottom), dark);
        FillRect(hdc, &Rect::new(rect.right - 1, rect.top, rect.right, rect.bottom), dark);
    }
}

/// Paint the whole desktop.
fn paint(shell: &Shell, hdc: Hdc) {
    let screen = Rect::new(0, 0, shell.width, shell.height);

    // SAFETY: every call takes local rectangles and value brushes.
    unsafe {
        // The desktop background.
        let background = CreateSolidBrush(DESKTOP);
        FillRect(hdc, &screen, background);

        // Desktop icons.
        for (index, name) in shell.icons.iter().enumerate() {
            paint_icon(hdc, shell.icon_rect(index), name);
        }

        // The taskbar.
        let bar = shell.taskbar();
        let bar_brush = CreateSolidBrush(TASKBAR);
        FillRect(hdc, &bar, bar_brush);
        edge(hdc, bar, false);

        // The start button.
        let button = shell.start_button();
        if shell.start_hot {
            let hot = CreateSolidBrush(BUTTON_HOT);
            FillRect(hdc, &button, hot);
        }
        edge(hdc, button, shell.menu_open);
        text_in(
            hdc,
            button,
            "Start",
            MENU_TEXT,
            DT_CENTER | DT_VCENTER,
        );

        // The clock, at the right end of the taskbar.
        let clock_width = 76;
        let clock = Rect::new(
            bar.right - clock_width - 4,
            bar.top + 4,
            bar.right - 4,
            bar.bottom - 4,
        );
        let now = console::now();
        let label = alloc::format!("{:02}:{:02}", now.hour, now.minute);
        text_in(hdc, clock, &label, MENU_TEXT, DT_CENTER | DT_VCENTER);

        // The start menu, if it is open.
        if shell.menu_open {
            paint_menu(shell, hdc);
        }
    }
}

/// Paint one desktop icon: a picture and its label.
fn paint_icon(hdc: Hdc, rect: Rect, name: &str) {
    // SAFETY: local rectangles and value brushes.
    unsafe {
        let picture = Rect::new(rect.left + 4, rect.top, rect.left + 4 + 40, rect.top + 40);
        let body = CreateSolidBrush(ICON_BODY);
        FillRect(hdc, &picture, body);
        let outline = CreateSolidBrush(ICON_EDGE);
        FrameRect(hdc, &picture, outline);
        // A couple of lines inside, so it reads as a document rather than a
        // blank box.
        FillRect(
            hdc,
            &Rect::new(picture.left + 6, picture.top + 10, picture.right - 6, picture.top + 12),
            outline,
        );
        FillRect(
            hdc,
            &Rect::new(picture.left + 6, picture.top + 18, picture.right - 6, picture.top + 20),
            outline,
        );
        FillRect(
            hdc,
            &Rect::new(picture.left + 6, picture.top + 26, picture.right - 16, picture.top + 28),
            outline,
        );

        let label = Rect::new(rect.left, rect.top + 42, rect.right, rect.bottom);
        text_in(hdc, label, name, ICON_TEXT, DT_CENTER);
    }
}

/// Paint the start menu.
fn paint_menu(shell: &Shell, hdc: Hdc) {
    let menu = shell.menu_rect();
    // SAFETY: local rectangles and value brushes.
    unsafe {
        let panel = CreateSolidBrush(MENU);
        FillRect(hdc, &menu, panel);
        edge(hdc, menu, false);

        // The title strip, which is what makes it look like a menu rather than
        // a grey box.
        let title = Rect::new(menu.left + 2, menu.top + 2, menu.right - 2, menu.top + 24);
        let title_brush = CreateSolidBrush(MENU_TITLE);
        FillRect(hdc, &title, title_brush);
        text_in(hdc, title, "KOSMOS", MENU_TITLE_TEXT, DT_CENTER | DT_VCENTER);

        for (index, entry) in MENU_ENTRIES.iter().enumerate() {
            let item = shell.menu_item(index);
            if shell.menu_hot == index as i32 {
                let highlight = CreateSolidBrush(MENU_TITLE);
                FillRect(hdc, &item, highlight);
                text_in(hdc, item, entry.label, MENU_TITLE_TEXT, DT_LEFT | DT_VCENTER);
            } else {
                let colour = match entry.action {
                    Action::Nothing => EDGE_DARK,
                    _ => MENU_TEXT,
                };
                text_in(hdc, item, entry.label, colour, DT_LEFT | DT_VCENTER);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------

/// Where a mouse message's coordinates put the pointer.
fn pointer_from(lparam: isize) -> (i32, i32) {
    let x = (lparam & 0xFFFF) as u16 as i16 as i32;
    let y = ((lparam >> 16) & 0xFFFF) as u16 as i16 as i32;
    (x, y)
}

/// The window procedure.
extern "win64" fn wndproc(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize {
    let _ = wparam;
    match message {
        WM_PAINT => {
            let mut paint_struct = PaintStruct {
                hdc: core::ptr::null_mut(),
                erase: 0,
                paint: Rect::default(),
                restore: 0,
                inc_update: 0,
                reserved: [0; 32],
            };
            // SAFETY: the paint structure is a local and the API fills it in.
            let hdc = unsafe { BeginPaint(hwnd, &mut paint_struct) };
            paint(shell(), hdc);
            // SAFETY: `hdc` came from `BeginPaint`.
            unsafe { EndPaint(hwnd, &paint_struct) };
            0
        }
        WM_MOUSEMOVE => {
            let (x, y) = pointer_from(lparam);
            let state = shell();
            let was_start = state.start_hot;
            let was_item = state.menu_hot;
            state.start_hot = state.start_button().contains(x, y);
            state.menu_hot = if state.menu_open {
                (0..MENU_ENTRIES.len())
                    .find(|index| state.menu_item(*index).contains(x, y))
                    .map(|index| index as i32)
                    .unwrap_or(-1)
            } else {
                -1
            };
            if was_start != state.start_hot || was_item != state.menu_hot {
                // SAFETY: repainting from inside the window procedure is what
                // `InvalidateRect` is for; the paint happens after this returns.
                unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
            }
            0
        }
        WM_LBUTTONDOWN => {
            let (x, y) = pointer_from(lparam);
            let state = shell();

            if state.start_button().contains(x, y) {
                state.menu_open = !state.menu_open;
                state.menu_hot = -1;
                // SAFETY: as above.
                unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                return 0;
            }

            if state.menu_open {
                if let Some(index) = (0..MENU_ENTRIES.len())
                    .find(|index| state.menu_item(*index).contains(x, y))
                {
                    let action = MENU_ENTRIES[index].action;
                    state.menu_open = false;
                    // SAFETY: as above.
                    unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                    run_action(action);
                    return 0;
                }
                // A click anywhere else closes the menu, as every menu does.
                state.menu_open = false;
                // SAFETY: as above.
                unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                return 0;
            }

            // A double click on an icon would open it; a single click selects
            // it.  There is nothing to open yet, so a click just repaints.
            if let Some(_index) = state.icon_at(x, y) {
                // SAFETY: as above.
                unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
            }
            0
        }
        WM_SYSCOMMAND => {
            // Control and Escape: open the start menu.  It is the same command
            // Windows uses, and it means the desktop is usable from the
            // keyboard alone.
            if wparam == 0xF100 {
                let state = shell();
                state.menu_open = !state.menu_open;
                state.menu_hot = if state.menu_open { 0 } else { -1 };
                // SAFETY: repainting a window from its own procedure.
                unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
            }
            0
        }
        WM_LBUTTONUP => 0,
        WM_KEYDOWN => {
            // The keyboard drives the menu as well as the mouse, which is what
            // makes the desktop usable without a pointer - and what the
            // automated tests use, because a synthetic mouse is lossy.
            let state = shell();
            match wparam as u8 {
                // Escape closes the menu.
                0x1B => {
                    if state.menu_open {
                        state.menu_open = false;
                        // SAFETY: as above.
                        unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                    }
                }
                // Up and Down move the highlight.
                0x26 | 0x28 => {
                    if state.menu_open {
                        let count = MENU_ENTRIES.len() as i32;
                        let up = wparam as u8 == 0x26;
                        let next = if state.menu_hot < 0 {
                            if up { count - 1 } else { 0 }
                        } else if up {
                            (state.menu_hot - 1 + count) % count
                        } else {
                            (state.menu_hot + 1) % count
                        };
                        state.menu_hot = next;
                        // SAFETY: as above.
                        unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                    }
                }
                // Enter chooses the highlighted entry.
                0x0D => {
                    if state.menu_open && state.menu_hot >= 0 {
                        let action = MENU_ENTRIES[state.menu_hot as usize].action;
                        state.menu_open = false;
                        // SAFETY: as above.
                        unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
                        run_action(action);
                    }
                }
                _ => {}
            }
            0
        }
        WM_CLOSE => {
            // SAFETY: the shell asked to close.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_DESTROY => {
            // SAFETY: the window is gone, so the shell is over.
            unsafe { PostQuitMessage(0) };
            0
        }
        WM_TIMER => {
            // The clock in the taskbar needs to tick.
            // SAFETY: as above.
            unsafe { InvalidateRect(hwnd, core::ptr::null(), 0) };
            0
        }
        _ => {
            // SAFETY: no state beyond the arguments.
            unsafe { DefWindowProcW(hwnd, message, wparam, lparam) }
        }
    }
}

/// Do what a menu entry asks.
fn run_action(action: Action) {
    match action {
        Action::Run(program) => {
            // The child runs to completion; when it exits the desktop repaints.
            console::run_program(program, program);
        }
        Action::Exit => {
            // SAFETY: the shell is shutting down.
            unsafe { PostQuitMessage(0) };
        }
        Action::Nothing => {}
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/// Read the names of the files on the desktop.
fn desktop_icons() -> alloc::vec::Vec<alloc::string::String> {
    let mut names = alloc::vec::Vec::new();
    if let Some(entries) =
        kosmos_cmd::files::list("C:\\Documents and Settings\\Administrator\\Desktop")
    {
        for entry in entries {
            if entry.name == "." || entry.name == ".." || entry.is_directory {
                continue;
            }
            names.push(entry.name);
        }
    }
    if names.is_empty() {
        // A desktop with nothing on it looks broken; this is the one item every
        // installation has.
        names.push(alloc::string::String::from("My Computer"));
    }
    names
}

/// A UTF-16, NUL terminated copy of a string, for the API.
fn wide(text: &str) -> alloc::vec::Vec<u16> {
    let mut units: alloc::vec::Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    units
}

#[no_mangle]
pub extern "win64" fn mainCRTStartup(
    _instance: *mut core::ffi::c_void,
    _previous: *mut core::ffi::c_void,
    _command_line: *const u8,
    _show: i32,
) -> i32 {
    let width = unsafe { GetSystemMetrics(SM_CXSCREEN) };
    let height = unsafe { GetSystemMetrics(SM_CYSCREEN) };

    let icons = desktop_icons();
    // SAFETY: single threaded, before the message loop starts.
    unsafe {
        SHELL = Some(Shell {
            window: core::ptr::null_mut(),
            width,
            height,
            menu_open: false,
            start_hot: false,
            menu_hot: -1,
            icons,
        });
    }

    let class_name = wide("Progman");
    let class = WndClass {
        style: 0,
        wndproc,
        cls_extra: 0,
        wnd_extra: 0,
        instance: core::ptr::null_mut(),
        icon: core::ptr::null_mut(),
        cursor: core::ptr::null_mut(),
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: class_name.as_ptr(),
    };
    // SAFETY: the class structure and its name outlive the call.
    if unsafe { RegisterClassW(&class) } == 0 {
        console::println("explorer: cannot register the window class");
        console::exit(1);
    }

    let title = wide("KOSMOS");
    // SAFETY: the class name and title are NUL terminated and outlive the call.
    let window = unsafe {
        CreateWindowExW(
            0,
            class_name.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            0,
            0,
            width,
            height,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    if window.is_null() {
        console::println("explorer: cannot create the desktop window");
        console::exit(1);
    }
    shell().window = window;

    // SAFETY: the window exists.
    unsafe {
        ShowWindow(window, 5);
        UpdateWindow(window);
    }

    // The message loop.  This is the shape of every Windows program.
    let mut message = Msg::zeroed();
    loop {
        // SAFETY: the message structure is a local.
        let result = unsafe { GetMessageW(&mut message, core::ptr::null_mut(), 0, 0) };
        if result <= 0 {
            break;
        }
        // SAFETY: as above.
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }

    console::exit(0)
}

// ---------------------------------------------------------------------------
// Runtime support
// ---------------------------------------------------------------------------

struct ProcessHeap;

unsafe impl GlobalAlloc for ProcessHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        console::heap_alloc(layout.size())
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _layout: Layout) {
        console::heap_free(pointer);
    }
}

#[global_allocator]
static ALLOCATOR: ProcessHeap = ProcessHeap;

#[no_mangle]
pub extern "win64" fn rust_eh_personality() {}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    console::println("explorer.exe: internal error");
    console::exit(1)
}
