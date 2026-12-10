//! Shell and standard image resources used by desktop dialogs.
#![allow(non_snake_case)]
use crate::{base_api::load_wide, gdi32, module::with_host, types::*, user32};
use alloc::vec::Vec;

/// Comctl v6 startup contract: the DLL is already mapped. In this version the
/// legacy function intentionally has no effect; standard dialog controls are
/// supplied by USER32, not dynamically registered by this entry point.
pub extern "win64" fn InitCommonControls() {}

pub extern "win64" fn ShellAboutW(owner: HWND, app: LPCWSTR, other: LPCWSTR, _icon: HANDLE) -> i32 {
    let Some(app) = load_wide(app, 1024) else {
        return 0;
    };
    let name = app.split('#').next().unwrap_or(&app);
    let additional = load_wide(other, 1024).unwrap_or_default();
    let caption: Vec<_> = alloc::format!("About {name}")
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    let text: Vec<_> = alloc::format!("{name}\n{additional}\nRunning on KOSMOS")
        .encode_utf16()
        .chain(core::iter::once(0))
        .collect();
    user32::MessageBoxW(owner, text.as_ptr(), caption.as_ptr(), 0)
}

struct Icon {
    module: u64,
    id: u16,
    requested: (i32, i32),
    data: Vec<u8>,
}
static mut ICONS: Vec<Icon> = Vec::new();
const ICON_BASE: usize = 0x600000;

pub extern "win64" fn LoadImageW(
    module: HINSTANCE,
    name: LPCWSTR,
    kind: u32,
    width: i32,
    height: i32,
    flags: u32,
) -> HANDLE {
    let id = name as usize;
    if kind != 1 || id == 0 || id > u16::MAX as usize || width < 0 || height < 0 {
        return core::ptr::null_mut();
    }
    let (width, height) = (
        if width == 0 { 32 } else { width },
        if height == 0 { 32 } else { height },
    );
    let base = if module.is_null() {
        with_host(|h| h.module_base(None)).unwrap_or(0)
    } else {
        module as u64
    };
    let icons = unsafe { &mut *core::ptr::addr_of_mut!(ICONS) };
    if flags & 0x8000 != 0 {
        if let Some(i) = icons
            .iter()
            .position(|i| i.module == base && i.id == id as u16 && i.requested == (width, height))
        {
            return (ICON_BASE + i) as HANDLE;
        }
    }
    let Some(group) = with_host(|h| h.pe_resource(base, 14, id as u16)) else {
        return core::ptr::null_mut();
    };
    let Some(head) = group.get(..6) else {
        return core::ptr::null_mut();
    };
    if head[..4] != [0, 0, 1, 0] {
        return core::ptr::null_mut();
    }
    let count = u16::from_le_bytes([head[4], head[5]]) as usize;
    let dim = |v: u8| if v == 0 { 256 } else { i32::from(v) };
    let Some(best) = group[6..]
        .chunks_exact(14)
        .take(count)
        .min_by_key(|e| (dim(e[0]) - width).abs() + (dim(e[1]) - height).abs())
    else {
        return core::ptr::null_mut();
    };
    let inner = u16::from_le_bytes([best[12], best[13]]);
    let Some(data) = with_host(|h| h.pe_resource(base, 3, inner)) else {
        return core::ptr::null_mut();
    };
    if icons.len() >= 128 {
        return core::ptr::null_mut();
    }
    let handle = (ICON_BASE + icons.len()) as HANDLE;
    icons.push(Icon {
        module: base,
        id: id as u16,
        requested: (width, height),
        data,
    });
    handle
}

/// Draw a 32-bit uncompressed DIB icon, downsampled to the caption cell.
pub(crate) fn draw_icon(hdc: HDC, handle: usize, x: i32, y: i32, size: i32) -> bool {
    if !(1..=64).contains(&size) {
        return false;
    }
    let table = unsafe { &*core::ptr::addr_of!(ICONS) };
    let Some(icon) = handle.checked_sub(ICON_BASE).and_then(|i| table.get(i)) else {
        return false;
    };
    let data = &icon.data;
    let dword = |i| {
        data.get(i..i + 4)
            .and_then(|x| <[u8; 4]>::try_from(x).ok())
            .map(u32::from_le_bytes)
    };
    let (Some(h), Some(w), Some(rows), Some(format), Some(encoding)) =
        (dword(0), dword(4), dword(8), dword(12), dword(16))
    else {
        return false;
    };
    let rows = rows / 2;
    if h < 40
        || !(1..=256).contains(&w)
        || !(1..=256).contains(&rows)
        || encoding != 0
        || format != 0x00200001
    {
        return false;
    }
    let Some(bits) = data
        .get(h as usize..)
        .and_then(|b| b.get(..(w * rows * 4) as usize))
    else {
        return false;
    };
    for iy in 0..size {
        for ix in 0..size {
            let at = (((rows - 1 - iy as u32 * rows / size as u32) * w
                + ix as u32 * w / size as u32)
                * 4) as usize;
            if bits[at + 3] >= 128 {
                let colour = u32::from(bits[at + 2])
                    | (u32::from(bits[at + 1]) << 8)
                    | (u32::from(bits[at]) << 16);
                gdi32::fill(
                    hdc,
                    gdi32::RECT::new(x + ix, y + iy, x + ix + 1, y + iy + 1),
                    colour,
                );
            }
        }
    }
    true
}
