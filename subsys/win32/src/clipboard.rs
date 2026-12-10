//! Session-local Win32 clipboard and global-memory handles.
#![allow(non_snake_case)]
use crate::{
    kernel32::SetLastError,
    msvcrt::{c_free, c_malloc},
    types::*,
};
use alloc::vec::Vec;

struct Block {
    id: usize,
    ptr: usize,
    size: usize,
    locks: u8,
    movable: bool,
    clipboard: bool,
}
struct Clipboard {
    owner: Option<usize>,
    contents: Vec<(u32, usize)>,
    blocks: Vec<Block>,
    next: usize,
}
static mut SESSION: Clipboard = Clipboard {
    owner: None,
    contents: Vec::new(),
    blocks: Vec::new(),
    next: 0x500000,
};
fn state() -> &'static mut Clipboard {
    unsafe { &mut *core::ptr::addr_of_mut!(SESSION) }
}

pub extern "win64" fn GlobalAlloc(flags: u32, bytes: usize) -> HANDLE {
    if flags & !0x42 != 0 {
        SetLastError(87);
        return core::ptr::null_mut();
    }
    let pointer = c_malloc(bytes);
    if pointer.is_null() {
        SetLastError(8);
        return core::ptr::null_mut();
    }
    if flags & 0x40 != 0 {
        unsafe { pointer.cast::<u8>().write_bytes(0, bytes.max(1)) };
    }
    let clipboard = state();
    let movable = flags & 2 != 0;
    let id = if movable {
        clipboard.next += 1;
        clipboard.next
    } else {
        pointer as usize
    };
    clipboard.blocks.push(Block {
        id,
        ptr: pointer as usize,
        size: bytes,
        locks: 0,
        movable,
        clipboard: false,
    });
    id as HANDLE
}
pub extern "win64" fn GlobalLock(handle: HANDLE) -> LPVOID {
    let Some(block) = state()
        .blocks
        .iter_mut()
        .find(|block| block.id == handle as usize)
    else {
        SetLastError(6);
        return core::ptr::null_mut();
    };
    if block.size == 0 {
        SetLastError(158);
        return core::ptr::null_mut();
    }
    if block.movable {
        block.locks = block.locks.saturating_add(1);
    }
    block.ptr as LPVOID
}
pub extern "win64" fn GlobalUnlock(handle: HANDLE) -> BOOL {
    let Some(block) = state()
        .blocks
        .iter_mut()
        .find(|block| block.id == handle as usize)
    else {
        SetLastError(6);
        return FALSE;
    };
    if !block.movable || block.locks == 0 {
        SetLastError(158);
        return FALSE;
    }
    block.locks -= 1;
    SetLastError(0);
    (block.locks > 0).into()
}
pub extern "win64" fn GlobalFree(handle: HANDLE) -> HANDLE {
    if handle.is_null() {
        return handle;
    }
    let s = state();
    let Some(which) = s.blocks.iter().position(|b| b.id == handle as usize) else {
        SetLastError(6);
        return handle;
    };
    if s.blocks[which].clipboard {
        SetLastError(5);
        return handle;
    }
    let block = s.blocks.swap_remove(which);
    c_free(block.ptr as LPVOID);
    core::ptr::null_mut()
}
pub extern "win64" fn OpenClipboard(window: HWND) -> BOOL {
    if !window.is_null() && crate::user32::IsWindow(window) == FALSE {
        SetLastError(1400);
        return FALSE;
    }
    let s = state();
    if s.owner.is_some() {
        SetLastError(5);
        return FALSE;
    }
    s.owner = Some(window as usize);
    TRUE
}
pub extern "win64" fn CloseClipboard() -> BOOL {
    if state().owner.take().is_none() {
        SetLastError(1418);
        return FALSE;
    }
    TRUE
}
pub extern "win64" fn EmptyClipboard() -> BOOL {
    let s = state();
    if s.owner.is_none() {
        SetLastError(1418);
        return FALSE;
    }
    s.contents.clear();
    let mut i = 0;
    while i < s.blocks.len() {
        if s.blocks[i].clipboard {
            let b = s.blocks.swap_remove(i);
            c_free(b.ptr as LPVOID);
        } else {
            i += 1;
        }
    }
    TRUE
}
pub extern "win64" fn GetClipboardData(format: u32) -> HANDLE {
    let s = state();
    if s.owner.is_none() {
        SetLastError(1418);
        return core::ptr::null_mut();
    }
    s.contents
        .iter()
        .find(|(kind, _)| *kind == format)
        .map_or(core::ptr::null_mut(), |(_, data)| *data as HANDLE)
}
pub extern "win64" fn IsClipboardFormatAvailable(format: u32) -> BOOL {
    state()
        .contents
        .iter()
        .any(|(kind, _)| *kind == format)
        .into()
}
pub extern "win64" fn SetClipboardData(format: u32, handle: HANDLE) -> HANDLE {
    let s = state();
    // CF_TEXT and CF_UNICODETEXT are HGLOBAL-backed in this implementation.
    if s.owner.is_none() || !matches!(format, 1 | 13) {
        SetLastError(87);
        return core::ptr::null_mut();
    }
    let id = handle as usize;
    let Some(b) = s.blocks.iter_mut().find(|b| b.id == id) else {
        SetLastError(6);
        return core::ptr::null_mut();
    };
    if !b.movable || b.locks != 0 {
        SetLastError(87);
        return core::ptr::null_mut();
    }
    b.clipboard = true;
    if let Some((_, old)) = s.contents.iter_mut().find(|(kind, _)| *kind == format) {
        let retired = core::mem::replace(old, id);
        if retired != id && !s.contents.iter().any(|(_, id)| *id == retired) {
            if let Some(i) = s.blocks.iter().position(|b| b.id == retired) {
                let b = s.blocks.swap_remove(i);
                c_free(b.ptr as LPVOID);
            }
        }
    } else {
        s.contents.push((format, id));
    }
    handle
}
