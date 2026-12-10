//! Standard RT_MENU resources and simple modeless menu bars/popups.
#![allow(non_snake_case)]
use crate::{base_api::load_wide, gdi32, module::with_host, types::*, user32};
use alloc::{string::String, vec::Vec};

const MF_POPUP: u32 = 0x10;
const MF_END: u32 = 0x80;
const MF_BYPOSITION: u32 = 0x0400;
const MF_SEPARATOR: u32 = 0x0800;
const MF_DISABLED: u32 = 3;
const MF_CHECKED: u32 = 8;
const BASE: usize = 0x400000;

#[derive(Clone)]
struct Item {
    state: u32,
    text: String,
    id: usize,
}
static mut MENUS: Vec<Option<Vec<Item>>> = Vec::new();

fn menus() -> &'static mut Vec<Option<Vec<Item>>> {
    unsafe { &mut *core::ptr::addr_of_mut!(MENUS) }
}
fn items(menu: usize) -> Option<&'static mut Vec<Item>> {
    menus().get_mut(menu.checked_sub(BASE)?)?.as_mut()
}
fn new(items: Vec<Item>) -> usize {
    let table = menus();
    let i = table.len();
    table.push(Some(items));
    BASE + i
}

struct Template {
    flags: u32,
    id: usize,
    title: String,
    children: Vec<Template>,
}
fn read_template(mut bytes: &[u8]) -> Option<Vec<Template>> {
    fn word(bytes: &mut &[u8]) -> Option<u16> {
        let (head, next) = bytes.split_at_checked(2)?;
        *bytes = next;
        Some(u16::from_le_bytes(head.try_into().ok()?))
    }
    fn level(bytes: &mut &[u8], depth: usize, budget: &mut usize) -> Option<Vec<Template>> {
        if depth > 12 {
            return None;
        }
        let mut out = Vec::new();
        loop {
            *budget = budget.checked_sub(1)?;
            let flags = u32::from(word(bytes)?);
            let id = if flags & MF_POPUP != 0 {
                0
            } else {
                word(bytes)? as usize
            };
            let mut text = Vec::new();
            loop {
                let w = word(bytes)?;
                if w == 0 {
                    break;
                }
                text.push(w);
            }
            let title = String::from_utf16_lossy(&text);
            let children = if flags & MF_POPUP != 0 {
                level(bytes, depth + 1, budget)?
            } else {
                Vec::new()
            };
            out.push(Template {
                flags: flags & !MF_END,
                id,
                title,
                children,
            });
            if flags & MF_END != 0 {
                return Some(out);
            }
        }
    }
    if word(&mut bytes)? != 0 {
        return None;
    } // MENUEX is not the standard template.
    let skipped = word(&mut bytes)? as usize;
    level(&mut bytes.get(skipped..)?, 0, &mut 512)
}

fn install(template: Vec<Template>) -> usize {
    let list = template
        .into_iter()
        .map(|t| Item {
            id: if t.flags & MF_POPUP != 0 {
                install(t.children)
            } else {
                t.id
            },
            state: t.flags,
            text: t.title,
        })
        .collect();
    new(list)
}

pub extern "win64" fn LoadMenuW(module: HINSTANCE, name: LPCWSTR) -> usize {
    let id = name as usize;
    if id == 0 || id > u16::MAX as usize {
        return 0;
    }
    let bytes = with_host(|h| {
        let base = if module.is_null() {
            h.module_base(None)?
        } else {
            module as u64
        };
        h.pe_resource(base, 4, id as u16)
    });
    bytes.as_deref().and_then(read_template).map_or(0, install)
}

pub extern "win64" fn CreatePopupMenu() -> usize {
    new(Vec::new())
}

pub extern "win64" fn AppendMenuW(menu: usize, flags: u32, item: usize, text: LPCWSTR) -> BOOL {
    if flags & MF_POPUP != 0 && (menu == item || items(item).is_none() || contains(item, menu, 0)) {
        return FALSE;
    }
    let title = if flags & MF_SEPARATOR != 0 {
        String::new()
    } else {
        let Some(text) = load_wide(text, 1024) else {
            return FALSE;
        };
        text
    };
    let Some(list) = items(menu) else {
        return FALSE;
    };
    list.push(Item {
        state: flags,
        id: item,
        text: title,
    });
    TRUE
}

fn contains(menu: usize, sub: usize, depth: usize) -> bool {
    if depth > 32 {
        return true;
    }
    items(menu).is_some_and(|list| {
        list.iter()
            .any(|i| i.state & MF_POPUP != 0 && (i.id == sub || contains(i.id, sub, depth + 1)))
    })
}

pub extern "win64" fn DestroyMenu(menu: usize) -> BOOL {
    let Some(index) = menu.checked_sub(BASE) else {
        return FALSE;
    };
    let Some(list) = menus().get_mut(index).and_then(Option::take) else {
        return FALSE;
    };
    for item in list.into_iter().filter(|item| item.state & MF_POPUP != 0) {
        DestroyMenu(item.id);
    }
    TRUE
}

pub extern "win64" fn GetSubMenu(menu: usize, index: i32) -> usize {
    if index < 0 {
        return 0;
    }
    items(menu)
        .and_then(|list| list.get(index as usize))
        .filter(|item| item.state & MF_POPUP != 0)
        .map_or(0, |item| item.id)
}

fn entry(menu: usize, id: usize, flags: u32, depth: usize) -> Option<&'static mut Item> {
    if depth > 32 {
        return None;
    }
    let list = items(menu)?;
    if flags & MF_BYPOSITION != 0 {
        return list.get_mut(id);
    }
    if let Some(i) = list
        .iter()
        .position(|i| i.state & MF_POPUP == 0 && i.id == id)
    {
        return list.get_mut(i);
    }
    // Snapshot the submenu handles before descending; the lookup can revisit
    // the same table.
    let children: Vec<_> = list
        .iter()
        .filter(|i| i.state & MF_POPUP != 0)
        .map(|i| i.id)
        .collect();
    children
        .into_iter()
        .find_map(|sub| entry(sub, id, flags, depth + 1))
}

pub extern "win64" fn CheckMenuItem(menu: usize, item: u32, flags: u32) -> u32 {
    let Some(item) = entry(menu, item as usize, flags, 0) else {
        return u32::MAX;
    };
    let previous = item.state & MF_CHECKED;
    item.state = (item.state & !MF_CHECKED) | (flags & MF_CHECKED);
    previous
}

pub extern "win64" fn EnableMenuItem(menu: usize, item: u32, flags: u32) -> u32 {
    let Some(item) = entry(menu, item as usize, flags, 0) else {
        return u32::MAX;
    };
    let previous = item.state & MF_DISABLED;
    item.state = (item.state & !MF_DISABLED) | (flags & MF_DISABLED);
    previous
}

pub extern "win64" fn GetMenu(hwnd: HWND) -> usize {
    user32::window_menu(hwnd).unwrap_or(0)
}
pub extern "win64" fn SetMenu(hwnd: HWND, menu: usize) -> BOOL {
    if menu != 0 && items(menu).is_none() {
        return FALSE;
    }
    user32::assign_menu(hwnd, menu).into()
}

fn label(text: &str) -> String {
    text.replace('&', "")
}

pub(crate) fn draw_bar(hdc: HDC, area: gdi32::RECT, menu: usize) {
    let Some(list) = items(menu) else {
        return;
    };
    let mut x = area.left + 5;
    gdi32::SetTextColor(hdc, 0);
    for item in list {
        let title = label(&item.text);
        gdi32::draw_text(hdc, x, area.top, &title);
        x += gdi32::text_extent(&title).0 + 14;
    }
}

pub(crate) fn click_bar(hwnd: HWND, menu: usize, x: i32, y: i32, screen_y: i32) -> bool {
    let Some(list) = items(menu) else {
        return false;
    };
    let Some(rect) = user32::window_rect(hwnd) else {
        return false;
    };
    let height = gdi32::line_height();
    if y < height + 5 || y >= 2 * height + 5 {
        return false;
    }
    let mut left = 5;
    let mut chosen = None;
    for item in list.iter() {
        let right = left + gdi32::text_extent(&label(&item.text)).0 + 14;
        if x >= left && x < right && item.state & MF_POPUP != 0 {
            chosen = Some((item.id, left));
            break;
        }
        left = right;
    }
    if let Some((id, left)) = chosen {
        TrackPopupMenu(
            id,
            0,
            rect.left + left,
            screen_y + height,
            0,
            hwnd,
            core::ptr::null(),
        );
        return true;
    }
    false
}

pub extern "win64" fn TrackPopupMenu(
    menu: usize,
    flags: u32,
    x: i32,
    y: i32,
    reserved: i32,
    owner: HWND,
    _ignored: *const gdi32::RECT,
) -> i32 {
    if reserved != 0 || user32::IsWindow(owner) == FALSE {
        return 0;
    }
    user32::SendMessageW(owner, 0x0211, 1, 0); // WM_ENTERMENULOOP
    let mut active = menu;
    let mut selected = 0;
    while let Some(list) = items(active).map(|list| list.clone()) {
        if list.is_empty() {
            break;
        }
        let font = gdi32::line_height() + 4;
        let width = list
            .iter()
            .map(|i| gdi32::text_extent(&label(&i.text)).0 + 35)
            .max()
            .unwrap_or(35);
        let height = (list.len() as i32).saturating_mul(font);
        let (sw, sh) = with_host(|h| h.screen_size());
        let left = x.clamp(0, (sw as i32 - width).max(0));
        let top = y.clamp(0, (sh as i32 - height).max(0));
        let area = gdi32::RECT::new(left, top, left + width, top + height);
        let dc = gdi32::GetDC(core::ptr::null_mut());
        let mut highlighted = 0;
        let mut previous_down = true;
        let picked = loop {
            gdi32::fill(dc, area, 0xf0f0f0);
            gdi32::frame(dc, area, 0x606060);
            for (row, item) in list.iter().enumerate() {
                let iy = top + row as i32 * font;
                if row == highlighted {
                    gdi32::fill(
                        dc,
                        gdi32::RECT::new(left + 1, iy + 1, area.right - 1, iy + font),
                        0xd7b792,
                    );
                }
                gdi32::SetBkMode(dc, gdi32::background::TRANSPARENT);
                gdi32::SetTextColor(
                    dc,
                    if item.state & MF_DISABLED != 0 {
                        0x808080
                    } else {
                        0
                    },
                );
                if item.state & MF_SEPARATOR != 0 || item.text.is_empty() {
                    gdi32::fill(
                        dc,
                        gdi32::RECT::new(
                            left + 4,
                            iy + font / 2,
                            area.right - 3,
                            iy + font / 2 + 1,
                        ),
                        0x888888,
                    );
                } else {
                    if item.state & MF_CHECKED != 0 {
                        gdi32::draw_text(dc, left + 3, iy + 2, "✓");
                    }
                    gdi32::draw_text(dc, left + 16, iy + 2, &label(&item.text));
                }
            }
            if let Some(key) = with_host(|h| h.poll_key()) {
                match key.character {
                    0x1b => break None,
                    b'\r' | b'\n' => break list.get(highlighted),
                    b'\t' => highlighted = (highlighted + 1) % list.len(),
                    _ => {}
                }
            }
            let pointer = with_host(|h| h.pointer());
            let inside = area.contains(pointer.x as i32, pointer.y as i32);
            if inside && (pointer.moved || pointer.clicked) {
                highlighted = (pointer.y as i32 - top) as usize / font as usize;
            }
            if !previous_down && pointer.left {
                break if inside { list.get(highlighted) } else { None };
            }
            previous_down = pointer.left;
            crate::host::idle();
        };
        gdi32::ReleaseDC(owner, dc);
        let Some(item) = picked else {
            break;
        };
        if item.state & (MF_DISABLED | MF_SEPARATOR) != 0 || item.text.is_empty() {
            break;
        }
        if item.state & MF_POPUP != 0 {
            active = item.id;
            continue;
        }
        selected = item.id;
        break;
    }
    user32::SendMessageW(owner, 0x0212, 1, 0); // WM_EXITMENULOOP
    user32::InvalidateRect(owner, core::ptr::null(), TRUE);
    if flags & 0x0100 != 0 {
        return selected as i32;
    } // TPM_RETURNCMD
    if selected != 0 {
        user32::PostMessageW(owner, 0x111, selected, 0);
    }
    (selected != 0).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standard_menu_with_one_child() {
        let words = [0u16, 0, 0x90, b'V' as u16, 0, 0x80, 42, b'X' as u16, 0];
        let bytes: Vec<_> = words.into_iter().flat_map(u16::to_le_bytes).collect();
        let menu = read_template(&bytes).unwrap();
        assert_eq!(menu[0].children[0].id, 42);
        assert!(read_template(&bytes[..bytes.len() - 1]).is_none());
    }
}
