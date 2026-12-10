//! Registry subset for the local user's desktop application settings.
#![allow(non_snake_case)]
use crate::{
    base_api::{load_wide, valid},
    module::with_host,
    types::*,
};
use alloc::{
    string::{String, ToString},
    vec::Vec,
};

const FILE: &str = "\\KOSMOS\\SYSTEM32\\CONFIG\\USERREG.DAT";
const ROOT: u32 = 0x80000001;
const READ_VALUE: u32 = 1;
const WRITE_VALUE: u32 = 2;
const SUCCESS: i32 = 0;
const MISSING: i32 = 2;
const DENIED: i32 = 5;
const BAD_HANDLE: i32 = 6;
const INVALID: i32 = 87;
const MORE_DATA: i32 = 234;
const MAX_DATA: usize = 32768;

#[derive(Clone)]
struct Value {
    name: String,
    kind: u32,
    bytes: Vec<u8>,
}
#[derive(Clone)]
struct Key {
    name: String,
    values: Vec<Value>,
    volatile: bool,
}
struct Open {
    slot: usize,
    access: u32,
    handle: usize,
}
struct Registry {
    keys: Vec<Key>,
    open: Vec<Open>,
    next: usize,
}
static mut REGISTRY: Option<Registry> = None;

fn registry() -> &'static mut Registry {
    let slot = unsafe { &mut *core::ptr::addr_of_mut!(REGISTRY) };
    slot.get_or_insert_with(|| Registry {
        keys: with_host(|h| h.read_whole_file(FILE))
            .and_then(|bytes| decode(&bytes))
            .unwrap_or_default(),
        open: Vec::new(),
        next: 0x200000,
    })
}

fn append(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn persist(reg: &Registry) -> bool {
    let mut out = b"KREG\x01".to_vec();
    for key in reg.keys.iter().filter(|key| !key.volatile) {
        append(&mut out, key.name.as_bytes());
        out.extend_from_slice(&(key.values.len() as u32).to_le_bytes());
        for v in &key.values {
            append(&mut out, v.name.as_bytes());
            out.extend_from_slice(&v.kind.to_le_bytes());
            append(&mut out, &v.bytes);
        }
        if out.len() > MAX_DATA {
            return false;
        }
    }
    with_host(|h| h.write_file(FILE, &out))
}

fn decode(data: &[u8]) -> Option<Vec<Key>> {
    fn number(input: &mut &[u8]) -> Option<u32> {
        let (head, tail) = input.split_at_checked(4)?;
        *input = tail;
        Some(u32::from_le_bytes(head.try_into().ok()?))
    }
    fn field<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
        let size = number(input)? as usize;
        let (head, tail) = input.split_at_checked(size)?;
        *input = tail;
        Some(head)
    }
    if data.len() > MAX_DATA {
        return None;
    }
    let mut data = data.strip_prefix(b"KREG\x01")?;
    let mut keys = Vec::new();
    while !data.is_empty() {
        let name = String::from_utf8(field(&mut data)?.to_vec()).ok()?;
        let count = number(&mut data)?;
        let mut values = Vec::new();
        for _ in 0..count {
            let name = String::from_utf8(field(&mut data)?.to_vec()).ok()?;
            let kind = number(&mut data)?;
            let bytes = field(&mut data)?.to_vec();
            values.push(Value { name, kind, bytes });
        }
        keys.push(Key {
            name,
            values,
            volatile: false,
        });
    }
    Some(keys)
}

fn path(reg: &Registry, handle: HANDLE, sub: LPCWSTR) -> Option<String> {
    let mut path = if handle as usize as u32 == ROOT {
        String::new()
    } else {
        let opened = reg.open.iter().find(|o| o.handle == handle as usize)?;
        reg.keys.get(opened.slot)?.name.clone()
    };
    if !sub.is_null() {
        let name = load_wide(sub, 1024)?;
        let name = name.trim_matches('\\');
        if !name.is_empty() {
            if !path.is_empty() {
                path.push('\\');
            }
            path.push_str(name);
        }
    }
    Some(path)
}

fn open(reg: &mut Registry, slot: usize, access: u32, out: *mut HANDLE) {
    let handle = reg.next;
    reg.next += 1;
    reg.open.push(Open {
        slot,
        access,
        handle,
    });
    unsafe { out.write_unaligned(handle as HANDLE) };
}

pub extern "win64" fn RegOpenKeyExW(
    root: HANDLE,
    sub: LPCWSTR,
    options: u32,
    access: u32,
    out: *mut HANDLE,
) -> i32 {
    if options != 0 || !valid(out) {
        return INVALID;
    }
    let reg = registry();
    let Some(name) = path(reg, root, sub) else {
        return BAD_HANDLE;
    };
    let Some(slot) = reg
        .keys
        .iter()
        .position(|k| k.name.eq_ignore_ascii_case(&name))
    else {
        return MISSING;
    };
    open(reg, slot, access, out);
    SUCCESS
}

pub extern "win64" fn RegCreateKeyExW(
    root: HANDLE,
    sub: LPCWSTR,
    reserved: u32,
    _class: LPCWSTR,
    options: u32,
    access: u32,
    _security: LPCVOID,
    out: *mut HANDLE,
    disposition: *mut u32,
) -> i32 {
    if reserved != 0
        || options > 1
        || !valid(out)
        || (!disposition.is_null() && !valid(disposition))
    {
        return INVALID;
    }
    let reg = registry();
    let Some(name) = path(reg, root, sub) else {
        return BAD_HANDLE;
    };
    let (slot, existed) = if let Some(slot) = reg
        .keys
        .iter()
        .position(|k| k.name.eq_ignore_ascii_case(&name))
    {
        (slot, true)
    } else {
        let slot = reg.keys.len();
        reg.keys.push(Key {
            name,
            values: Vec::new(),
            volatile: options == 1,
        });
        if options == 0 && !persist(reg) {
            reg.keys.pop();
            return DENIED;
        }
        (slot, false)
    };
    open(reg, slot, access, out);
    if !disposition.is_null() {
        unsafe { disposition.write_unaligned(if existed { 2 } else { 1 }) };
    }
    SUCCESS
}

pub extern "win64" fn RegCloseKey(key: HANDLE) -> i32 {
    if key as usize as u32 == ROOT {
        return SUCCESS;
    }
    let reg = registry();
    let Some(index) = reg.open.iter().position(|o| o.handle == key as usize) else {
        return BAD_HANDLE;
    };
    reg.open.swap_remove(index);
    SUCCESS
}

fn name(ptr: LPCWSTR) -> Option<String> {
    if ptr.is_null() {
        Some(String::new())
    } else {
        load_wide(ptr, 1024)
    }
}

pub extern "win64" fn RegQueryValueExW(
    key: HANDLE,
    value: LPCWSTR,
    reserved: *mut u32,
    kind: *mut u32,
    data: *mut u8,
    size: *mut u32,
) -> i32 {
    if !reserved.is_null()
        || (!size.is_null() && !valid(size))
        || (!kind.is_null() && !valid(kind))
        || (!data.is_null() && size.is_null())
    {
        return INVALID;
    }
    let Some(name) = name(value) else {
        return INVALID;
    };
    let reg = registry();
    let Some(open) = reg.open.iter().find(|o| o.handle == key as usize) else {
        return BAD_HANDLE;
    };
    if open.access & READ_VALUE == 0 {
        return DENIED;
    }
    let Some(value) = reg.keys[open.slot]
        .values
        .iter()
        .find(|v| v.name.eq_ignore_ascii_case(&name))
    else {
        return MISSING;
    };
    if !kind.is_null() {
        unsafe { kind.write_unaligned(value.kind) };
    }
    if !size.is_null() {
        let capacity = unsafe { size.read_unaligned() };
        unsafe { size.write_unaligned(value.bytes.len() as u32) };
        if !data.is_null() {
            if capacity < value.bytes.len() as u32 {
                return MORE_DATA;
            }
            if !with_host(|h| h.user_buffer(data as usize, value.bytes.len())) {
                return INVALID;
            }
            unsafe {
                core::ptr::copy_nonoverlapping(value.bytes.as_ptr(), data, value.bytes.len())
            };
        }
    }
    SUCCESS
}

fn put(reg: &mut Registry, slot: usize, value: Value) -> bool {
    let key = &mut reg.keys[slot];
    let (index, previous) = if let Some(i) = key
        .values
        .iter()
        .position(|v| v.name.eq_ignore_ascii_case(&value.name))
    {
        (i, Some(core::mem::replace(&mut key.values[i], value)))
    } else {
        key.values.push(value);
        (key.values.len() - 1, None)
    };
    if key.volatile || persist(reg) {
        return true;
    }
    if let Some(previous) = previous {
        reg.keys[slot].values[index] = previous;
    } else {
        reg.keys[slot].values.pop();
    }
    false
}

pub extern "win64" fn RegSetValueExW(
    key: HANDLE,
    value: LPCWSTR,
    reserved: u32,
    kind: u32,
    data: *const u8,
    size: u32,
) -> i32 {
    if reserved != 0
        || size as usize > MAX_DATA
        || (size != 0 && !with_host(|h| h.user_buffer(data as usize, size as usize)))
    {
        return INVALID;
    }
    let Some(name) = name(value) else {
        return INVALID;
    };
    let reg = registry();
    let Some(open) = reg.open.iter().find(|o| o.handle == key as usize) else {
        return BAD_HANDLE;
    };
    if open.access & WRITE_VALUE == 0 {
        return DENIED;
    }
    let slot = open.slot;
    let bytes = if size == 0 {
        Vec::new()
    } else {
        unsafe { core::slice::from_raw_parts(data, size as usize) }.to_vec()
    };
    if put(reg, slot, Value { name, kind, bytes }) {
        SUCCESS
    } else {
        DENIED
    }
}

pub extern "win64" fn GetProfileIntW(section: LPCWSTR, key: LPCWSTR, default: i32) -> u32 {
    let (Some(section), Some(key)) = (load_wide(section, 1024), load_wide(key, 1024)) else {
        return default as u32;
    };
    let path = alloc::format!("Profile\\{section}");
    registry()
        .keys
        .iter()
        .find(|k| k.name.eq_ignore_ascii_case(&path))
        .and_then(|k| k.values.iter().find(|v| v.name.eq_ignore_ascii_case(&key)))
        .and_then(|v| core::str::from_utf8(&v.bytes).ok())
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map_or(default as u32, |v| v as u32)
}

pub extern "win64" fn WriteProfileStringW(section: LPCWSTR, key: LPCWSTR, value: LPCWSTR) -> BOOL {
    let (Some(section), Some(key), Some(text)) = (
        load_wide(section, 1024),
        load_wide(key, 1024),
        load_wide(value, 4096),
    ) else {
        return FALSE;
    };
    let path = alloc::format!("Profile\\{section}");
    let reg = registry();
    let slot = reg
        .keys
        .iter()
        .position(|k| k.name.eq_ignore_ascii_case(&path))
        .unwrap_or_else(|| {
            reg.keys.push(Key {
                name: path.to_string(),
                values: Vec::new(),
                volatile: false,
            });
            reg.keys.len() - 1
        });
    put(
        reg,
        slot,
        Value {
            name: key,
            kind: 1,
            bytes: text.into_bytes(),
        },
    )
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hive_decodes_dword_and_rejects_truncation() {
        let mut bytes = b"KREG\x01".to_vec();
        append(&mut bytes, b"Software\\Test");
        bytes.extend(1u32.to_le_bytes());
        append(&mut bytes, b"Value");
        bytes.extend(4u32.to_le_bytes());
        append(&mut bytes, &56u32.to_le_bytes());
        let keys = decode(&bytes).unwrap();
        assert_eq!(keys[0].name, "Software\\Test");
        assert_eq!(keys[0].values[0].kind, 4);
        assert_eq!(keys[0].values[0].bytes, 56u32.to_le_bytes());
        assert!(decode(&bytes[..bytes.len() - 1]).is_none());
    }
}
