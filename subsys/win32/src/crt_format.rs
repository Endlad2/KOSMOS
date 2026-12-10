//! Wide formatting/scanning for the MSVCRT Win64 ABI.
use crate::{base_api::load_wide, module::with_host, types::*};
use alloc::{
    format,
    string::{String, ToString},
    vec::Vec,
};

#[derive(Default)]
struct Format {
    left: bool,
    plus: bool,
    space: bool,
    zero: bool,
    alt: bool,
    width: usize,
    precision: Option<usize>,
    wide_int: bool,
    short: bool,
}
fn decimal(input: &mut core::iter::Peekable<core::str::Chars<'_>>) -> Option<usize> {
    let mut value = 0usize;
    while let Some(d) = input.peek().and_then(|c| c.to_digit(10)) {
        input.next();
        value = value.checked_mul(10)?.checked_add(d as usize)?;
        if value > 32768 {
            return None;
        }
    }
    Some(value)
}

fn scientific(value: f64, precision: usize, alternate: bool) -> String {
    let text = format!("{value:.precision$e}");
    let Some((mantissa, exponent)) = text.split_once('e') else {
        return text;
    };
    let exponent: i32 = exponent.parse().unwrap_or(0);
    format!(
        "{mantissa}{}e{exponent:+04}",
        if alternate && precision == 0 { "." } else { "" }
    )
}

fn show(
    template: &str,
    mut next: impl FnMut() -> Option<u64>,
    mut string: impl FnMut(u64, bool) -> Option<String>,
) -> Option<String> {
    let mut input = template.chars().peekable();
    let mut output = String::new();
    while let Some(c) = input.next() {
        if c != '%' {
            output.push(c);
            continue;
        }
        if input.peek() == Some(&'%') {
            input.next();
            output.push('%');
            continue;
        }
        let mut f = Format::default();
        loop {
            match input.peek()? {
                '-' => f.left = true,
                '+' => f.plus = true,
                ' ' => f.space = true,
                '0' => f.zero = true,
                '#' => f.alt = true,
                _ => break,
            }
            input.next();
        }
        f.width = if input.peek() == Some(&'*') {
            input.next();
            let width = next()? as i32;
            f.left |= width < 0;
            width.unsigned_abs() as usize
        } else {
            decimal(&mut input)?
        };
        if input.peek() == Some(&'.') {
            input.next();
            f.precision = if input.peek() == Some(&'*') {
                input.next();
                let v = next()? as i32;
                if v < 0 {
                    None
                } else {
                    Some(v as usize)
                }
            } else {
                Some(decimal(&mut input)?)
            };
        }
        if f.width > 32768 || f.precision.is_some_and(|p| p > 32768) {
            return None;
        }
        match input.peek() {
            Some('I') => {
                input.next();
                let a = input.next()?;
                let b = input.next()?;
                if (a, b) == ('6', '4') {
                    f.wide_int = true;
                } else if (a, b) != ('3', '2') {
                    return None;
                }
            }
            Some('l') => {
                input.next();
                if input.peek() == Some(&'l') {
                    f.wide_int = true;
                    input.next();
                }
            }
            Some('h') => {
                input.next();
                f.short = true;
            }
            Some('z' | 'j' | 't') => {
                input.next();
                f.wide_int = true;
            }
            Some('L') => {
                input.next();
            }
            _ => {}
        }
        let conversion = input.next()?;
        let bits = next()?;
        let integer = if f.wide_int {
            bits
        } else if f.short {
            bits as u16 as u64
        } else {
            bits as u32 as u64
        };
        let mut sign = "";
        let mut prefix = "";
        let mut body = match conversion {
            'd' | 'i' => {
                let v = if f.wide_int {
                    bits as i64
                } else if f.short {
                    bits as i16 as i64
                } else {
                    bits as i32 as i64
                };
                sign = if v < 0 {
                    "-"
                } else if f.plus {
                    "+"
                } else if f.space {
                    " "
                } else {
                    ""
                };
                if f.precision == Some(0) && v == 0 {
                    String::new()
                } else {
                    v.unsigned_abs().to_string()
                }
            }
            'u' | 'o' | 'x' | 'X' => {
                if f.alt && integer != 0 {
                    prefix = match conversion {
                        'o' => "0",
                        'x' => "0x",
                        'X' => "0X",
                        _ => "",
                    };
                }
                if integer == 0 && f.precision == Some(0) {
                    if f.alt && conversion == 'o' {
                        "0".into()
                    } else {
                        String::new()
                    }
                } else {
                    match conversion {
                        'u' => integer.to_string(),
                        'o' => format!("{integer:o}"),
                        'x' => format!("{integer:x}"),
                        _ => format!("{integer:X}"),
                    }
                }
            }
            'p' => format!("{bits:016X}"),
            'c' | 'C' => core::char::from_u32(bits as u16 as u32)
                .unwrap_or('\u{fffd}')
                .to_string(),
            's' | 'S' => string(bits, conversion == 'S' || f.short)?
                .chars()
                .take(f.precision.unwrap_or(usize::MAX))
                .collect(),
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                let value = f64::from_bits(bits);
                sign = if value.is_sign_negative() {
                    "-"
                } else if f.plus {
                    "+"
                } else if f.space {
                    " "
                } else {
                    ""
                };
                let p = f.precision.unwrap_or(6).min(362);
                let magnitude = value.abs();
                let mut s = match conversion {
                    'e' | 'E' => scientific(magnitude, p, f.alt),
                    'f' | 'F' => {
                        let mut s = format!("{magnitude:.p$}");
                        if f.alt && p == 0 && magnitude.is_finite() {
                            s.push('.');
                        }
                        s
                    }
                    _ => {
                        let p = p.max(1);
                        let expo = scientific(magnitude, p - 1, f.alt);
                        let exp = expo
                            .split_once('e')
                            .and_then(|(_, e)| e.parse::<i32>().ok())
                            .unwrap_or(0);
                        let using_exp = exp < -4 || exp >= p as i32;
                        let mut s = if using_exp {
                            expo
                        } else {
                            let decimals = (p as i32 - 1 - exp).max(0) as usize;
                            format!("{magnitude:.decimals$}")
                        };
                        if !f.alt {
                            let exp_start = s.find('e').unwrap_or(s.len());
                            let suffix = s.split_off(exp_start);
                            if s.contains('.') {
                                while s.ends_with('0') {
                                    s.pop();
                                }
                                if s.ends_with('.') {
                                    s.pop();
                                }
                            }
                            s.push_str(&suffix);
                        }
                        s
                    }
                };
                if conversion.is_ascii_uppercase() {
                    s.make_ascii_uppercase();
                }
                s
            }
            _ => return None,
        };
        let int = matches!(conversion, 'd' | 'i' | 'u' | 'o' | 'x' | 'X');
        if int {
            if let Some(p) = f.precision {
                if body.len() < p {
                    body = format!("{}{}", "0".repeat(p - body.len()), body);
                }
                f.zero = false;
            }
        }
        let text = matches!(conversion, 'c' | 'C' | 's' | 'S');
        let pad = f
            .width
            .saturating_sub(sign.len() + prefix.len() + body.encode_utf16().count());
        if !f.left && (!f.zero || text) {
            output.extend(core::iter::repeat_n(' ', pad));
        }
        output.push_str(sign);
        output.push_str(prefix);
        if !f.left && f.zero && !text {
            output.extend(core::iter::repeat_n('0', pad));
        }
        output.push_str(&body);
        if f.left {
            output.extend(core::iter::repeat_n(' ', pad));
        }
        if output.len() > 262144 {
            return None;
        }
    }
    Some(output)
}

pub extern "win64" fn vsnwprintf(out: LPWSTR, count: usize, format: LPCWSTR, args: usize) -> i32 {
    if count > 32768 || !with_host(|h| h.user_buffer(out as usize, count * 2)) {
        return -1;
    }
    let Some(format) = load_wide(format, 32768) else {
        return -1;
    };
    let mut offset = 0usize;
    let Some(rendered) = show(
        &format,
        || {
            let address = args.checked_add(offset)?;
            offset += 8;
            if !with_host(|h| h.user_buffer(address, 8)) {
                return None;
            }
            Some(unsafe { (address as *const u64).read_unaligned() })
        },
        |addr, narrow| {
            if addr == 0 {
                return Some("(null)".into());
            }
            if !narrow {
                return load_wide(addr as LPCWSTR, 32768);
            }
            let mut s = String::new();
            for index in 0..32768 {
                let at = (addr as usize).checked_add(index)?;
                if !with_host(|h| h.user_buffer(at, 1)) {
                    return None;
                }
                let byte = unsafe { *(at as *const u8) };
                if byte == 0 {
                    return Some(s);
                }
                s.push(char::from(byte));
            }
            None
        },
    ) else {
        return -1;
    };
    let length = rendered.encode_utf16().count();
    for (i, u) in rendered
        .encode_utf16()
        .chain(core::iter::once(0))
        .take(count)
        .enumerate()
    {
        unsafe { out.add(i).write_unaligned(u) };
    }
    if length > count {
        -1
    } else {
        length as i32
    }
}

fn float_prefix(text: &str) -> Option<(usize, f64)> {
    let b = text.as_bytes();
    let mut p = usize::from(matches!(b.first(), Some(b'+' | b'-')));
    let start = p;
    while b.get(p).is_some_and(u8::is_ascii_digit) {
        p += 1;
    }
    let integer = p - start;
    let mut fractional = 0;
    if b.get(p) == Some(&b'.') {
        p += 1;
        let q = p;
        while b.get(p).is_some_and(u8::is_ascii_digit) {
            p += 1;
        }
        fractional = p - q;
    }
    if integer + fractional == 0 {
        return None;
    }
    if matches!(b.get(p), Some(b'e' | b'E')) {
        let before = p;
        p += 1;
        if matches!(b.get(p), Some(b'+' | b'-')) {
            p += 1;
        }
        let q = p;
        while b.get(p).is_some_and(u8::is_ascii_digit) {
            p += 1;
        }
        if q == p {
            p = before;
        }
    }
    Some((p, text[..p].parse().ok()?))
}

pub extern "win64" fn swscanf(
    input: LPCWSTR,
    format: LPCWSTR,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
    a6: usize,
    a7: usize,
) -> i32 {
    let (Some(input), Some(format)) = (load_wide(input, 32768), load_wide(format, 32768)) else {
        return -1;
    };
    let mut input = input.as_str();
    let mut fmt = format.chars().peekable();
    let mut outputs = [a0, a1, a2, a3, a4, a5, a6, a7].into_iter();
    let mut matched = 0;
    while let Some(c) = fmt.next() {
        if c.is_whitespace() {
            input = input.trim_start();
            continue;
        }
        if c != '%' || fmt.peek() == Some(&'%') {
            if c == '%' {
                fmt.next();
            }
            let Some(remainder) = input.strip_prefix(c) else {
                break;
            };
            input = remainder;
            continue;
        }
        let suppress = fmt.peek() == Some(&'*');
        if suppress {
            fmt.next();
        }
        let Some(width) = decimal(&mut fmt) else {
            break;
        };
        let mut long = false;
        let mut long_long = false;
        if fmt.peek() == Some(&'l') {
            fmt.next();
            long = true;
            if fmt.peek() == Some(&'l') {
                fmt.next();
                long_long = true;
            }
        }
        if fmt.peek() == Some(&'I') {
            fmt.next();
            long_long = fmt.next() == Some('6') && fmt.next() == Some('4');
        }
        let Some(kind) = fmt.next() else {
            break;
        };
        if kind != 'c' {
            input = input.trim_start();
        }
        if input.is_empty() {
            return if matched == 0 { -1 } else { matched };
        }
        let end = if width == 0 {
            input.len()
        } else {
            input
                .char_indices()
                .nth(width)
                .map_or(input.len(), |(o, _)| o)
        };
        let field = &input[..end];
        let (used, bytes): (usize, Vec<u8>) = match kind {
            'f' | 'F' | 'e' | 'E' | 'g' | 'G' => {
                let Some((used, v)) = float_prefix(field) else {
                    break;
                };
                (
                    used,
                    if long {
                        v.to_le_bytes().to_vec()
                    } else {
                        (v as f32).to_le_bytes().to_vec()
                    },
                )
            }
            'd' | 'i' | 'u' | 'o' | 'x' | 'X' => {
                let negative = field.starts_with('-');
                let sign_len = usize::from(field.starts_with(['-', '+']));
                let mut number = &field[sign_len..];
                let base = match kind {
                    'o' => 8,
                    'X' | 'x' => 16,
                    'i' if number.starts_with("0x") => 16,
                    'i' if number.starts_with('0') => 8,
                    _ => 10,
                };
                let mut prefix = 0;
                if base == 16
                    && number.starts_with(["0x", "0X"][usize::from(number.starts_with("0X"))])
                {
                    number = &number[2..];
                    prefix = 2;
                }
                let used = number
                    .bytes()
                    .take_while(|b| char::from(*b).is_digit(base))
                    .count();
                if used == 0 {
                    break;
                }
                let Ok(mut v) = u64::from_str_radix(&number[..used], base) else {
                    break;
                };
                if negative {
                    v = v.wrapping_neg();
                }
                (
                    used + sign_len + prefix,
                    if long_long {
                        v.to_le_bytes().to_vec()
                    } else {
                        (v as u32).to_le_bytes().to_vec()
                    },
                )
            }
            's' | 'c' => {
                let chosen = if kind == 'c' {
                    let n = width.max(1);
                    &field[..field.char_indices().nth(n).map_or(field.len(), |(i, _)| i)]
                } else {
                    field.split_whitespace().next().unwrap_or("")
                };
                if chosen.is_empty() {
                    break;
                }
                let mut bytes = Vec::new();
                for unit in chosen.encode_utf16() {
                    bytes.extend_from_slice(&unit.to_le_bytes());
                }
                if kind == 's' {
                    bytes.extend_from_slice(&[0, 0]);
                }
                (chosen.len(), bytes)
            }
            _ => break,
        };
        input = &input[used..];
        if !suppress {
            let Some(dest) = outputs.next() else {
                break;
            };
            if !with_host(|h| h.user_buffer(dest, bytes.len())) {
                break;
            }
            unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), dest as *mut u8, bytes.len()) };
            matched += 1;
        }
    }
    matched
}

#[cfg(test)]
mod tests {
    #[test]
    fn calculator_float_formats() {
        let mut args = [8, 2, 56.0f64.to_bits()].into_iter();
        assert_eq!(
            super::show("%#*.*f", || args.next(), |_, _| None).as_deref(),
            Some("   56.00")
        );
        let mut args = [3, 0].into_iter();
        assert_eq!(
            super::show("%#.*e", || args.next(), |_, _| None).as_deref(),
            Some("0.000e+000")
        );
        assert_eq!(super::float_prefix("-12.50e+2x"), Some((9, -1250.0)));
    }
}
