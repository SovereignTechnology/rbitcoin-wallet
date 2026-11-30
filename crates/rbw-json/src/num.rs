//! Numbers: the checks and conversions around a number's text.
//!
//! Core leans on the C++ library for these (`std::from_chars`, an `ostringstream`, an `istringstream`).
//! The ports below say which library behaviour they copy; where libstdc++ and libc++ differ they follow
//! libstdc++ on glibc, which is what Core's Linux release binaries are built with.

use crate::token::{Lexed, Tok, get_json_token, json_isspace};

/// `validNumStr` (`core:src/univalue/lib/univalue.cpp:38`): whether the FIRST token of `s` is a number.
/// Core does not ask that the token be all of `s`.
pub(crate) fn valid_num_str(s: &[u8]) -> bool {
    matches!(get_json_token(s, 0, None), Lexed::Tok(Tok::Number, _, _))
}

/// What `oss << std::setprecision(16) << value` writes (`core:src/univalue/lib/univalue.cpp:79`): C's
/// `%.16g`, since the stream's float field is unset.
///
/// `%.16g` takes the 16 significant digits of the `%.15e` form and its exponent X, prints them in fixed
/// notation when `-4 <= X < 16` and in exponent notation otherwise, and then drops trailing zeros of the
/// fraction and a decimal point with nothing after it. Rust's `{:.15e}` gives the same digits as C's
/// `%.15e`: both round the exact binary value, ties to even.
pub(crate) fn format_g16(value: f64) -> String {
    const PRECISION: i32 = 16;

    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_nan() {
        return format!("{sign}nan");
    }
    if value.is_infinite() {
        return format!("{sign}inf");
    }

    // "d.ddddddddddddddde-7": 16 digits and a decimal exponent
    let scientific = format!("{:.15e}", value.abs());
    let (mantissa, exponent) = scientific
        .split_once('e')
        .unwrap_or((scientific.as_str(), "0"));
    let exponent: i32 = exponent.parse().unwrap_or(0);
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();

    let mut out = String::from(sign);
    if (-4..PRECISION).contains(&exponent) {
        // style f
        let (int_part, frac_part) = if exponent >= 0 {
            let int_len = usize::try_from(exponent).unwrap_or(0) + 1;
            digits
                .split_at_checked(int_len)
                .unwrap_or((digits.as_str(), ""))
        } else {
            ("0", digits.as_str())
        };
        out.push_str(int_part);
        let leading_zeros = usize::try_from(-1 - exponent).unwrap_or(0);
        let frac_part = frac_part.trim_end_matches('0');
        if !frac_part.is_empty() {
            out.push('.');
            out.extend(std::iter::repeat_n('0', leading_zeros));
            out.push_str(frac_part);
        }
    } else {
        // style e
        let (int_part, frac_part) = digits.split_at_checked(1).unwrap_or((digits.as_str(), ""));
        out.push_str(int_part);
        let frac_part = frac_part.trim_end_matches('0');
        if !frac_part.is_empty() {
            out.push('.');
            out.push_str(frac_part);
        }
        out.push('e');
        out.push(if exponent < 0 { '-' } else { '+' });
        out.push_str(&format!("{:02}", exponent.unsigned_abs()));
    }
    out
}

mod sealed {
    pub trait Sealed {}
}

/// An integer type that [`Value::get_int`](crate::Value::get_int) can produce: `i8` to `i64` and `u8` to
/// `u64`. Sealed.
pub trait JsonInt: sealed::Sealed + Sized {
    /// `std::from_chars(first, last, value)` in base 10, with Core's demand that it use all of `text` and
    /// report no error (`core:src/univalue/include/univalue.h:148`): digits, with a leading `-` for a
    /// signed type only. No `+`, no whitespace, no fraction, no exponent; leading zeros are fine.
    fn from_chars(text: &[u8]) -> Option<Self>;
}

/// The value of `text` if it is `-?[0-9]+` (the `-` only when `signed`) and fits 64 bits.
fn parse_integer(text: &[u8], signed: bool) -> Option<i128> {
    let (negative, digits) = match text.split_first() {
        Some((b'-', rest)) if signed => (true, rest),
        _ => (false, text),
    };
    if digits.is_empty() {
        return None;
    }
    let mut magnitude: u64 = 0;
    for &ch in digits {
        if !ch.is_ascii_digit() {
            return None;
        }
        magnitude = magnitude
            .checked_mul(10)?
            .checked_add(u64::from(ch - b'0'))?;
    }
    let value = i128::from(magnitude);
    Some(if negative { -value } else { value })
}

macro_rules! impl_json_int {
    ($($int:ty: $signed:expr),* $(,)?) => {$(
        impl sealed::Sealed for $int {}
        impl JsonInt for $int {
            fn from_chars(text: &[u8]) -> Option<Self> {
                <$int>::try_from(parse_integer(text, $signed)?).ok()
            }
        }
    )*};
}

impl_json_int!(i8: true, i16: true, i32: true, i64: true, u8: false, u16: false, u32: false, u64: false);

/// `ParseDouble` (`core:src/univalue/lib/univalue_get.cpp:29`) with `ParsePrechecks`
/// (`core:src/univalue/lib/univalue_get.cpp:18`).
///
/// After Core's own checks comes `text >> result` on an `istringstream` in the classic locale, followed by
/// `!text.eof() || text.fail()`. This models libstdc++'s `num_get`: it collects an optional sign, digits
/// (a run of leading zeros as one), one decimal point and one exponent with an optional sign, stops at
/// the first byte that fits none of those, and hands what it collected to `strtod`. The read fails when
/// `strtod` does not take all of it or returns an infinity; underflow to zero or to a subnormal is not a
/// failure there (it is in libc++). Core then also fails unless the stream was read to its end.
///
/// For a number token as [`Value::read`](crate::Value::read) stores it this comes to: the correctly
/// rounded double, or `None` when that is infinite. Rust's `f64` parser rounds as `strtod` does.
pub(crate) fn parse_double(text: &[u8]) -> Option<f64> {
    // ParsePrechecks: not empty, no padding, no embedded NUL
    let (first, last) = (*text.first()?, *text.last()?);
    if json_isspace(first) || json_isspace(last) {
        return None;
    }
    if text.contains(&0) {
        return None;
    }
    // No hexadecimal floats allowed
    if text.starts_with(b"0x") {
        return None;
    }

    // The stream skips leading whitespace first (the C locale's `isspace`; only VT and FF can be left).
    let mut i = text
        .iter()
        .position(|&ch| !matches!(ch, b' ' | 0x09..=0x0d))
        .unwrap_or(text.len());

    // What `num_get` passes to `strtod`.
    let mut collected = String::new();
    if let Some(&sign @ (b'+' | b'-')) = text.get(i) {
        collected.push(char::from(sign));
        i += 1;
    }
    let mut found_mantissa = false;
    while text.get(i) == Some(&b'0') {
        if !found_mantissa {
            collected.push('0');
            found_mantissa = true;
        }
        i += 1;
    }
    let mut found_dec = false;
    let mut found_sci = false;
    while let Some(&ch) = text.get(i) {
        if ch.is_ascii_digit() {
            collected.push(char::from(ch));
            found_mantissa = true;
            i += 1;
        } else if ch == b'.' && !found_dec && !found_sci {
            collected.push('.');
            found_dec = true;
            i += 1;
        } else if (ch == b'e' || ch == b'E') && !found_sci && found_mantissa {
            collected.push('e');
            found_sci = true;
            i += 1;
            if let Some(&sign @ (b'+' | b'-')) = text.get(i) {
                collected.push(char::from(sign));
                i += 1;
            }
        } else {
            break;
        }
    }
    // `!text.eof()`: the read must have run into the end of the text
    if i != text.len() {
        return None;
    }

    // `strtod` must take everything; `collected` holds only signs, digits, '.' and 'e', and for such text
    // Rust's parser accepts exactly what `strtod` converts in full.
    let value: f64 = collected.parse().ok()?;
    // libstdc++ fails the read on +-HUGE_VAL
    if value.is_infinite() {
        return None;
    }
    Some(value)
}
