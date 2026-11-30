//! Numbers: Core's `ToIntegral`, `LocaleIndependentAtoi` and `ParseFixedPoint`.
//!
//! The first two sit on `std::from_chars`, whose grammar is narrower than `str::parse`: no leading `+`, a
//! leading `-` only for signed types, no whitespace, no prefix. [`from_chars`] reproduces it.

use crate::ascii::{is_digit, trim_bytes};

mod sealed {
    /// What the parsers need from an integer type. Private, which seals [`super::CoreInt`].
    pub trait Sealed: Copy {
        /// Whether a leading `-` is part of the type's grammar.
        const SIGNED: bool;
        /// `std::numeric_limits<T>::min()`.
        const MIN: Self;
        /// `std::numeric_limits<T>::max()`.
        const MAX: Self;
        /// Zero.
        const ZERO: Self;
        /// The value `magnitude`, negated if `negative`; `None` if the type cannot hold it.
        fn from_sign_magnitude(negative: bool, magnitude: u64) -> Option<Self>;
    }
}

/// The integer types Core's parsers are used with: `i8`, `i16`, `i32`, `i64`, `u8`, `u16`, `u32`, `u64`.
///
/// Stands for the `std::is_integral_v<T>` bound of `ToIntegral` and `LocaleIndependentAtoi`
/// (`core:src/util/strencodings.h:182`). Sealed: it cannot be implemented outside this crate.
pub trait CoreInt: Sized + Copy + sealed::Sealed {}

macro_rules! impl_core_int {
    ($($ty:ty: $signed:literal),* $(,)?) => {$(
        impl sealed::Sealed for $ty {
            const SIGNED: bool = $signed;
            const MIN: Self = <$ty>::MIN;
            const MAX: Self = <$ty>::MAX;
            const ZERO: Self = 0;

            fn from_sign_magnitude(negative: bool, magnitude: u64) -> Option<Self> {
                let wide = i128::from(magnitude);
                <$ty>::try_from(if negative { -wide } else { wide }).ok()
            }
        }

        impl CoreInt for $ty {}
    )*};
}

impl_core_int!(i8: true, i16: true, i32: true, i64: true, u8: false, u16: false, u32: false, u64: false);

/// What `std::from_chars` reports besides how far it read.
enum Parsed<T> {
    /// `std::errc{}`: a value.
    Value(T),
    /// `std::errc::result_out_of_range`: digits were read but the type cannot hold the number.
    OutOfRange,
    /// `std::errc::invalid_argument`: no digit where one was required.
    Invalid,
}

/// The value of `c` as a digit in `base`, as `std::from_chars` reads digits: `0-9`, then letters of either
/// case from ten up.
fn digit_value(c: u8, base: u8) -> Option<u8> {
    let value = match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'z' => c - b'a' + 10,
        b'A'..=b'Z' => c - b'A' + 10,
        _ => return None,
    };
    (value < base).then_some(value)
}

/// `std::from_chars(first, last, value, base)` for an integer type: the number of bytes matched and the
/// outcome.
///
/// The grammar is an optional `-` (signed types only) followed by one or more digits of `base`. Matching
/// stops at the first byte outside the grammar, which is not an error. Leading zeros are digits like any
/// other, and on overflow every remaining digit is still consumed. On `Invalid` nothing is matched.
fn from_chars<T: CoreInt>(s: &[u8], base: u8) -> (usize, Parsed<T>) {
    let negative = T::SIGNED && s.first() == Some(&b'-');
    let digits = s.get(usize::from(negative)..).unwrap_or_default();

    let mut magnitude: u64 = 0;
    let mut overflow = false;
    let mut count: usize = 0;
    for value in digits.iter().map_while(|&c| digit_value(c, base)) {
        match magnitude
            .checked_mul(u64::from(base))
            .and_then(|m| m.checked_add(u64::from(value)))
        {
            Some(next) => magnitude = next,
            // No type here is wider than 64 bits, so this is out of range for all of them.
            None => overflow = true,
        }
        count += 1;
    }

    if count == 0 {
        return (0, Parsed::Invalid);
    }
    let matched = count + usize::from(negative);
    if overflow {
        return (matched, Parsed::OutOfRange);
    }
    match T::from_sign_magnitude(negative, magnitude) {
        Some(value) => (matched, Parsed::Value(value)),
        None => (matched, Parsed::OutOfRange),
    }
}

/// `ToIntegral` with its `base` argument (`core:src/util/strencodings.h:180`).
fn to_integral_base<T: CoreInt>(s: &str, base: u8) -> Option<T> {
    match from_chars::<T>(s.as_bytes(), base) {
        (matched, Parsed::Value(value)) if matched == s.len() => Some(value),
        _ => None,
    }
}

/// Parses a whole string as a decimal integer of type `T`; `None` if any of it does not fit the grammar or
/// the value does not fit the type.
///
/// Port of `ToIntegral` (`core:src/util/strencodings.h:180`) with its default base 10. The grammar is
/// `-?[0-9]+`, the `-` for signed types only: `"-0"` is `Some(0)` for `i32` and `None` for `u32`. Leading
/// zeros are accepted. A leading `+`, whitespace on either side, an empty string, a lone `-` and anything
/// after the digits all give `None`.
pub fn to_integral<T: CoreInt>(s: &str) -> Option<T> {
    to_integral_base(s, 10)
}

/// Parses a whole string as a hexadecimal integer of type `T`.
///
/// Port of `ToIntegral` with base 16 (`core:src/util/strencodings.h:180`). The grammar is `-?[0-9a-fA-F]+`,
/// the `-` for signed types only; there is no `0x` prefix, so `"0xAB"` is `None`. A signed type takes a sign
/// and a magnitude, not a bit pattern: `"-1"` is `Some(-1)` for `i64` and `"ffffffffffffffff"` is `None`.
pub fn to_integral_hex<T: CoreInt>(s: &str) -> Option<T> {
    to_integral_base(s, 16)
}

/// C's `atoi` without its undefined behaviour: reads the longest decimal integer at the start of `s` and
/// never fails.
///
/// Port of `LocaleIndependentAtoi` (`core:src/util/strencodings.h:118`):
///
/// - Core's whitespace is trimmed from both ends first;
/// - one leading `+` is dropped, unless a `-` follows it: `"+-1"` is 0;
/// - then comes `-?[0-9]+`, the `-` for signed types only, and whatever follows is ignored: `"1.9"` and
///   `"1a"` are 1;
/// - no digits there gives 0: `""`, `"aap"`, `"-+1"`, `"++1"`, `"+ 1"`, and `"-1"` for an unsigned type;
/// - a number the type cannot hold saturates to its minimum (if the text starts with `-`) or its maximum.
pub fn locale_independent_atoi<T: CoreInt>(s: &str) -> T {
    // Emulate atoi(...) handling of white space and leading +/-.
    let mut s = trim_bytes(s.as_bytes());
    if let [b'+', rest @ ..] = s {
        if rest.first() == Some(&b'-') {
            return T::ZERO;
        }
        s = rest;
    }
    match from_chars::<T>(s, 10).1 {
        Parsed::Value(value) => value,
        // Saturate underflow and overflow, per strtoll's behavior.
        Parsed::OutOfRange if s.first() == Some(&b'-') => T::MIN,
        Parsed::OutOfRange => T::MAX,
        Parsed::Invalid => T::ZERO,
    }
}

/// Upper bound for the mantissa: `10^18 - 1`, the largest arbitrary decimal that fits a signed 64-bit integer
/// (`core:src/util/strencodings.cpp:251`).
const UPPER_BOUND: i64 = 1_000_000_000_000_000_000 - 1;

/// Appends one digit to the mantissa, holding back trailing zeros until a non-zero digit follows them.
/// Returns `false` on overflow.
///
/// Port of `ProcessMantissaDigit` (`core:src/util/strencodings.cpp:254`). `ch` must be a decimal digit.
fn process_mantissa_digit(ch: u8, mantissa: &mut i64, mantissa_tzeros: &mut i64) -> bool {
    if ch == b'0' {
        // Bounded by the length of the input.
        *mantissa_tzeros = mantissa_tzeros.saturating_add(1);
    } else {
        for _ in 0..=*mantissa_tzeros {
            if *mantissa > UPPER_BOUND / 10 {
                return false; // overflow
            }
            *mantissa *= 10;
        }
        // At most (UPPER_BOUND / 10) * 10 + 9 == UPPER_BOUND.
        *mantissa += i64::from(ch.saturating_sub(b'0'));
        *mantissa_tzeros = 0;
    }
    true
}

/// Parses a decimal number in JSON number syntax into a fixed-point integer with `decimals` decimal places:
/// `parse_fixed_point("0.1", 8)` is `Some(10_000_000)`.
///
/// Port of `ParseFixedPoint` (`core:src/util/strencodings.cpp:270`), whose `bool` plus out-parameter become
/// an `Option`. This is how Core reads amounts in RPC arguments (`AmountFromValue`,
/// `core:src/rpc/util.cpp:108`). Its rules:
///
/// - the syntax is `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?` and nothing else: no leading `+`, no
///   whitespace, no `00`, no `.5` and no `1.`;
/// - a digit below the last of the `decimals` places is an error unless it is zero: with 8 places
///   `"0.000000010"` parses and `"0.000000001"` does not;
/// - the result must lie strictly between `-10^18` and `10^18`;
/// - both limits go by where the digits sit, not by the value, so zero can fail too: with 8 places `"0e-9"`
///   and `"0e10"` are errors, `"0e-8"` and `"0e9"` are 0.
///
/// Core's `decimals` is an `int`; a negative value is not expressible here and no caller passes one.
pub fn parse_fixed_point(val: &str, decimals: u32) -> Option<i64> {
    let val = val.as_bytes();
    let end = val.len();
    let at = |ptr: usize| val.get(ptr).copied();
    let digit_at = |ptr: usize| at(ptr).filter(|&c| is_digit(c));

    let mut mantissa: i64 = 0;
    let mut exponent: i64 = 0;
    let mut mantissa_tzeros: i64 = 0;
    let mut mantissa_sign = false;
    let mut exponent_sign = false;
    let mut ptr: usize = 0;
    let mut point_ofs: i64 = 0;

    if at(ptr) == Some(b'-') {
        mantissa_sign = true;
        ptr += 1;
    }
    match at(ptr) {
        // pass single 0
        Some(b'0') => ptr += 1,
        Some(b'1'..=b'9') => {
            while let Some(ch) = digit_at(ptr) {
                if !process_mantissa_digit(ch, &mut mantissa, &mut mantissa_tzeros) {
                    return None; // overflow
                }
                ptr += 1;
            }
        }
        // missing expected digit, empty string or loose '-'
        _ => return None,
    }
    if at(ptr) == Some(b'.') {
        ptr += 1;
        digit_at(ptr)?; // missing expected digit
        while let Some(ch) = digit_at(ptr) {
            if !process_mantissa_digit(ch, &mut mantissa, &mut mantissa_tzeros) {
                return None; // overflow
            }
            ptr += 1;
            point_ofs = point_ofs.saturating_add(1);
        }
    }
    if matches!(at(ptr), Some(b'e' | b'E')) {
        ptr += 1;
        match at(ptr) {
            Some(b'+') => ptr += 1,
            Some(b'-') => {
                exponent_sign = true;
                ptr += 1;
            }
            _ => {}
        }
        digit_at(ptr)?; // missing expected digit
        while let Some(ch) = digit_at(ptr) {
            if exponent > UPPER_BOUND / 10 {
                return None; // overflow
            }
            // At most (UPPER_BOUND / 10) * 10 + 9 == UPPER_BOUND.
            exponent = exponent * 10 + i64::from(ch.saturating_sub(b'0'));
            ptr += 1;
        }
    }
    if ptr != end {
        return None; // trailing garbage
    }

    // finalize exponent
    if exponent_sign {
        exponent = -exponent;
    }
    // Core adds these as `int`. The checked forms can fail only for an input of more than 2^62 bytes.
    exponent = exponent
        .checked_sub(point_ofs)?
        .checked_add(mantissa_tzeros)?;

    // finalize mantissa
    if mantissa_sign {
        mantissa = -mantissa;
    }

    // convert to one 64-bit fixed-point value
    exponent = exponent.checked_add(i64::from(decimals))?;
    if exponent < 0 {
        return None; // cannot represent values smaller than 10^-decimals
    }
    if exponent >= 18 {
        return None; // cannot represent values larger than or equal to 10^(18-decimals)
    }

    for _ in 0..exponent {
        if !(-(UPPER_BOUND / 10)..=UPPER_BOUND / 10).contains(&mantissa) {
            return None; // overflow
        }
        mantissa *= 10;
    }
    if !(-UPPER_BOUND..=UPPER_BOUND).contains(&mantissa) {
        return None; // overflow
    }

    Some(mantissa)
}
