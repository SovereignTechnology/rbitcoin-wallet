//! Base64: Core's `EncodeBase64` and `DecodeBase64` over its `ConvertBits`.

/// The standard alphabet, `pbase64` in `core:src/util/strencodings.cpp:99`.
const PBASE64: [char; 64] = [
    'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S',
    'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l',
    'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', '0', '1', '2', '3', '4',
    '5', '6', '7', '8', '9', '+', '/',
];

/// The six-bit value of one base64 character, `None` for every other byte (`=` included).
///
/// Stands for `decode64_table` in `core:src/util/strencodings.cpp:110`, with `None` for its `-1`.
const fn decode64(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Converts a stream of `frombits`-wide values into `tobits`-wide ones. Returns `false` on an invalid input
/// value (`None`) or, when `pad` is off, on left-over bits that are not a short run of zeros.
///
/// Port of `ConvertBits` (`core:src/util/strencodings.h:220`). Core passes the widths as template arguments;
/// here both are at most 8.
fn convert_bits(
    frombits: u32,
    tobits: u32,
    pad: bool,
    input: impl Iterator<Item = Option<u8>>,
    mut outfn: impl FnMut(u8),
) -> bool {
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    let maxv: u32 = (1 << tobits) - 1;
    let max_acc: u32 = (1 << (frombits + tobits - 1)) - 1;
    // `maxv` is at most 255, so the masked value always fits a byte.
    let low = |v: u32| (v & maxv) as u8;
    for v in input {
        let Some(v) = v else {
            return false;
        };
        acc = ((acc << frombits) | u32::from(v)) & max_acc;
        bits += frombits;
        while bits >= tobits {
            bits -= tobits;
            outfn(low(acc >> bits));
        }
    }
    // Here `bits < tobits`, so the shifts below are by 1 to `tobits` places.
    if pad {
        if bits != 0 {
            outfn(low(acc << (tobits - bits)));
        }
    } else if bits >= frombits || low(acc << (tobits - bits)) != 0 {
        return false;
    }
    true
}

/// Base64 of `input` with `=` padding to a multiple of four characters.
///
/// Port of `EncodeBase64` (`core:src/util/strencodings.cpp:97`).
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3).saturating_mul(4));
    // Every value handed out is below 64.
    convert_bits(8, 6, true, input.iter().map(|&byte| Some(byte)), |v| {
        out.push(PBASE64[usize::from(v & 63)])
    });
    while !out.len().is_multiple_of(4) {
        out.push('=');
    }
    out
}

/// Decodes base64, `None` on invalid input.
///
/// Port of `DecodeBase64` (`core:src/util/strencodings.cpp:108`). Its rules, all kept:
///
/// - the length must be a multiple of four, so padding is required: `"Zg"` is invalid, `"Zg=="` is `f`;
/// - one or two trailing `=` are dropped, whatever is in front of them; any other `=` is invalid, so `"a==="`
///   and `"===="` are invalid;
/// - only the standard alphabet is accepted: no whitespace, no line breaks, no URL-safe `-` and `_`;
/// - the bits left over after the last whole byte must be zero: `"Zh=="` is invalid;
/// - the empty string decodes to no bytes.
pub fn decode_base64(s: &str) -> Option<Vec<u8>> {
    let mut input = s.as_bytes();
    if !input.len().is_multiple_of(4) {
        return None;
    }
    // One or two = characters at the end are permitted.
    if let [rest @ .., b'='] = input {
        input = rest;
    }
    if let [rest @ .., b'='] = input {
        input = rest;
    }

    let mut out = Vec::with_capacity(input.len().saturating_mul(3) / 4);
    let valid = convert_bits(6, 8, false, input.iter().map(|&c| decode64(c)), |byte| {
        out.push(byte)
    });
    valid.then_some(out)
}

#[cfg(test)]
mod tests {
    use super::{PBASE64, decode64};

    /// Core's table, copied from `core:src/util/strencodings.cpp:110`.
    #[rustfmt::skip]
    const DECODE64_TABLE: [i8; 256] = [
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, 62, -1, -1, -1, 63, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, -1, -1,
        -1, -1, -1, -1, -1,  0,  1,  2,  3,  4,  5,  6,  7,  8,  9, 10, 11, 12, 13, 14,
        15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, -1, -1, -1, -1, -1, -1, 26, 27, 28,
        29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48,
        49, 50, 51, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
        -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
    ];

    #[test]
    fn decode64_equals_core_table() {
        for c in 0..=u8::MAX {
            let core = DECODE64_TABLE[usize::from(c)];
            assert_eq!(
                decode64(c).map_or(-1, i16::from),
                i16::from(core),
                "byte {c:#04x}"
            );
        }
    }

    #[test]
    fn alphabet_equals_core_string() {
        let alphabet: String = PBASE64.iter().collect();
        assert_eq!(
            alphabet,
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        );
        for (value, &c) in PBASE64.iter().enumerate() {
            assert_eq!(
                decode64(u8::try_from(c).unwrap()).map(usize::from),
                Some(value)
            );
        }
    }
}
