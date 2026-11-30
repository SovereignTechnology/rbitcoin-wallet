//! Hex: Core's `IsHex`, `TryParseHex` and `HexStr`.

use crate::ascii::is_space;

/// The value of one hex digit of either case, `None` for every other byte.
///
/// Port of `HexDigit` and its table `p_util_hexdigit` (`core:src/crypto/hex_base.cpp:46`), where `None`
/// stands for Core's `-1`.
pub(crate) const fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 0xa),
        b'A'..=b'F' => Some(c - b'A' + 0xa),
        _ => None,
    }
}

/// Whether `s` is a non-empty string of hex digits with an even length.
///
/// Port of `IsHex` (`core:src/util/strencodings.cpp:40`). Both cases are accepted. No whitespace and no `0x`
/// prefix are: this is stricter than [`try_parse_hex`].
pub fn is_hex(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.iter().all(|&c| hex_digit(c).is_some())
        && !bytes.is_empty()
        && bytes.len().is_multiple_of(2)
}

/// Parses hex into bytes, `None` on invalid input.
///
/// Port of `TryParseHex` (`core:src/util/strencodings.cpp:49`). Core's whitespace rule is kept exactly:
/// whitespace (space, `\f`, `\n`, `\r`, `\t`, `\v`) is skipped before, between and after bytes, but never
/// between the two digits of one byte. So `"12 34"` and `" 12\n34 "` parse, `"1 234"` does not, and the empty
/// string and an all-whitespace string give `Some` of no bytes.
///
/// Core's `ParseHex` (`core:src/util/strencodings.h:69`) is `try_parse_hex(s).unwrap_or_default()`.
pub fn try_parse_hex(s: &str) -> Option<Vec<u8>> {
    // Two hex characters form a single byte.
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut it = s.bytes();
    while let Some(first) = it.next() {
        if is_space(first) {
            continue;
        }
        let c1 = hex_digit(first);
        // Core returns at a missing second digit before it looks at the first.
        let c2 = hex_digit(it.next()?);
        out.push((c1? << 4) | c2?);
    }
    Some(out)
}

/// Lowercase hex of `bytes`, two digits per byte.
///
/// Port of `HexStr` (`core:src/crypto/hex_base.cpp:30`).
pub fn hex_str(bytes: &[u8]) -> String {
    const HEXMAP: [char; 16] = [
        '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    ];
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        // Both indexes are below 16.
        out.push(HEXMAP[usize::from(byte >> 4)]);
        out.push(HEXMAP[usize::from(byte & 15)]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::hex_digit;

    /// Core's table, copied from `core:src/crypto/hex_base.cpp:46`.
    #[rustfmt::skip]
    const P_UTIL_HEXDIGIT: [i8; 256] = [
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        0,1,2,3,4,5,6,7,8,9,-1,-1,-1,-1,-1,-1,
        -1,0xa,0xb,0xc,0xd,0xe,0xf,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,0xa,0xb,0xc,0xd,0xe,0xf,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
    ];

    #[test]
    fn hex_digit_equals_core_table() {
        for c in 0..=u8::MAX {
            let core = P_UTIL_HEXDIGIT[usize::from(c)];
            assert_eq!(
                hex_digit(c).map_or(-1, i16::from),
                i16::from(core),
                "byte {c:#04x}"
            );
        }
    }
}
