//! Core's `UrlDecode`.

use crate::hex::hex_digit;

/// Decodes `%XX` escapes. Never fails: anything that is not a well-formed escape is copied as it is.
///
/// Port of `UrlDecode` (`core:src/common/url.cpp:13`). An escape is a `%` followed by exactly two hex digits
/// of either case; `%` at the end, `%2`, `%G1` and `%-1` stay as written. A `+` is not turned into a space.
/// `%00` becomes a NUL byte, and the output is arbitrary bytes, not necessarily UTF-8.
pub fn url_decode(s: &[u8]) -> Vec<u8> {
    let mut res = Vec::with_capacity(s.len());

    let mut i: usize = 0;
    while let Some(&c) = s.get(i) {
        // Special handling for percent which should be followed by two hex digits
        // representing an octet values, see RFC 3986, Section 2.1 Percent-Encoding
        if c == b'%'
            && let Some(&[hi, lo]) = s.get(i + 1..i + 3)
            && let (Some(hi), Some(lo)) = (hex_digit(hi), hex_digit(lo))
        {
            // Core reads the two characters with std::from_chars in base 16 and requires both to be consumed,
            // which holds exactly when both are hex digits: from_chars takes no sign and no prefix.
            res.push((hi << 4) | lo);
            // Next two characters are part of the percent encoding
            i += 3;
            continue;
        }
        // In case of invalid percent encoding, add the '%' and continue
        res.push(c);
        i += 1;
    }

    res
}
