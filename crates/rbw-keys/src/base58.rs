//! Base58 and base58check: `core:src/base58.cpp`.
//!
//! The text form of a private key passes through here, so every buffer is wiped when dropped. Decoding takes time that
//! depends on the text's length and not much on its content, as in Core; nothing here claims to be constant-time.

use zeroize::Zeroizing;

use crate::hash::hash256;

/// `pszBase58` (`core:src/base58.cpp:20`).
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// `mapBase58` (`core:src/base58.cpp:21-38`), made from the alphabet; 0xff stands for Core's -1.
const MAP: [u8; 256] = {
    let mut map = [0xff; 256];
    let mut i = 0;
    while i < ALPHABET.len() {
        map[ALPHABET[i] as usize] = i as u8;
        i += 1;
    }
    map
};

/// `IsSpace` (`core:src/util/strencodings.h:166-168`).
const fn is_space(c: u8) -> bool {
    matches!(c, b' ' | 0x0c | b'\n' | b'\r' | b'\t' | 0x0b)
}

/// `EncodeBase58` (`core:src/base58.cpp:89-127`), in a buffer that is wiped when dropped.
pub(crate) fn encode_secret(input: &[u8]) -> Zeroizing<String> {
    // Skip and count leading zeroes.
    let zeroes = input.iter().take_while(|&&byte| byte == 0).count();
    let input = input.get(zeroes..).unwrap_or_default();
    // Enough space in little-endian base58: log(256) / log(58), rounded up.
    let size = (input.len().saturating_mul(138) / 100).saturating_add(1);
    let mut b58 = Zeroizing::new(vec![0u8; size]);
    let mut length = 0usize;
    for &byte in input {
        let mut carry = u32::from(byte);
        let mut i = 0usize;
        // Apply "b58 = b58 * 256 + byte".
        for digit in b58.iter_mut() {
            if carry == 0 && i >= length {
                break;
            }
            carry = carry.saturating_add(256 * u32::from(*digit));
            *digit = low_byte(carry % 58);
            carry /= 58;
            i = i.saturating_add(1);
        }
        // Core asserts that the carry is spent; the size above makes it so.
        length = i;
    }
    // Skip leading zeroes in the base58 result.
    let digits = b58.get(..length).unwrap_or_default();
    let significant = digits
        .iter()
        .rposition(|&digit| digit != 0)
        .map_or(0, |last| last.saturating_add(1));
    let mut out = Zeroizing::new(String::with_capacity(zeroes.saturating_add(significant)));
    out.extend(std::iter::repeat_n('1', zeroes));
    out.extend(
        digits
            .iter()
            .take(significant)
            .rev()
            .filter_map(|&digit| ALPHABET.get(usize::from(digit)))
            .map(|&c| char::from(c)),
    );
    out
}

/// The low eight bits.
const fn low_byte(value: u32) -> u8 {
    value.to_le_bytes()[0]
}

/// `DecodeBase58` (`core:src/base58.cpp:40-87`, `:129-135`), in a buffer that is wiped when dropped.
pub(crate) fn decode_secret(text: &[u8], max_ret_len: usize) -> Option<Zeroizing<Vec<u8>>> {
    // A NUL anywhere (`core:src/base58.cpp:131`).
    if text.contains(&0) {
        return None;
    }
    // Skip leading spaces.
    let start = text.iter().take_while(|&&c| is_space(c)).count();
    let text = text.get(start..)?;
    // Skip and count leading '1's.
    let zeroes = text.iter().take_while(|&&c| c == b'1').count();
    if zeroes > max_ret_len {
        return None;
    }
    let text = text.get(zeroes..)?;
    // Enough space in little-endian base256: log(58) / log(256), rounded up. The cap is ours and changes no result:
    // `length` may not pass `max_ret_len` below, and one character adds at most one byte to it.
    let size = (text.len().saturating_mul(733) / 1000)
        .saturating_add(1)
        .min(max_ret_len.saturating_add(2));
    let mut b256 = Zeroizing::new(vec![0u8; size]);
    let mut length = 0usize;
    let mut rest = text.iter();
    while let Some(&c) = rest.as_slice().first() {
        if is_space(c) {
            break;
        }
        let mut carry = match MAP.get(usize::from(c)) {
            Some(&value) if value != 0xff => u32::from(value),
            _ => return None,
        };
        let mut i = 0usize;
        for byte in b256.iter_mut() {
            if carry == 0 && i >= length {
                break;
            }
            carry = carry.saturating_add(58 * u32::from(*byte));
            *byte = low_byte(carry);
            carry >>= 8;
            i = i.saturating_add(1);
        }
        length = i;
        if length.saturating_add(zeroes) > max_ret_len {
            return None;
        }
        rest.next();
    }
    // Only spaces may follow.
    if !rest.all(|&c| is_space(c)) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(zeroes.saturating_add(length)));
    out.resize(zeroes, 0);
    out.extend(b256.iter().take(length).rev());
    Some(out)
}

/// `EncodeBase58Check` (`core:src/base58.cpp:137-144`), in a buffer that is wiped when dropped.
pub(crate) fn encode_check_secret(input: &[u8]) -> Zeroizing<String> {
    let checksum = hash256(input);
    let mut data = Zeroizing::new(Vec::with_capacity(input.len().saturating_add(4)));
    data.extend_from_slice(input);
    data.extend_from_slice(checksum.get(..4).unwrap_or_default());
    encode_secret(&data)
}

/// `DecodeBase58Check` (`core:src/base58.cpp:146-169`), in a buffer that is wiped when dropped.
pub(crate) fn decode_check_secret(text: &[u8], max_ret_len: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut data = decode_secret(text, max_ret_len.saturating_add(4))?;
    let (payload, checksum) = data.split_last_chunk::<4>()?;
    if hash256(payload).get(..4) != Some(checksum.as_slice()) {
        return None;
    }
    let len = payload.len();
    data.truncate(len);
    Some(data)
}

/// `EncodeBase58` (`core:src/base58.cpp:89-127`): base58 with a leading `1` for each leading zero byte.
pub fn encode_base58(input: &[u8]) -> String {
    encode_secret(input).as_str().to_owned()
}

/// `DecodeBase58` (`core:src/base58.cpp:129-135`). Spaces before and after are skipped; `None` for a NUL, for a
/// character outside the alphabet, and for more than `max_ret_len` bytes.
pub fn decode_base58(text: impl AsRef<[u8]>, max_ret_len: usize) -> Option<Vec<u8>> {
    decode_secret(text.as_ref(), max_ret_len).map(|data| data.to_vec())
}

/// `EncodeBase58Check` (`core:src/base58.cpp:137-144`): base58 of the bytes and the first four of their double SHA-256.
pub fn encode_base58_check(input: &[u8]) -> String {
    encode_check_secret(input).as_str().to_owned()
}

/// `DecodeBase58Check` (`core:src/base58.cpp:163-169`): the bytes without their checksum, at most `max_ret_len` of
/// them.
pub fn decode_base58_check(text: impl AsRef<[u8]>, max_ret_len: usize) -> Option<Vec<u8>> {
    decode_check_secret(text.as_ref(), max_ret_len).map(|data| data.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_map_is_the_alphabet() {
        assert_eq!(MAP.iter().filter(|&&v| v != 0xff).count(), 58);
        for c in b"0OIl+/ \0" {
            assert_eq!(MAP[usize::from(*c)], 0xff);
        }
        assert_eq!(MAP[usize::from(b'1')], 0);
        assert_eq!(MAP[usize::from(b'z')], 57);
    }

    #[test]
    fn max_ret_len_counts_leading_zeroes() {
        assert_eq!(decode_base58("111", 3), Some(vec![0, 0, 0]));
        assert_eq!(decode_base58("1111", 3), None);
        // 0x00 0xff
        assert_eq!(decode_base58("15Q", 2), Some(vec![0, 255]));
        assert_eq!(decode_base58("15Q", 1), None);
        assert_eq!(decode_base58("", 0), Some(Vec::new()));
        assert_eq!(decode_base58("  ", 0), Some(Vec::new()));
        assert_eq!(decode_base58("2", 0), None);
    }

    #[test]
    fn a_long_text_is_refused_without_a_long_buffer() {
        let long = "z".repeat(100_000);
        assert_eq!(decode_base58(&long, 100), None);
        assert_eq!(decode_base58(" ".repeat(100_000), 0), Some(Vec::new()));
    }
}
