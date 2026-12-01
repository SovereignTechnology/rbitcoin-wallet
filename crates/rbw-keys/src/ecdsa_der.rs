//! The encodings of ECDSA signatures: the lax DER reader Core verifies with, and the strict rules of BIP66 and BIP146.

use secp256k1::ecdsa::Signature;

/// The 64 bytes of a compact signature whose R and S are 0: "a correctly-parsed but invalid signature"
/// (`core:src/pubkey.cpp:52-53`).
const INVALID: [u8; 64] = [0; 64];

/// A position in a signature's bytes.
struct Cursor<'a> {
    input: &'a [u8],
}

impl<'a> Cursor<'a> {
    /// The next byte.
    fn byte(&mut self) -> Option<u8> {
        let (&first, rest) = self.input.split_first()?;
        self.input = rest;
        Some(first)
    }

    /// The next byte when it is `tag`.
    fn tag(&mut self, tag: u8) -> Option<()> {
        (self.byte()? == tag).then_some(())
    }

    /// The next `len` bytes.
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.input.split_at_checked(len)?;
        self.input = tail;
        Some(head)
    }

    /// An integer: its tag, its length and its bytes (`core:src/pubkey.cpp:74-111`, `:113-149`).
    fn integer(&mut self) -> Option<&'a [u8]> {
        self.tag(0x02)?;
        let first = self.byte()?;
        let len = if first & 0x80 != 0 {
            let long = self.take(usize::from(first & 0x7f))?;
            let zeroes = long.iter().take_while(|&&byte| byte == 0).count();
            let significant = long.get(zeroes..)?;
            // Four bytes are refused even when they say a small number.
            if significant.len() >= 4 {
                return None;
            }
            significant
                .iter()
                .fold(0usize, |len, &byte| (len << 8) | usize::from(byte))
        } else {
            usize::from(first)
        };
        self.take(len)
    }
}

/// Writes an integer right-aligned into 32 bytes; false when it does not fit (`core:src/pubkey.cpp:151-173`).
fn copy_integer(out: &mut [u8], integer: &[u8]) -> bool {
    let zeroes = integer.iter().take_while(|&&byte| byte == 0).count();
    let significant = integer.get(zeroes..).unwrap_or_default();
    let Some(start) = out.len().checked_sub(significant.len()) else {
        return false;
    };
    match out.get_mut(start..) {
        Some(tail) => {
            tail.copy_from_slice(significant);
            true
        }
        None => false,
    }
}

/// `ecdsa_signature_parse_der_lax` (`core:src/pubkey.cpp:45-185`). It accepts negative integers (as the positive ones
/// with the same bytes), excessive padding, garbage at the end, over-long length descriptors, and a sequence length
/// that is wrong.
///
/// An R or S that is too large reads as the signature of all zeroes, which is well-formed and verifies nothing.
pub(crate) fn parse_der_lax(input: &[u8]) -> Option<Signature> {
    let mut cursor = Cursor { input };
    cursor.tag(0x30)?;
    let first = cursor.byte()?;
    if first & 0x80 != 0 {
        cursor.take(usize::from(first & 0x7f))?;
    }
    let r = cursor.integer()?;
    let s = cursor.integer()?;

    let mut compact = INVALID;
    let (r_out, s_out) = compact.split_at_mut(32);
    let fits = copy_integer(r_out, r) && copy_integer(s_out, s);
    let parsed = fits
        .then(|| Signature::from_compact(&compact).ok())
        .flatten();
    match parsed {
        Some(signature) => Some(signature),
        None => Signature::from_compact(&INVALID).ok(),
    }
}

/// `CPubKey::CheckLowS` (`core:src/pubkey.cpp:423-429`): whether the signature can be read, laxly, and its S is at most
/// half the group order.
pub fn check_low_s(signature: &[u8]) -> bool {
    parse_der_lax(signature).is_some_and(|parsed| {
        let mut normalized = parsed;
        normalized.normalize_s();
        normalized.serialize_compact() == parsed.serialize_compact()
    })
}

/// `IsValidSignatureEncoding` (`core:src/script/interpreter.cpp:118-181`): strict DER with a trailing hash type byte, the
/// rule of BIP66.
pub fn is_valid_signature_encoding(sig: &[u8]) -> bool {
    /// One integer: not empty, not negative, no unneeded zero byte at the start.
    fn minimal(integer: &[u8]) -> bool {
        match integer {
            [] => false,
            [first, ..] if first & 0x80 != 0 => false,
            [0, second, ..] => second & 0x80 != 0,
            _ => true,
        }
    }
    // Format: 0x30 [total-length] 0x02 [R-length] [R] 0x02 [S-length] [S] [sighash]
    if sig.len() < 9 || sig.len() > 73 {
        return false;
    }
    let [0x30, total, 0x02, len_r, rest @ .., _hash_type] = sig else {
        return false;
    };
    if sig.len().checked_sub(3) != Some(usize::from(*total)) {
        return false;
    }
    let Some((r, rest)) = rest.split_at_checked(usize::from(*len_r)) else {
        return false;
    };
    let [0x02, len_s, s @ ..] = rest else {
        return false;
    };
    s.len() == usize::from(*len_s) && minimal(r) && minimal(s)
}

/// The two checks of `IsLowDERSignature` (`core:src/script/interpreter.cpp:183-198`), on a signature with its hash type
/// byte: [`is_valid_signature_encoding`] and [`check_low_s`] without that byte.
pub fn is_low_der_signature(signature: &[u8]) -> bool {
    is_valid_signature_encoding(signature)
        && signature
            .split_last()
            .is_some_and(|(_, der)| check_low_s(der))
}

/// `IsDefinedHashtypeSignature` (`core:src/script/interpreter.cpp:200-209`): the last byte is `ALL`, `NONE` or `SINGLE`,
/// with or without `ANYONECANPAY`.
pub fn is_defined_hashtype_signature(signature: &[u8]) -> bool {
    signature
        .last()
        .is_some_and(|byte| matches!(byte & !0x80, 1..=3))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signature with the given integers, as DER would have it.
    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut out = vec![0x30, u8::try_from(4 + r.len() + s.len()).unwrap(), 2];
        out.push(u8::try_from(r.len()).unwrap());
        out.extend_from_slice(r);
        out.push(2);
        out.push(u8::try_from(s.len()).unwrap());
        out.extend_from_slice(s);
        out
    }

    fn compact(input: &[u8]) -> Option<[u8; 64]> {
        parse_der_lax(input).map(|signature| signature.serialize_compact())
    }

    fn small(r: u8, s: u8) -> [u8; 64] {
        let mut out = [0; 64];
        out[31] = r;
        out[63] = s;
        out
    }

    #[test]
    fn lax_accepts_what_core_does() {
        assert_eq!(compact(&der(&[7], &[9])), Some(small(7, 9)));
        // Padding, an empty integer, a "negative" one, garbage after the end.
        assert_eq!(compact(&der(&[0, 0, 0, 7], &[9])), Some(small(7, 9)));
        assert_eq!(compact(&der(&[], &[9])), Some(small(0, 9)));
        assert_eq!(compact(&der(&[0x80], &[9])), Some(small(0x80, 9)));
        let mut garbage = der(&[7], &[9]);
        garbage.extend_from_slice(&[1, 2, 3]);
        assert_eq!(compact(&garbage), Some(small(7, 9)));
        // A sequence length that is wrong, or long, or of no bytes.
        assert_eq!(compact(&[0x30, 0x7f, 2, 1, 7, 2, 1, 9]), Some(small(7, 9)));
        assert_eq!(
            compact(&[0x30, 0x82, 0xff, 0xff, 2, 1, 7, 2, 1, 9]),
            Some(small(7, 9))
        );
        assert_eq!(compact(&[0x30, 0x80, 2, 1, 7, 2, 1, 9]), Some(small(7, 9)));
        // Long integer lengths, with leading zeroes.
        assert_eq!(
            compact(&[0x30, 0, 2, 0x86, 0, 0, 0, 0, 0, 1, 7, 2, 0x81, 1, 9]),
            Some(small(7, 9))
        );
        // The long form of no bytes is the length 0.
        assert_eq!(compact(&[0x30, 0, 2, 0x80, 2, 1, 9]), Some(small(0, 9)));
    }

    #[test]
    fn lax_overflow_is_the_zero_signature() {
        let mut order = secp256k1::constants::CURVE_ORDER.to_vec();
        assert_eq!(compact(&der(&order, &[9])), Some([0; 64]));
        assert_eq!(compact(&der(&[9], &order)), Some([0; 64]));
        assert_eq!(compact(&der(&[1; 33], &[9])), Some([0; 64]));
        assert_eq!(compact(&der(&[9], &[1; 40])), Some([0; 64]));
        *order.last_mut().unwrap() -= 1;
        let mut expected = small(9, 0);
        expected[32..].copy_from_slice(&order);
        assert_eq!(compact(&der(&[9], &order)), Some(expected));
    }

    #[test]
    fn lax_refusals() {
        let good = [0x30, 0x82, 0, 8, 2, 0x82, 0, 1, 7, 2, 0x81, 1, 9];
        assert_eq!(compact(&good), Some(small(7, 9)));
        for len in 0..good.len() {
            assert_eq!(compact(&good[..len]), None, "{len}");
        }
        assert_eq!(compact(&[0x31, 6, 2, 1, 7, 2, 1, 9]), None);
        assert_eq!(compact(&[0x30, 6, 3, 1, 7, 2, 1, 9]), None);
        assert_eq!(compact(&[0x30, 6, 2, 1, 7, 3, 1, 9]), None);
        assert_eq!(compact(&[0x30, 6, 2, 0x84, 1, 0, 0, 0, 7]), None);
        // A declared sequence length of 0x7f bytes' length.
        assert_eq!(compact(&[0x30, 0xff, 2, 1, 7, 2, 1, 9]), None);
    }

    #[test]
    fn strict_der() {
        let signature = |r: &[u8], s: &[u8]| {
            let mut out = der(r, s);
            out.push(1);
            out
        };
        assert!(is_valid_signature_encoding(&signature(&[7], &[9])));
        assert!(is_valid_signature_encoding(&signature(
            &[0, 0x80],
            &[0, 0xff]
        )));
        assert!(is_valid_signature_encoding(&signature(&[0], &[0])));
        for (r, s) in [
            (&[][..], &[9][..]),
            (&[7], &[]),
            (&[0x80], &[9]),
            (&[7], &[0x80]),
            (&[0, 7], &[9]),
            (&[7], &[0, 9]),
            (&[0, 0], &[9]),
        ] {
            assert!(!is_valid_signature_encoding(&signature(r, s)));
        }
        let good = signature(&[7; 32], &[9; 32]);
        assert!(is_valid_signature_encoding(&good));
        for (index, value) in [(0, 0x31), (1, 1), (2, 3), (3, 31), (36, 3), (37, 31)] {
            let mut bad = good.clone();
            bad[index] = value;
            assert!(!is_valid_signature_encoding(&bad), "{index}");
        }
        assert!(!is_valid_signature_encoding(&good[..good.len() - 1]));
        assert!(!is_valid_signature_encoding(&[0x30; 8]));
        assert!(!is_valid_signature_encoding(&signature(&[7; 34], &[9; 34])));
        assert!(!is_valid_signature_encoding(&[]));
    }

    #[test]
    fn low_s_and_hash_types() {
        assert!(check_low_s(&der(&[7], &[9])));
        let mut high = secp256k1::constants::CURVE_ORDER;
        high[31] -= 1;
        let mut s = vec![0];
        s.extend_from_slice(&high);
        assert!(!check_low_s(&der(&[7], &s)));
        assert!(!check_low_s(&[]));
        let mut with_type = der(&[7], &s);
        with_type.push(1);
        assert!(is_valid_signature_encoding(&with_type));
        assert!(!is_low_der_signature(&with_type));
        assert!(is_low_der_signature(&[0x30, 6, 2, 1, 7, 2, 1, 9, 1]));
        for byte in 0..=255u8 {
            assert_eq!(
                is_defined_hashtype_signature(&[0, byte]),
                matches!(byte, 1 | 2 | 3 | 0x81 | 0x82 | 0x83)
            );
        }
        assert!(!is_defined_hashtype_signature(&[]));
    }
}
