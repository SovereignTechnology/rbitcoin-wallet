//! Bech32 and Bech32m: `core:src/bech32.cpp`, with its error location.
//!
//! The mathematics of `PolyMod`, the two fields and the syndromes is explained in Core's source; what is here is the
//! same arithmetic in the same order.

/// `CHECKSUM_SIZE` (`core:src/bech32.h:26`).
pub const CHECKSUM_SIZE: usize = 6;

/// `SEPARATOR` (`core:src/bech32.h:27`).
const SEPARATOR: u8 = b'1';

/// `CharLimit::BECH32` (`core:src/bech32.h:41`): the longest string that is decoded.
pub const CHAR_LIMIT: usize = 90;

/// `CHARSET` (`core:src/bech32.cpp:22`).
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// `CHARSET_REV` (`core:src/bech32.cpp:25-34`), made from the alphabet, for both cases; 0xff stands for Core's -1.
const CHARSET_REV: [u8; 256] = {
    let mut rev = [0xff; 256];
    let mut i = 0;
    while i < CHARSET.len() {
        let c = CHARSET[i];
        rev[c as usize] = i as u8;
        rev[c.to_ascii_uppercase() as usize] = i as u8;
        i += 1;
    }
    rev
};

/// Which checksum a string has: `bech32::Encoding` (`core:src/bech32.h:29-34`). Core's `INVALID` is `None` here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// BIP173.
    Bech32,
    /// BIP350.
    Bech32m,
}

impl Encoding {
    /// `EncodingConstant` (`core:src/bech32.cpp:121-124`).
    const fn constant(self) -> u32 {
        match self {
            Self::Bech32 => 1,
            Self::Bech32m => 0x2bc8_30a3,
        }
    }
}

/// `GF1024_EXP` and `GF1024_LOG` as `GenerateGFTables` makes them (`core:src/bech32.cpp:45-118`).
struct GfTables {
    exp: [u16; 1023],
    /// -1 at 0.
    log: [i16; 1024],
}

const GF1024: GfTables = {
    let mut exp32 = [0u16; 31];
    let mut log32 = [0u16; 32];
    // x^5 + x^3 + 1
    let fmod = 41u16;
    exp32[0] = 1;
    let mut v = 1u16;
    let mut i = 1;
    while i < 31 {
        v <<= 1;
        if v & 32 != 0 {
            v ^= fmod;
        }
        exp32[i] = v;
        log32[v as usize] = i as u16;
        i += 1;
    }
    let mut exp = [0u16; 1023];
    let mut log = [0i16; 1024];
    exp[0] = 1;
    log[0] = -1;
    v = 1;
    i = 1;
    while i < 1023 {
        let v0 = v & 31;
        let v1 = v >> 5;
        let (mut v0n, mut v1n) = (0, v0);
        if v1 != 0 {
            v0n = exp32[((log32[v1 as usize] + log32[23]) % 31) as usize];
            v1n ^= exp32[((log32[v1 as usize] + log32[9]) % 31) as usize];
        }
        v = (v1n << 5) | v0n;
        exp[i] = v;
        log[v as usize] = i as i16;
        i += 1;
    }
    GfTables { exp, log }
};

/// `GF1024_EXP.at(power % 1023)` for a power that is not negative.
fn gf_exp(power: i32) -> i32 {
    usize::try_from(power.rem_euclid(1023))
        .ok()
        .and_then(|index| GF1024.exp.get(index))
        .map_or(0, |&value| i32::from(value))
}

/// `GF1024_LOG.at(value)`, -1 for 0.
fn gf_log(value: i32) -> i32 {
    usize::try_from(value)
        .ok()
        .and_then(|index| GF1024.log.get(index))
        .map_or(-1, |&log| i32::from(log))
}

/// `SYNDROME_CONSTS` (`core:src/bech32.cpp:239-254`).
const SYNDROME_CONSTS: [u32; 25] = {
    let mut consts = [0u32; 25];
    let mut k = 1;
    while k < 6 {
        let mut shift = 0;
        while shift < 5 {
            let b = GF1024.log[1 << shift] as usize;
            let c0 = GF1024.exp[(997 * k + b) % 1023] as u32;
            let c1 = GF1024.exp[(998 * k + b) % 1023] as u32;
            let c2 = GF1024.exp[(999 * k + b) % 1023] as u32;
            consts[5 * (k - 1) + shift] = (c2 << 20) | (c1 << 10) | c0;
            shift += 1;
        }
        k += 1;
    }
    consts
};

/// `PolyMod` (`core:src/bech32.cpp:129-215`).
fn poly_mod(values: impl IntoIterator<Item = u8>) -> u32 {
    let mut c = 1u32;
    for value in values {
        let c0 = c >> 25;
        c = ((c & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, constant) in [
            (1, 0x3b6a_57b2),
            (2, 0x2650_8e6d),
            (4, 0x1ea1_19fa),
            (8, 0x3d42_33dd),
            (16, 0x2a14_62b3),
        ] {
            if c0 & bit != 0 {
                c ^= constant;
            }
        }
    }
    c
}

/// `Syndrome` (`core:src/bech32.cpp:260-277`).
fn syndrome(residue: u32) -> u32 {
    let low = residue & 0x1f;
    let mut result = low ^ (low << 10) ^ (low << 20);
    for (constant, shift) in SYNDROME_CONSTS.iter().zip(5u32..) {
        if (residue >> shift) & 1 != 0 {
            result ^= constant;
        }
    }
    result
}

/// `CheckCharacters` (`core:src/bech32.cpp:286-308`): the indices of characters outside 33..=126, and of letters of the
/// case that was not seen first.
fn check_characters(text: &[u8]) -> Vec<usize> {
    let (mut lower, mut upper) = (false, false);
    let mut errors = Vec::new();
    for (i, &c) in text.iter().enumerate() {
        if c.is_ascii_lowercase() {
            if upper {
                errors.push(i);
            } else {
                lower = true;
            }
        } else if c.is_ascii_uppercase() {
            if lower {
                errors.push(i);
            } else {
                upper = true;
            }
        } else if !(33..=126).contains(&c) {
            errors.push(i);
        }
    }
    errors
}

/// `PreparePolynomialCoefficients` (`core:src/bech32.cpp:310-323`).
fn coefficients(hrp: &[u8], values: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        hrp.len()
            .saturating_mul(2)
            .saturating_add(values.len())
            .saturating_add(1 + CHECKSUM_SIZE),
    );
    out.extend(hrp.iter().map(|c| c >> 5));
    out.push(0);
    out.extend(hrp.iter().map(|c| c & 0x1f));
    out.extend_from_slice(values);
    out
}

/// `VerifyChecksum` (`core:src/bech32.cpp:326-338`).
fn verify_checksum(hrp: &[u8], values: &[u8]) -> Option<Encoding> {
    let check = poly_mod(coefficients(hrp, values));
    [Encoding::Bech32, Encoding::Bech32m]
        .into_iter()
        .find(|encoding| encoding.constant() == check)
}

/// `bech32::Encode` (`core:src/bech32.cpp:357-370`). `None` where Core asserts or reads outside its table: an uppercase
/// letter in the prefix, a value above 31. A prefix byte that is not printable ASCII is refused too.
pub fn encode(encoding: Encoding, hrp: &str, values: &[u8]) -> Option<String> {
    if !hrp
        .bytes()
        .all(|c| (33..=126).contains(&c) && !c.is_ascii_uppercase())
    {
        return None;
    }
    let mut padded = coefficients(hrp.as_bytes(), values);
    padded.extend_from_slice(&[0; CHECKSUM_SIZE]);
    let modulus = poly_mod(padded) ^ encoding.constant();
    let checksum =
        [25u32, 20, 15, 10, 5, 0].map(|shift| ((modulus >> shift) & 31).to_le_bytes()[0]);
    let mut out = String::with_capacity(
        hrp.len()
            .saturating_add(values.len())
            .saturating_add(1 + CHECKSUM_SIZE),
    );
    out.push_str(hrp);
    out.push(char::from(SEPARATOR));
    for value in values.iter().chain(&checksum) {
        out.push(char::from(*CHARSET.get(usize::from(*value))?));
    }
    Some(out)
}

/// A decoded string: `bech32::DecodeResult` (`core:src/bech32.h:48-56`).
#[derive(Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The checksum it has.
    pub encoding: Encoding,
    /// The human-readable part, in lower case.
    pub hrp: String,
    /// The payload in groups of five bits, without the checksum.
    pub data: Vec<u8>,
}

crate::secret::redacted_debug!(Decoded => "bech32::Decoded");

/// The position of the separator, when there is something before it and more than a checksum's length after it
/// (`core:src/bech32.cpp:376-380`).
fn separator(text: &[u8]) -> Option<usize> {
    let pos = text.iter().rposition(|&c| c == SEPARATOR)?;
    (pos != 0 && pos.saturating_add(CHECKSUM_SIZE) < text.len()).then_some(pos)
}

/// `bech32::Decode` (`core:src/bech32.cpp:373-399`), for strings of at most [`CHAR_LIMIT`] characters.
pub fn decode(text: impl AsRef<[u8]>) -> Option<Decoded> {
    let text = text.as_ref();
    if text.len() > CHAR_LIMIT || !check_characters(text).is_empty() {
        return None;
    }
    let (hrp, data) = split(text, separator(text)?);
    let mut values: Vec<u8> = data
        .iter()
        .map(|&c| charset_rev(c))
        .collect::<Option<_>>()?;
    let encoding = verify_checksum(&hrp, &values)?;
    values.truncate(values.len().saturating_sub(CHECKSUM_SIZE));
    Some(Decoded {
        encoding,
        hrp: String::from_utf8(hrp).ok()?,
        data: values,
    })
}

/// The human-readable part in lower case (`LowerCase`, `core:src/bech32.cpp:280-283`) and the part after the separator.
fn split(text: &[u8], separator: usize) -> (Vec<u8>, &[u8]) {
    let (hrp, rest) = text.split_at_checked(separator).unwrap_or((text, &[]));
    (hrp.to_ascii_lowercase(), rest.get(1..).unwrap_or_default())
}

/// The value of one character of the data part.
fn charset_rev(c: u8) -> Option<u8> {
    CHARSET_REV
        .get(usize::from(c))
        .copied()
        .filter(|&value| value != 0xff)
}

/// `bech32::LocateErrors` (`core:src/bech32.cpp:402-570`): what is wrong with a string, and at which indices. The text is
/// empty when nothing is. Core never says which characters would be right, and neither does this.
pub fn locate_errors(text: impl AsRef<[u8]>) -> (&'static str, Vec<usize>) {
    let text = text.as_ref();
    if text.len() > CHAR_LIMIT {
        return ("Bech32 string too long", vec![CHAR_LIMIT]);
    }
    let errors = check_characters(text);
    if !errors.is_empty() {
        return ("Invalid character or mixed case", errors);
    }
    let Some(pos) = text.iter().rposition(|&c| c == SEPARATOR) else {
        return ("Missing separator", Vec::new());
    };
    if separator(text).is_none() {
        return ("Invalid separator position", vec![pos]);
    }
    let (hrp, data) = split(text, pos);
    let mut values = Vec::with_capacity(data.len());
    for (i, &c) in data.iter().enumerate() {
        match charset_rev(c) {
            Some(value) => values.push(value),
            None => {
                let index = pos.saturating_add(1).saturating_add(i);
                return ("Invalid Base 32 character", vec![index]);
            }
        }
    }

    // Both checksums are tried and the one with the fewest errors is taken, since the witness version, which says
    // which of them it should be, may be one of the errors.
    let mut locations: Vec<usize> = Vec::new();
    let mut found: Option<Encoding> = None;
    for encoding in [Encoding::Bech32, Encoding::Bech32m] {
        let residue = poly_mod(coefficients(&hrp, &values)) ^ encoding.constant();
        if residue == 0 {
            return ("", Vec::new());
        }
        let possible = possible_errors(residue, text.len(), values.len());
        if locations.is_empty() || (!possible.is_empty() && possible.len() < locations.len()) {
            locations = possible;
            if !locations.is_empty() {
                found = Some(encoding);
            }
        }
    }
    let message = match found {
        Some(Encoding::Bech32m) => "Invalid Bech32m checksum",
        Some(Encoding::Bech32) => "Invalid Bech32 checksum",
        None => "Invalid checksum",
    };
    (message, locations)
}

/// The positions of one or two wrong characters that explain a residue that is not 0, none when there are none
/// (`core:src/bech32.cpp:456-554`). `len` is the string's length and `length` its data part's.
fn possible_errors(residue: u32, len: usize, length: usize) -> Vec<usize> {
    // The index from the left of the position `p` from the right.
    let index = |p: i32| {
        usize::try_from(p)
            .ok()
            .and_then(|p| len.checked_sub(1)?.checked_sub(p))
            .unwrap_or(0)
    };
    // At most 90, the character limit.
    let length = i32::try_from(length).unwrap_or(0);
    let syndrome = syndrome(residue);
    let part = |shift: u32| i32::try_from((syndrome >> shift) & 0x3ff).unwrap_or(0);
    let (s0, s1, s2) = (part(0), part(10), part(20));
    let (l_s0, l_s1, l_s2) = (gf_log(s0), gf_log(s1), gf_log(s2));

    // One error: s1^2 == s0 * s2.
    if l_s0 != -1
        && l_s1 != -1
        && l_s2 != -1
        && (2 * l_s1 - l_s2 - l_s0 + 2046).rem_euclid(1023) == 0
    {
        let p1 = (l_s1 - l_s0 + 1023) % 1023;
        let l_e1 = l_s0 + (1023 - 997) * p1;
        return if p1 < length && l_e1 % 33 == 0 {
            vec![index(p1)]
        } else {
            Vec::new()
        };
    }
    // s + t * e^p, with the logarithm of t.
    let plus = |s: i32, t: i32, l_t: i32, p: i32| s ^ if t == 0 { 0 } else { gf_exp(l_t + p) };
    // Two errors: every position of the first is tried.
    for p1 in 0..length {
        let s2_s1p1 = plus(s2, s1, l_s1, p1);
        if s2_s1p1 == 0 {
            continue;
        }
        let s1_s0p1 = plus(s1, s0, l_s0, p1);
        if s1_s0p1 == 0 {
            continue;
        }
        let l_s1_s0p1 = gf_log(s1_s0p1);
        let p2 = (gf_log(s2_s1p1) - l_s1_s0p1 + 1023) % 1023;
        if p2 >= length || p1 == p2 {
            continue;
        }
        let s1_s0p2 = plus(s1, s0, l_s0, p2);
        if s1_s0p2 == 0 {
            continue;
        }
        let inv_p1_p2 = 1023 - gf_log(gf_exp(p1) ^ gf_exp(p2));
        let l_e2 = l_s1_s0p1 + inv_p1_p2 + (1023 - 997) * p2;
        if l_e2 % 33 != 0 {
            continue;
        }
        let l_e1 = gf_log(s1_s0p2) + inv_p1_p2 + (1023 - 997) * p1;
        if l_e1 % 33 != 0 {
            continue;
        }
        // From the left of the string.
        return vec![index(p1.max(p2)), index(p1.min(p2))];
    }
    Vec::new()
}

/// `ConvertBits<8, 5, true>` (`core:src/util/strencodings.h:219-243`): bytes to groups of five bits, the last padded
/// with zero bits.
pub fn to_groups(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &byte in bytes {
        acc = ((acc << 8) | u32::from(byte)) & 0xfff;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(((acc >> bits) & 31).to_le_bytes()[0]);
        }
    }
    if bits != 0 {
        out.push(((acc << (5 - bits)) & 31).to_le_bytes()[0]);
    }
    out
}

/// `ConvertBits<5, 8, false>` (`core:src/util/strencodings.h:219-243`): groups of five bits to bytes. `None` when five or
/// more bits are left over or a left-over bit is set.
pub fn from_groups(groups: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(groups.len().saturating_mul(5) / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &group in groups {
        acc = ((acc << 5) | u32::from(group)) & 0xfff;
        bits += 5;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff).to_le_bytes()[0]);
        }
    }
    if bits >= 5 || (acc << (8 - bits)) & 0xff != 0 {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables() {
        // The three values of a power of x. (The example in Core's comment, 0x31edd3c4 at `core:src/bech32.cpp:268-271`,
        // is not one of the 25 constants.)
        let powers = |n: usize| {
            [997, 998, 999].iter().rev().fold(0, |acc, j| {
                (acc << 10) | u32::from(GF1024.exp[j * n % 1023])
            })
        };
        for k in 0..6 {
            assert_eq!(syndrome(1 << (5 * k)), powers(k), "{k}");
        }
        // The generator has the roots e^997, e^998 and e^999 (`core:src/bech32.cpp:159-168`): the remainder of x^6, the
        // first constant of `PolyMod`, has the values of x^6.
        assert_eq!(syndrome(0x3b6a_57b2), powers(6));
        assert_eq!(
            CHARSET_REV.iter().filter(|&&v| v != 0xff).count(),
            23 * 2 + 9
        );
        for (i, &value) in GF1024.exp.iter().enumerate() {
            assert_eq!(usize::try_from(GF1024.log[usize::from(value)]).unwrap(), i);
        }
        assert_eq!(GF1024.log[0], -1);
    }

    #[test]
    fn encode_refuses_what_core_asserts() {
        assert_eq!(encode(Encoding::Bech32, "A", &[]), None);
        assert_eq!(encode(Encoding::Bech32, "a", &[32]), None);
        assert_eq!(encode(Encoding::Bech32, "a b", &[]), None);
        assert_eq!(
            encode(Encoding::Bech32, "a", &[]).as_deref(),
            Some("a12uel5l")
        );
    }

    #[test]
    fn groups_round_trip() {
        for len in 0..45u8 {
            let bytes: Vec<u8> = (0..len).map(|i| i.wrapping_mul(37) ^ 0x5a).collect();
            let groups = to_groups(&bytes);
            assert_eq!(
                groups.len(),
                bytes.len() * 8 / 5 + usize::from(!bytes.len().is_multiple_of(5))
            );
            assert_eq!(from_groups(&groups), Some(bytes));
        }
        // A set bit in the padding, and a group too many.
        assert_eq!(from_groups(&[31, 31]), None);
        assert_eq!(from_groups(&[0]), None);
        assert_eq!(from_groups(&[0, 0]), Some(vec![0]));
    }
}
