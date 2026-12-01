//! `core:src/test/bech32_tests.cpp`, test by test.

use rbw_keys::bech32::{Encoding, decode, encode, locate_errors};

// `core:src/test/bech32_tests.cpp:17-25`, `:37-45`, `:57-94`, `:111-146`. The invalid ones with their error and where it
// is said to be.
const BECH32_VALID: [&str; 7] = [
    "A12UEL5L",
    "a12uel5l",
    "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
    "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
    "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
    "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
    "?1ezyfcl",
];

const BECH32M_VALID: [&str; 7] = [
    "A1LQFN3A",
    "a1lqfn3a",
    "an83characterlonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11sg7hg6",
    "abcdef1l7aum6echk45nj3s0wdvt2fg8x9yrzpqzd3ryx",
    "11llllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllllludsr8",
    "split1checkupstagehandshakeupstreamerranterredcaperredlc445v",
    "?1v759aa",
];

const BECH32_INVALID: [(&[u8], &str, &[usize]); 17] = [
    (b" 1nwldj5", "Invalid character or mixed case", &[0]),
    (b"\x7f1axkwrx", "Invalid character or mixed case", &[0]),
    (b"\x801eym55h", "Invalid character or mixed case", &[0]),
    (b"an84characterslonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1569pvx", "Bech32 string too long", &[90]),
    (b"pzry9x0s0muk", "Missing separator", &[]),
    (b"1pzry9x0s0muk", "Invalid separator position", &[0]),
    (b"x1b4n0q5v", "Invalid Base 32 character", &[2]),
    (b"li1dgmt3", "Invalid separator position", &[2]),
    (b"de1lg7wt\xff", "Invalid character or mixed case", &[8]),
    (b"A1G7SGD8", "Invalid checksum", &[]),
    (b"10a06t8", "Invalid separator position", &[0]),
    (b"1qzzfhee", "Invalid separator position", &[0]),
    (b"a12UEL5L", "Invalid character or mixed case", &[3, 4, 5, 7]),
    (b"A12uEL5L", "Invalid character or mixed case", &[3]),
    (b"abcdef1qpzrz9x8gf2tvdw0s3jn54khce6mua7lmqqqxw", "Invalid Bech32 checksum", &[11]),
    (b"test1zg69w7y6hn0aqy352euf40x77qddq3dc", "Invalid Bech32 checksum", &[9, 16]),
    (&[b'q'; 100], "Bech32 string too long", &[90]),
];

const BECH32M_INVALID: [(&[u8], &str, &[usize]); 16] = [
    (b" 1xj0phk", "Invalid character or mixed case", &[0]),
    (b"\x7f1g6xzxy", "Invalid character or mixed case", &[0]),
    (b"\x801vctc34", "Invalid character or mixed case", &[0]),
    (b"an84characterslonghumanreadablepartthatcontainsthetheexcludedcharactersbioandnumber11d6pts4", "Bech32 string too long", &[90]),
    (b"qyrz8wqd2c9m", "Missing separator", &[]),
    (b"1qyrz8wqd2c9m", "Invalid separator position", &[0]),
    (b"y1b0jsk6g", "Invalid Base 32 character", &[2]),
    (b"lt1igcx5c0", "Invalid Base 32 character", &[3]),
    (b"in1muywd", "Invalid separator position", &[2]),
    (b"mm1crxm3i", "Invalid Base 32 character", &[8]),
    (b"au1s5cgom", "Invalid Base 32 character", &[7]),
    (b"M1VUXWEZ", "Invalid checksum", &[]),
    (b"16plkw9", "Invalid separator position", &[0]),
    (b"1p2gdwpf", "Invalid separator position", &[0]),
    (b"abcdef1l7aum6echk45nj2s0wdvt2fg8x9yrzpqzd3ryx", "Invalid Bech32m checksum", &[21]),
    (b"test1zg69v7y60n00qy352euf40x77qcusag6", "Invalid Bech32m checksum", &[13, 32]),
];

fn check_valid(cases: &[&str], encoding: Encoding) {
    for text in cases {
        let decoded = decode(text).expect("valid");
        assert_eq!(decoded.encoding, encoding, "{text}");
        let again = encode(encoding, &decoded.hrp, &decoded.data).expect("encoded");
        assert!(text.eq_ignore_ascii_case(&again), "{text}");
        assert_eq!(again, again.to_ascii_lowercase());
        // Ours: no error is located in what has none, whichever checksum it has.
        assert_eq!(locate_errors(text), ("", vec![]), "{text}");
    }
}

#[test]
fn bech32_testvectors_valid() {
    check_valid(&BECH32_VALID, Encoding::Bech32);
}

#[test]
fn bech32m_testvectors_valid() {
    check_valid(&BECH32M_VALID, Encoding::Bech32m);
}

fn check_invalid(cases: &[(&[u8], &str, &[usize])]) {
    for (i, (text, error, locations)) in cases.iter().enumerate() {
        assert!(decode(text).is_none(), "{i}");
        assert_eq!(locate_errors(text), (*error, locations.to_vec()), "{i}");
    }
}

#[test]
fn bech32_testvectors_invalid() {
    check_invalid(&BECH32_INVALID);
}

#[test]
fn bech32m_testvectors_invalid() {
    check_invalid(&BECH32M_INVALID);
}
