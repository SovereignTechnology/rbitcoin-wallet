//! `core:src/test/base58_tests.cpp`, test by test.

use rbw_keys::base58::{decode_base58, decode_base58_check, encode_base58, encode_base58_check};

use crate::vectors::{elements, hex, load, text};

#[test]
fn base58_encode() {
    let tests = load("base58_encode_decode.json");
    assert_eq!(tests.len(), 21);
    for test in elements(&tests) {
        assert_eq!(encode_base58(&hex(text(test.at(0)))), text(test.at(1)));
    }
}

#[test]
fn base58_decode() {
    let tests = load("base58_encode_decode.json");
    for test in elements(&tests) {
        assert_eq!(
            decode_base58(text(test.at(1)), 256),
            Some(hex(text(test.at(0))))
        );
    }

    let refused = |text: &str| decode_base58(text, 100).is_none();
    assert!(refused("invalid"));
    assert!(refused("invalid\0"));
    assert!(refused("\0invalid"));
    assert!(!refused("good"));
    assert!(refused("bad0IOl"));
    assert!(refused("goodbad0IOl"));
    assert!(refused("good\0bad0IOl"));

    // "check that DecodeBase58 skips whitespace, but still fails with unexpected non-whitespace at the end"
    let spaces = |end: &str| format!(" \t\n\x0b\x0c\r skip \r\x0c\x0b\n\t {end}");
    assert_eq!(decode_base58(spaces("a"), 3), None);
    assert_eq!(decode_base58(spaces(""), 3), Some(vec![0x97, 0x1a, 0x55]));

    let checked = |text: &str| decode_base58_check(text, 100).is_some();
    assert!(checked("3vQB7B6MrGQZaxCuFg4oh"));
    assert!(!checked("3vQB7B6MrGQZaxCuFg4oi"));
    assert!(!checked("3vQB7B6MrGQZaxCuFg4oh0IOl"));
    assert!(!checked("3vQB7B6MrGQZaxCuFg4oh\x000IOl"));
}

#[test]
fn base58_check_round_trip() {
    // Ours.
    for len in 0..90 {
        let data: Vec<u8> = (0..len).map(|i: u8| i.wrapping_mul(37)).collect();
        let text = encode_base58_check(&data);
        assert_eq!(decode_base58_check(&text, data.len()), Some(data.clone()));
        if let Some(less) = data.len().checked_sub(1) {
            assert_eq!(decode_base58_check(&text, less), None);
        }
    }
}
