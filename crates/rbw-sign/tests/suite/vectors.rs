//! The vector files, which are in the test data of the crates below (their `PROVENANCE.md` has the Core commit they are
//! from), and small helpers to read them.

use std::fs;
use std::path::PathBuf;

use rbw_coreutil::{hex_str, try_parse_hex};
use rbw_json::Value;
use rbw_keys::hash::sha256;

/// Every file, and its sha256 in Core's v32.1 tree.
const FILES: [(&str, &str); 3] = [
    (
        "rbw-keys/tests/data/core-32.1/test-data/bip341_wallet_vectors.json",
        "403e19fb81dd1f31e745699216308f61fb403774b2aafa87b631b8f7c042d37f",
    ),
    (
        "rbw-script/tests/data/core-32.1/test-data/script_tests.json",
        "ae33396cb90b14bf7b85b3a4ed7dd3aea2b75cb728c4cab673d26cd2baad603f",
    ),
    (
        "rbw-psbt/tests/data/core-32.1/functional-data/rpc_psbt.json",
        "ec2ad6233093ac84389af075157a60c6f341f9a760f3f8a63039034a19937075",
    ),
];

/// A file's JSON, after its sha256 has been checked.
pub fn load(name: &str) -> Value {
    let (path, expected) = FILES
        .iter()
        .find(|(path, _)| path.rsplit('/').next() == Some(name))
        .expect("a file of the list");
    let crates = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..");
    let bytes = fs::read(crates.join(path)).expect("a vendored file");
    assert_eq!(hex_str(&sha256(&bytes)), *expected, "{name} is not Core's");
    Value::read(&bytes).expect("JSON")
}

/// The elements of an array.
pub fn elements(value: &Value) -> &[Value] {
    assert!(value.is_array());
    value.values()
}

/// A string.
pub fn text(value: &Value) -> &str {
    value.get_str().expect("a string")
}

/// Hexadecimal bytes.
pub fn hex(text: &str) -> Vec<u8> {
    try_parse_hex(text).expect("hexadecimal")
}

/// Hexadecimal bytes of a known number.
pub fn array<const N: usize>(text: &str) -> [u8; N] {
    hex(text).try_into().expect("a known length")
}
